use std::{
    fs, io,
    path::Path,
    process::Command,
    sync::{
        atomic::{AtomicU64, Ordering},
        Barrier,
    },
    thread,
    time::{Duration, SystemTime},
};

use saml_rs::{AssertionId, MessageId, ReplayCache, ReplayKey, SamlError};
use uuid::Uuid;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn at(seconds: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(seconds)
}

fn assertion(id: &str) -> Result<ReplayKey, SamlError> {
    Ok(ReplayKey::Assertion(AssertionId::try_new(id)?))
}

fn duplicate(cache: &mut impl ReplayCache, expected: &ReplayKey) {
    let result = cache.check_and_store(expected.clone(), at(100));
    assert!(
        matches!(&result, Err(SamlError::ReplayDetected { key }) if key == expected),
        "expected replay of {expected:?}, got {result:?}"
    );
}

fn concurrent_claims<C: ReplayCache + Send>(a: &mut C, b: &mut C) -> TestResult {
    let key = assertion("_race")?;
    let start = Barrier::new(2);
    let claim = |cache: &mut C| {
        start.wait();
        cache.check_and_store(key.clone(), at(60))
    };
    let (first, second) = thread::scope(|scope| {
        let worker = scope.spawn(|| claim(a));
        let second = claim(b);
        (worker.join(), second)
    });
    let results = (first.map_err(|_| "client panicked")?, second);
    assert!(
        matches!(&results,
        (Ok(()), Err(SamlError::ReplayDetected { key: seen }))
        | (Err(SamlError::ReplayDetected { key: seen }), Ok(())) if seen == &key),
        "expected one successful claim and one replay, got {results:?}"
    );
    duplicate(a, &key);
    duplicate(b, &key);
    Ok(())
}

fn independent_deadlines(
    a: &mut impl ReplayCache,
    b: &mut impl ReplayCache,
    advance_to: impl Fn(u64),
) -> TestResult {
    let response = ReplayKey::SsoResponse(MessageId::try_new("_response")?);
    let session = assertion("_session")?;
    let sibling = assertion("_sibling")?;
    a.check_and_store_sso(
        (response.clone(), at(10)),
        vec![(session.clone(), at(20)), (sibling.clone(), at(30))],
    )?;
    advance_to(9);
    duplicate(b, &response);
    advance_to(10);
    b.check_and_store(response, at(100))?;
    let replay = b.check_and_store(session.clone(), at(10));
    assert!(
        matches!(&replay, Err(SamlError::ReplayDetected { key }) if key == &session),
        "expected a live duplicate to take precedence, got {replay:?}"
    );
    duplicate(b, &session);
    duplicate(b, &sibling);
    advance_to(19);
    duplicate(b, &session);
    advance_to(20);
    b.check_and_store(session, at(100))?;
    duplicate(b, &sibling);
    advance_to(29);
    duplicate(b, &sibling);
    advance_to(30);
    b.check_and_store(sibling, at(100))?;
    let late = b.check_and_store(assertion("_late")?, at(30));
    assert!(
        matches!(late, Err(SamlError::ReplayCacheUnavailable { .. })),
        "expected an elapsed assertion deadline to fail, got {late:?}"
    );
    Ok(())
}

fn default_batch_failure(
    a: &mut impl ReplayCache,
    b: &mut impl ReplayCache,
    restore: impl FnOnce() -> io::Result<()>,
) -> TestResult {
    let response = ReplayKey::SsoResponse(MessageId::try_new("_failed")?);
    let session = assertion("_earlier")?;
    let result = a.check_and_store_sso((response.clone(), at(60)), vec![(session.clone(), at(60))]);
    restore()?;
    assert!(
        matches!(result, Err(SamlError::ReplayCacheUnavailable { .. })),
        "expected storage failure, got {result:?}"
    );
    duplicate(b, &session);
    b.check_and_store(response, at(60))?;
    Ok(())
}

struct Sqlite<'a> {
    path: &'a Path,
    clock: &'a AtomicU64,
}

impl Sqlite<'_> {
    fn execute(&self, sql: &str) -> io::Result<String> {
        let output = Command::new("sqlite3")
            .args(["-batch", "-bail", "-init"])
            .arg(if cfg!(windows) { "NUL" } else { "/dev/null" })
            .args(["-cmd", ".timeout 5000"])
            .arg(self.path)
            .arg(sql)
            .output()?;
        if !output.status.success() {
            return Err(io::Error::other(
                String::from_utf8_lossy(&output.stderr).into_owned(),
            ));
        }
        String::from_utf8(output.stdout).map_err(io::Error::other)
    }
}

impl ReplayCache for Sqlite<'_> {
    fn check_and_store(&mut self, key: ReplayKey, expires_at: SystemTime) -> Result<(), SamlError> {
        let now = self.clock.load(Ordering::SeqCst);
        let expires = expires_at
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_err(|source| SamlError::ReplayCacheUnavailable {
                source: Box::new(source),
            })?
            .as_secs();
        let id = key.cache_key().replace('\'', "''");
        let sql = if matches!(key, ReplayKey::Assertion(_)) && expires <= now {
            format!(
                "SELECT CASE WHEN EXISTS (
                SELECT 1 FROM replay WHERE id = '{id}' AND expires > {now}
            ) THEN 0 ELSE 'expired' END"
            )
        } else {
            format!(
                "INSERT INTO replay VALUES ('{id}', {expires})
                 ON CONFLICT(id) DO UPDATE SET expires = excluded.expires WHERE replay.expires <= {now};
                 SELECT changes();"
            )
        };
        let changes = self
            .execute(&sql)
            .map_err(|source| SamlError::ReplayCacheUnavailable {
                source: Box::new(source),
            })?;
        match changes.trim() {
            "expired" => Err(SamlError::ReplayCacheUnavailable {
                source: "assertion expired before storage".into(),
            }),
            "1" => Ok(()),
            "0" => Err(SamlError::ReplayDetected { key }),
            _ => Err(SamlError::ReplayCacheUnavailable {
                source: format!("unexpected changes: {changes:?}").into(),
            }),
        }
    }
}

#[test]
#[ignore = "requires the sqlite3 command-line shell"]
fn shared_sqlite_replay_cache() -> TestResult {
    let path = std::env::temp_dir().join(format!("replay-{}.db", Uuid::new_v4()));
    let clock = AtomicU64::new(0);
    let client = || Sqlite {
        path: &path,
        clock: &clock,
    };
    let (mut a, mut b) = (client(), client());
    a.execute("CREATE TABLE replay (id TEXT PRIMARY KEY, expires INTEGER NOT NULL)")?;
    concurrent_claims(&mut a, &mut b)?;
    independent_deadlines(&mut a, &mut b, |t| clock.store(t, Ordering::SeqCst))?;
    a.execute(
        "CREATE TRIGGER fail_response BEFORE INSERT ON replay
        WHEN NEW.id = 'response_id:_failed' BEGIN SELECT RAISE(ABORT, 'write failed'); END",
    )?;
    default_batch_failure(&mut a, &mut b, || {
        client().execute("DROP TRIGGER fail_response").map(drop)
    })?;
    fs::remove_file(path)?;
    Ok(())
}
