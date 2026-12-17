use super::*;
use std::io::{self, Write};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;
use std::{env, fs, thread};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

struct Database(PathBuf);

impl Drop for Database {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone, Copy)]
enum Mode {
    Normal,
    Race(&'static str, &'static str),
    LoseAck,
}

struct Sqlite {
    dir: PathBuf,
    mode: Mode,
}

fn unavailable(error: io::Error) -> SamlError {
    SamlError::artifact_store_unavailable(error)
}

impl Sqlite {
    fn sql(&self, sql: &str) -> Result<String, SamlError> {
        let mut child = Command::new("sqlite3")
            .args(["-batch", "-bail", "-init", "/dev/null"])
            .arg(self.dir.join("requests.db"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(unavailable)?;
        let mut input = child
            .stdin
            .take()
            .ok_or_else(|| unavailable(io::Error::other("missing pipe")))?;
        let sent = writeln!(input, ".timeout 5000\n{sql}");
        drop(input);
        let output = child.wait_with_output().map_err(unavailable)?;
        sent.map_err(unavailable)?;
        if !output.status.success() {
            return Err(unavailable(io::Error::other("SQLite operation failed")));
        }
        Ok(String::from_utf8(output.stdout)
            .map_err(SamlError::artifact_store_unavailable)?
            .trim_end()
            .to_owned())
    }
}

fn key(issuer: &EntityId, artifact: &Artifact) -> String {
    format!(
        "'{}.{}'",
        STANDARD.encode(issuer.as_str()),
        STANDARD.encode(artifact.as_str())
    )
}

fn seconds(entry: &IssuedRequestArtifact) -> Result<u64, SamlError> {
    let elapsed = entry
        .expires_at()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_err(SamlError::artifact_store_unavailable)?;
    if elapsed.subsec_nanos() != 0 {
        return Err(SamlError::Invalid("expected whole seconds".into()));
    }
    Ok(elapsed.as_secs())
}

impl RequestArtifactStore for Sqlite {
    fn now(&self) -> Result<SystemTime, SamlError> {
        let seconds = self
            .sql("SELECT unixepoch();")?
            .parse()
            .map_err(SamlError::artifact_store_unavailable)?;
        Ok(SystemTime::UNIX_EPOCH + Duration::from_secs(seconds))
    }

    fn store(
        &mut self,
        issuer: &EntityId,
        artifact: &Artifact,
        entry: IssuedRequestArtifact,
    ) -> Result<(), SamlError> {
        let changed = self.sql(&format!(
            "INSERT INTO requests VALUES ({}, '{}', '{}', {})
             ON CONFLICT(handle) DO UPDATE SET idp=excluded.idp, xml=excluded.xml, expiry=excluded.expiry
             WHERE expiry <= unixepoch();
             SELECT changes();",
            key(issuer, artifact), STANDARD.encode(entry.identity_provider().as_str()), STANDARD.encode(entry.message_xml()), seconds(&entry)?
        ))?;
        if changed != "1" {
            return Err(SamlError::Invalid("duplicate artifact".into()));
        }
        Ok(())
    }

    fn lookup(
        &mut self,
        issuer: &EntityId,
        artifact: &Artifact,
    ) -> Result<Option<IssuedRequestArtifact>, SamlError> {
        let row = self.sql(&format!(
            "SELECT idp,xml,expiry FROM requests WHERE handle={} AND expiry > unixepoch();",
            key(issuer, artifact)
        ))?;
        if row.is_empty() {
            return Ok(None);
        }
        let fields = row.split('|').collect::<Vec<_>>();
        let [idp, xml, expiry] = fields.as_slice() else {
            return Err(unavailable(io::Error::other("invalid row")));
        };
        let decode = |s: &str| {
            String::from_utf8(
                STANDARD
                    .decode(s)
                    .map_err(SamlError::artifact_store_unavailable)?,
            )
            .map_err(SamlError::artifact_store_unavailable)
        };
        Ok(Some(IssuedRequestArtifact::new(
            EntityId::try_new(decode(idp)?)?,
            decode(xml)?,
            SystemTime::UNIX_EPOCH
                + Duration::from_secs(
                    expiry
                        .parse()
                        .map_err(SamlError::artifact_store_unavailable)?,
                ),
        )))
    }

    fn consume(
        &mut self,
        issuer: &EntityId,
        artifact: &Artifact,
        expected: &IssuedRequestArtifact,
    ) -> Result<bool, SamlError> {
        if let Mode::Race(me, peer) = self.mode {
            fs::write(self.dir.join(me), []).map_err(unavailable)?;
            let start = Instant::now();
            while !self.dir.join(peer).try_exists().map_err(unavailable)? {
                if start.elapsed() > Duration::from_secs(10) {
                    return Err(unavailable(io::ErrorKind::TimedOut.into()));
                }
                thread::sleep(Duration::from_millis(5));
            }
        }
        let changed = self.sql(&format!(
            "DELETE FROM requests WHERE handle={} AND idp='{}' AND xml='{}'
             AND expiry={} AND expiry > unixepoch();
             SELECT changes();",
            key(issuer, artifact),
            STANDARD.encode(expected.identity_provider().as_str()),
            STANDARD.encode(expected.message_xml()),
            seconds(expected)?
        ))?;
        if matches!(self.mode, Mode::LoseAck) && changed == "1" {
            return Err(unavailable(io::ErrorKind::ConnectionReset.into()));
        }
        Ok(changed == "1")
    }
}

fn issue(dir: &Path) -> TestResult {
    let (config, _, _) = replica_config()?;
    let (_, descriptor) = make_idp(IDP_ENTITY_ID)?;
    let sp = ServiceProvider::new(config);
    let mut store = IssuedRequestArtifacts::with_store(
        ARTIFACT_LIFETIME,
        Sqlite {
            dir: dir.into(),
            mode: Mode::Normal,
        },
    );
    for name in ["restart", "race", "failure", "stale"] {
        let started = sp.start_sso_artifact(
            &descriptor,
            StartSso::artifact(ArtifactDelivery::redirect(7)),
            &mut store,
        )?;
        let (_, query) = started
            .outbound
            .redirect_url()?
            .split_once('?')
            .ok_or("missing query")?;
        fs::write(
            dir.join(name),
            format!("{}\n{query}", started.pending.request_id().as_str()),
        )?;
    }
    Ok(())
}

fn delivery(dir: &Path, name: &str) -> TestResult<(String, DeliveredArtifact)> {
    let input = fs::read_to_string(dir.join(name))?;
    let (id, query) = input.split_once('\n').ok_or("missing delivery")?;
    Ok((id.into(), DeliveredArtifact::from_query(query)?))
}

fn resolve(dir: &Path, name: &str, mode: Mode) -> TestResult<ArtifactRelease> {
    let (config, endpoint, peer) = replica_config()?;
    let (idp, descriptor) = make_idp(IDP_ENTITY_ID)?;
    let (id, delivered) = delivery(dir, name)?;
    let pending =
        idp.resolve_request_artifact(&peer, delivered, confidential(), without_replay_cache())?;
    let mut store = IssuedRequestArtifacts::with_store(
        ARTIFACT_LIFETIME,
        Sqlite {
            dir: dir.into(),
            mode,
        },
    );
    let answer = ServiceProvider::new(config).answer_artifact_resolve(
        &descriptor,
        pending.request().envelope(),
        &endpoint,
        &mut store,
        confidential(),
    )?;
    let envelope = answer.response().envelope();
    if answer.release() == ArtifactRelease::Returned {
        let received = pending.finish(envelope, without_replay_cache())?;
        assert!(received.message().id().as_str() == id);
    } else {
        let doc = roxmltree::Document::parse(envelope)?;
        let response = doc
            .descendants()
            .find(|n| n.has_tag_name((PROTOCOL, "ArtifactResponse")))
            .ok_or("missing response")?;
        assert!(response
            .children()
            .filter(roxmltree::Node::is_element)
            .map(|n| n.tag_name().name())
            .eq(["Issuer", "Status"]));
        assert!(response
            .descendants()
            .any(|n| n.has_tag_name((PROTOCOL, "StatusCode"))
                && n.attribute("Value") == Some(SUCCESS)));
    }
    Ok(answer.release())
}

#[test]
#[ignore = "requires the sqlite3 command-line shell"]
fn request_artifacts_across_processes() -> TestResult {
    const WORKER: &str = "SAML_REQUEST_ARTIFACT_WORKER";
    if let Some(role) = env::var_os(WORKER) {
        let dir = env::current_dir()?;
        if role == "issue" {
            return issue(&dir);
        }
        let release = resolve(&dir, "race", Mode::Race("a", "b"))?;
        let result = match release {
            ArtifactRelease::Returned => "returned",
            ArtifactRelease::Withheld(ArtifactWithheld::NotOutstanding) => "withheld",
            _ => return Err("unexpected race outcome".into()),
        };
        fs::write(dir.join("result"), result)?;
        return Ok(());
    }
    let path = env::temp_dir().join(format!("requests-{}", uuid::Uuid::new_v4()));
    fs::DirBuilder::new().mode(0o700).create(&path)?;
    let db = Database(path);
    let dir = &db.0;
    let mut store = Sqlite {
        dir: dir.clone(),
        mode: Mode::Normal,
    };
    store.sql(
        "CREATE TABLE requests(handle TEXT PRIMARY KEY, idp TEXT, xml TEXT, expiry INTEGER);",
    )?;
    let worker = |role: &str| -> io::Result<_> {
        Command::new(env::current_exe()?)
            .current_dir(dir)
            .env(WORKER, role)
            .args([
                "--ignored",
                "--exact",
                "request::shared::sqlite::request_artifacts_across_processes",
            ])
            .spawn()
    };
    assert!(worker("issue")?.wait()?.success());
    let missing = ArtifactRelease::Withheld(ArtifactWithheld::NotOutstanding);
    let unavailable = ArtifactRelease::Withheld(ArtifactWithheld::StoreUnavailable);
    assert_eq!(
        resolve(dir, "restart", Mode::Normal)?,
        ArtifactRelease::Returned
    );

    let mut other = worker("race")?;
    let local = resolve(dir, "race", Mode::Race("b", "a"));
    assert!(other.wait()?.success());
    let remote = fs::read_to_string(dir.join("result"))?;
    assert!(matches!(
        (local?, remote.as_str()),
        (ArtifactRelease::Returned, "withheld")
            | (
                ArtifactRelease::Withheld(ArtifactWithheld::NotOutstanding),
                "returned"
            )
    ));
    assert_eq!(resolve(dir, "race", Mode::Normal)?, missing);

    store.sql("ALTER TABLE requests RENAME TO offline;")?;
    assert_eq!(resolve(dir, "failure", Mode::Normal)?, unavailable);
    store.sql("ALTER TABLE offline RENAME TO requests;")?;
    assert_eq!(resolve(dir, "failure", Mode::LoseAck)?, unavailable);
    assert_eq!(resolve(dir, "failure", Mode::Normal)?, missing);

    let issuer = EntityId::try_new(SP_ENTITY_ID)?;
    let (_, delivered) = delivery(dir, "stale")?;
    let artifact = delivered.artifact();
    let stale = store.lookup(&issuer, artifact)?.ok_or("missing row")?;
    store.sql(&format!(
        "UPDATE requests SET xml='{}' WHERE handle={};",
        STANDARD.encode("<replacement/>"),
        key(&issuer, artifact)
    ))?;
    assert!(!store.consume(&issuer, artifact, &stale)?);
    assert!(
        store
            .lookup(&issuer, artifact)?
            .ok_or("lost replacement")?
            .message_xml()
            == "<replacement/>"
    );
    Ok(())
}
