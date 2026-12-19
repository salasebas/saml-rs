//! Set `SAML_RS_REDIS_URL` for a Redis 7 or newer test database. Set
//! `SAML_RS_REDIS_LIMITED_URL` for a second user on the same database with the
//! same store permissions except `SET` and `ZREM`. Run this target with
//! `--include-ignored` to exercise both users.
#![cfg(feature = "redis")]

use std::{
    env,
    error::Error,
    process::Command,
    sync::Barrier,
    time::{Duration, SystemTime},
};

use saml_rs::{AssertionId, MessageId, ReplayCache, ReplayKey, SamlError, TimeWindowField};
use saml_rs_axum::{PendingStore, RedisStore, StoreError};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const LIFETIME: Duration = Duration::from_secs(60);

fn namespace() -> TestResult<String> {
    Ok(format!("saml-rs-axum-test-{:016x}", getrandom::u64()?))
}

fn server_time(url: &str) -> TestResult<SystemTime> {
    let timeout = Duration::from_secs(2);
    let mut connection = redis::Client::open(url)?.get_connection_with_timeout(timeout)?;
    connection.set_read_timeout(Some(timeout))?;
    connection.set_write_timeout(Some(timeout))?;
    let (seconds, micros): (u64, u64) = redis::cmd("TIME").query(&mut connection)?;
    Ok(SystemTime::UNIX_EPOCH + Duration::from_secs(seconds) + Duration::from_micros(micros))
}

fn assertion(value: &str) -> Result<ReplayKey, SamlError> {
    Ok(ReplayKey::Assertion(AssertionId::try_new(value)?))
}

#[test]
fn configuration_refuses_an_empty_namespace_and_keeps_credentials_private() -> TestResult {
    let url = "redis://:test-password@127.0.0.1/";
    assert!(matches!(
        RedisStore::new(url, "", 1),
        Err(StoreError::Unavailable(_))
    ));
    let store = RedisStore::new(url, "private-namespace", 1)?;
    let debug = format!("{store:?}");
    assert!(!debug.contains("test-password"));
    assert!(!debug.contains("private-namespace"));
    Ok(())
}

#[tokio::test]
async fn an_unreachable_server_fails_both_stores_closed() -> TestResult {
    let mut store = RedisStore::new("redis://127.0.0.1:0/", &namespace()?, 1)?;
    let now = SystemTime::UNIX_EPOCH;
    assert!(matches!(
        store.insert("pending", vec![1], now, now + LIFETIME).await,
        Err(StoreError::Unavailable(source)) if source.is::<redis::RedisError>()
    ));
    assert!(matches!(
        store.take("missing", now).await,
        Err(StoreError::Unavailable(source)) if source.is::<redis::RedisError>()
    ));
    let key = ReplayKey::SsoResponse(MessageId::try_new("_response")?);
    let replay = tokio::task::spawn_blocking(move || store.check_and_store(key, now + LIFETIME));
    assert!(matches!(
        replay.await?,
        Err(SamlError::ReplayCacheUnavailable { source }) if source.is::<redis::RedisError>()
    ));
    Ok(())
}

#[tokio::test]
#[cfg(target_os = "linux")]
async fn full_unix_backlog_cannot_hold_a_replay_worker() -> TestResult {
    use std::os::unix::net::UnixStream;
    use tokio::net::UnixSocket;

    let path = env::temp_dir().join(namespace()?);
    let socket = UnixSocket::new_stream()?;
    socket.bind(&path)?;
    let listener = socket.listen(0)?;
    let _waiting = UnixStream::connect(&path)?;
    let mut store = RedisStore::new(
        &format!("redis+unix://{}", path.display()),
        &namespace()?,
        1,
    )?;
    let key = assertion("_unavailable")?;
    let worker = tokio::task::spawn_blocking(move || {
        store.check_and_store(key, SystemTime::now() + LIFETIME)
    });
    let result = tokio::time::timeout(Duration::from_secs(5), worker).await;
    drop(listener);
    std::fs::remove_file(path)?;
    assert!(matches!(
        result??,
        Err(SamlError::ReplayCacheUnavailable { .. })
    ));
    Ok(())
}

#[tokio::test]
#[ignore = "requires two Redis URLs for the same test DB, second denied SET and ZREM"]
async fn denied_writes_leave_capacity_and_pending_records_intact() -> TestResult {
    let url = env::var("SAML_RS_REDIS_URL")?;
    let limited = env::var("SAML_RS_REDIS_LIMITED_URL")?;
    let namespace = namespace()?;
    let store = RedisStore::new(&url, &namespace, 1)?;
    let restricted = RedisStore::new(&limited, &namespace, 1)?;
    let now = server_time(&url)?;
    assert!(matches!(
        restricted.insert("a", vec![1], now, now + LIFETIME).await,
        Err(StoreError::Unavailable(source))
            if source.downcast_ref::<redis::RedisError>().and_then(redis::RedisError::code)
                == Some("SAML_WRITE_DENIED")
    ));
    store.insert("b", vec![2], now, now + LIFETIME).await?;
    assert!(matches!(
        restricted.take("b", now).await,
        Err(StoreError::Unavailable(source))
            if source.downcast_ref::<redis::RedisError>().and_then(redis::RedisError::code)
                == Some("SAML_REMOVE_DENIED")
    ));
    assert_eq!(store.take("b", now).await?, Some(vec![2]));
    Ok(())
}

#[tokio::test]
#[ignore = "requires SAML_RS_REDIS_URL"]
async fn concurrent_clients_share_one_slot_and_only_one_consumes_it() -> TestResult {
    let url = env::var("SAML_RS_REDIS_URL")?;
    let shared = namespace()?;
    let first = RedisStore::new(&url, &shared, 1)?;
    let second = RedisStore::new(&url, &shared, 1)?;
    let separate = RedisStore::new(&url, &namespace()?, 1)?;
    let now = server_time(&url)?;
    let until = now + LIFETIME;
    let writes = tokio::join!(
        first.insert("a", vec![0, 255], now, until),
        second.insert("a", vec![255, 0], now, until)
    );
    let saved = match writes {
        (Ok(()), Err(StoreError::Conflict)) => vec![0, 255],
        (Err(StoreError::Conflict), Ok(())) => vec![255, 0],
        other => return Err(format!("expected one writer, got {other:?}").into()),
    };
    assert!(matches!(
        second.insert("b", vec![2], now, until).await,
        Err(StoreError::Full)
    ));
    separate.insert("a", vec![3], now, until).await?;
    assert_eq!(separate.take("a", now).await?, Some(vec![3]));
    let (left, right) = tokio::join!(first.take("a", now), second.take("a", now));
    let values: Vec<_> = [left?, right?].into_iter().flatten().collect();
    assert_eq!(values, vec![saved]);
    second.insert("b", vec![], now, until).await?;
    assert_eq!(first.take("b", now).await?, Some(vec![]));
    Ok(())
}

#[tokio::test]
#[ignore = "requires SAML_RS_REDIS_URL"]
async fn pending_expiry_reclaims_capacity_at_the_exact_caller_deadline() -> TestResult {
    let url = env::var("SAML_RS_REDIS_URL")?;
    let store = RedisStore::new(&url, &namespace()?, 1)?;
    let now = server_time(&url)?;
    let deadline = now + Duration::from_secs(10) + Duration::from_nanos(1);
    store.insert("a", vec![1], now, deadline).await?;
    assert!(matches!(
        store
            .insert(
                "b",
                vec![2],
                deadline - Duration::from_nanos(1),
                now + LIFETIME
            )
            .await,
        Err(StoreError::Full)
    ));
    store.insert("b", vec![2], deadline, now + LIFETIME).await?;
    assert_eq!(store.take("a", deadline).await?, None);
    assert_eq!(store.take("b", now + LIFETIME).await?, None);
    assert!(matches!(
        store.insert("late", vec![3], deadline, deadline).await,
        Err(StoreError::Unavailable(_))
    ));
    Ok(())
}

#[test]
#[ignore = "requires SAML_RS_REDIS_URL"]
fn replay_failure_leaves_the_rest_of_the_sso_batch_unwritten() -> TestResult {
    let url = env::var("SAML_RS_REDIS_URL")?;
    let namespace = namespace()?;
    let mut first = RedisStore::new(&url, &namespace, 1)?;
    let mut second = RedisStore::new(&url, &namespace, 1)?;
    let until = server_time(&url)? + LIFETIME;
    let replayed = assertion("_same")?;
    let response = (ReplayKey::SsoResponse(MessageId::try_new("_same")?), until);
    let fresh = (assertion("_fresh")?, until);
    first.check_and_store(replayed.clone(), until)?;
    assert!(matches!(
        second.check_and_store_sso(
            response.clone(),
            vec![fresh.clone(), (replayed.clone(), until)]
        ),
        Err(SamlError::ReplayDetected { key }) if key == replayed
    ));
    assert!(matches!(
        first.check_and_store_sso(response.clone(), vec![fresh.clone(), fresh.clone()]),
        Err(SamlError::ReplayDetected { key }) if key == fresh.0
    ));
    second.check_and_store_sso(response.clone(), vec![fresh.clone()])?;
    for (stored, expiry) in [response, fresh] {
        assert!(matches!(
            first.check_and_store(stored.clone(), expiry),
            Err(SamlError::ReplayDetected { key }) if key == stored
        ));
    }
    Ok(())
}

#[test]
#[ignore = "requires SAML_RS_REDIS_URL"]
fn competing_responses_can_redeem_a_shared_assertion_only_once() -> TestResult {
    let url = env::var("SAML_RS_REDIS_URL")?;
    let shared = namespace()?;
    let mut first = RedisStore::new(&url, &shared, 1)?;
    let mut second = RedisStore::new(&url, &shared, 1)?;
    let until = server_time(&url)? + LIFETIME;
    let a = ReplayKey::SsoResponse(MessageId::try_new("_a")?);
    let b = ReplayKey::SsoResponse(MessageId::try_new("_b")?);
    let shared_assertion = assertion("_shared")?;
    let barrier = Barrier::new(2);
    let submit = |store: &mut RedisStore, response| {
        barrier.wait();
        store.check_and_store_sso((response, until), vec![(shared_assertion.clone(), until)])
    };
    let (left, right) = std::thread::scope(|scope| {
        let left = scope.spawn(|| submit(&mut first, a.clone()));
        let right = submit(&mut second, b.clone());
        (left.join(), right)
    });
    let refused = match (left.map_err(|_| "replay check panicked")?, right) {
        (Ok(()), Err(SamlError::ReplayDetected { key })) if key == shared_assertion => b,
        (Err(SamlError::ReplayDetected { key }), Ok(())) if key == shared_assertion => a,
        other => return Err(format!("expected one accepted assertion, got {other:?}").into()),
    };
    first.check_and_store(refused, until)?;
    Ok(())
}

#[test]
#[ignore = "requires SAML_RS_REDIS_URL"]
fn replay_keys_in_one_batch_keep_their_individual_deadlines() -> TestResult {
    let url = env::var("SAML_RS_REDIS_URL")?;
    let mut store = RedisStore::new(&url, &namespace()?, 1)?;
    let mut separate = RedisStore::new(&url, &namespace()?, 1)?;
    let response = ReplayKey::SsoResponse(MessageId::try_new("_short")?);
    let assertion = assertion("_long")?;
    let short = Duration::from_secs(1);
    let now = server_time(&url)?;
    let until = now + LIFETIME;
    store.check_and_store_sso(
        (response.clone(), now + short),
        vec![(assertion.clone(), until)],
    )?;
    separate.check_and_store(assertion.clone(), until)?;
    assert!(matches!(
        store.check_and_store(response.clone(), until),
        Err(SamlError::ReplayDetected { key }) if key == response
    ));
    std::thread::sleep(short);
    store.check_and_store(response, until)?;
    assert!(matches!(
        store.check_and_store(assertion.clone(), until),
        Err(SamlError::ReplayDetected { key }) if key == assertion
    ));
    Ok(())
}

#[test]
#[ignore = "requires SAML_RS_REDIS_URL"]
fn redis_clock_enforces_the_core_replay_deadlines() -> TestResult {
    let url = env::var("SAML_RS_REDIS_URL")?;
    let mut store = RedisStore::new(&url, &namespace()?, 1)?;
    let elapsed = server_time(&url)?;
    let assertion = assertion("_elapsed")?;
    let request = ReplayKey::LogoutRequest(MessageId::try_new("_request")?);
    assert!(matches!(
        store.check_and_store(assertion.clone(), elapsed),
        Err(SamlError::ReplayCacheUnavailable { .. })
    ));
    store.check_and_store(assertion.clone(), elapsed + LIFETIME)?;
    assert!(matches!(
        store.check_and_store(assertion.clone(), elapsed),
        Err(SamlError::ReplayDetected { key }) if key == assertion
    ));
    assert!(matches!(
        store.check_and_store_live(request.clone(), elapsed),
        Err(SamlError::TimeWindowInvalid {
            field: TimeWindowField::ReplayExpiration,
            ..
        })
    ));
    store.check_and_store_live(request.clone(), elapsed + LIFETIME)?;
    assert!(matches!(
        store.check_and_store_live(request.clone(), elapsed),
        Err(SamlError::TimeWindowInvalid {
            field: TimeWindowField::ReplayExpiration,
            ..
        })
    ));
    assert!(matches!(
        store.check_and_store_live(request.clone(), elapsed + LIFETIME),
        Err(SamlError::ReplayDetected { key }) if key == request
    ));
    Ok(())
}

#[tokio::test]
#[ignore = "requires SAML_RS_REDIS_URL"]
async fn a_second_process_sees_pending_and_replay_state_after_the_writer_exits() -> TestResult {
    const WRITER: &str = "SAML_RS_AXUM_TEST_WRITER";
    let url = env::var("SAML_RS_REDIS_URL")?;
    let key = assertion("_persisted")?;
    if let Ok(writer) = env::var(WRITER) {
        let namespace = format!("saml-rs-axum-test-writer-{}", writer.parse::<u64>()?);
        let mut store = RedisStore::new(&url, &namespace, 1)?;
        let now = server_time(&url)?;
        store
            .insert("pending", vec![7], now, now + LIFETIME)
            .await?;
        tokio::task::spawn_blocking(move || store.check_and_store(key, now + LIFETIME)).await??;
        return Ok(());
    }
    let writer = getrandom::u64()?;
    let namespace = format!("saml-rs-axum-test-writer-{writer}");
    let status = Command::new(env::current_exe()?)
        .args([
            "--ignored",
            "--exact",
            "a_second_process_sees_pending_and_replay_state_after_the_writer_exits",
        ])
        .env(WRITER, writer.to_string())
        .status()?;
    assert!(status.success(), "writer exited with {status}");
    let mut store = RedisStore::new(&url, &namespace, 1)?;
    let now = server_time(&url)?;
    assert_eq!(store.take("pending", now).await?, Some(vec![7]));
    let stored = key.clone();
    let replay = tokio::task::spawn_blocking(move || store.check_and_store(stored, now + LIFETIME));
    assert!(matches!(
        replay.await?,
        Err(SamlError::ReplayDetected { key: duplicate }) if duplicate == key
    ));
    Ok(())
}
