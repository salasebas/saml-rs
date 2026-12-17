# Test a shared replay cache

Run the [SQLite test](../tests/external_replay_cache.rs) with `sqlite3` 3.24 or later.

```sh
cargo test --locked -p saml-rs --test external_replay_cache -- --ignored
```

To test your store, replace the two `Sqlite` clients with independent clients
of the same empty test database. Start their shared clock at the Unix epoch.

1. In `concurrent_claims`, have both clients claim the same assertion at once.
   Exactly one must succeed. The other must return `ReplayDetected` for that key.
2. In `independent_deadlines`, advance the clock. The response expires at
   10 seconds and the assertions at 20 and 30 seconds. Check each key just
   before expiry and again at reuse. If cleanup runs later, adjust only the
   reuse checks. An elapsed assertion deadline returns `ReplayCacheUnavailable`
   unless the key is still live. A live duplicate returns `ReplayDetected`.
3. In `default_batch_failure`, make the write of `response_id:_failed` fail
   before commit. Expect `ReplayCacheUnavailable`. Clear the fault in `restore`.
   The default batch keeps the earlier assertion and leaves the response key free.

Each client must reject live duplicates atomically. Batch rollback is optional.
If your cache promises rollback, replace `duplicate(b, &session)` in
`default_batch_failure` with `b.check_and_store(session, at(60))?;`.
Both keys must be available.

For signed login requests and logout with a maximum age, also implement
`ReplayCache::check_and_store_live`. Check the store's clock in the same
transaction as the write. If the supplied deadline has passed or equals
the current time, return `SamlError::replay_expired()` without inserting
or changing the key. This also applies when the key is already live.
For a duplicate with a future deadline, return `SamlError::ReplayDetected`
and preserve the original deadline.
The [Redis tests](../crates/saml-rs-axum/tests/redis.rs) exercise these
cases against the server's clock. See the [test setup](../crates/saml-rs-axum/README.md#run-the-checks).

A pass covers only the order in which the clients ran. Test recovery and
failover separately.
