# Test a shared replay cache

Run the [test](../tests/external_replay_cache.rs) with `sqlite3` 3.24 or later.

```sh
cargo test --locked -p saml-rs --test external_replay_cache -- --ignored
```

To test your store, replace `Sqlite` with two independent clients of an
empty test database. Start their shared clock at the Unix epoch.

1. Race both clients for one assertion. Exactly one must succeed.
   The other must return `ReplayDetected` for that key.
2. Advance the clock. The response and two assertions expire at seconds
   10, 20, and 30. Check each key just before expiry and again at reuse.
   If cleanup runs later, adjust only the reuse checks.
3. Fail the write of `response_id:_failed` before commit. Expect
   `ReplayCacheUnavailable`. Clear the fault in the `restore` callback.
   The default batch keeps the earlier assertion. The response remains free.

Each client must reject live duplicates atomically. Batch rollback is optional.
If your cache promises rollback, replace `duplicate(b, &session)` in
`default_batch_failure` with `b.check_and_store(session, at(60))?;`.
Both keys must be available.

A pass covers the observed interleaving. Test recovery and failover separately.
