# Test a shared replay cache

Run this check when several processes can accept the same SSO response.
Each process must see the keys the others store. A mutex around one client
cannot test that property.

## Run the SQLite test

Install the `sqlite3` shell with [UPSERT](https://sqlite.org/lang_upsert.html)
support (SQLite 3.24.0 or later). Run this command at the repository root.

```sh
cargo test --locked -p saml-rs --test external_replay_cache -- --ignored
```

The test runs on request because it starts a separate SQLite process for
each operation. All processes open the same temporary database file.
[SQLite serializes writes](https://sqlite.org/isolation.html), so one
conditional insert can claim a missing key or replace an expired one.

## Check your implementation

Copy the [test](../tests/external_replay_cache.rs) into your integration
tests. Replace `Sqlite` and the test setup with two independent clients
of your store. Use an empty test namespace. Give both clients the same
controllable clock, starting at the Unix epoch. The fixture uses whole
seconds and fixed identifiers. Keep production credentials and data out
of the test.

1. Run `concurrent_claims`. Both clients try to store the same assertion
   after a barrier. Exactly one must succeed in a healthy store. The other
   must return `ReplayDetected` for that assertion. Both must then refuse it.
2. Run `independent_deadlines`. Advance the store clock with the callback.
   The response expires at second 10, the session assertion at 20, and the
   other assertion at 30. Each key must remain live until its own deadline.
   A live duplicate still returns `ReplayDetected` when the new deadline
   has elapsed. A new assertion already at its deadline returns
   `ReplayCacheUnavailable`.
3. Make the store refuse the write of `response_id:_failed` before it commits.
   SQLite uses a [trigger](https://sqlite.org/lang_createtrigger.html)
   for this. Run `default_batch_failure` with a callback that removes the
   fault before the second client probes the keys.

The default `ReplayCache::check_and_store_sso` returns
`ReplayCacheUnavailable` and leaves the earlier assertion in place.
The second client can store the response but must refuse that assertion.
If your override promises a transaction, replace the last
`duplicate(b, &session)` in `default_batch_failure` with
`b.check_and_store(session, at(60))?;`. Both writes must then succeed
after rollback. Atomic rejection of each live duplicate is required.
Rollback of the whole batch is optional.

## Interpret the result

A pass shows what the two clients observed in this run. The deadline
checks also assume your store allows reuse at expiry and that a duplicate
does not extend retention. If your store retains keys longer, check reuse
at its documented cleanup time. Keep the checks before expiry.

A barrier cannot force a particular database schedule. Repeat the test
under contention. Test restart recovery, failover, clock differences, and
your production timestamp precision separately. The SQLite fixture is
test code. It does not validate a production deployment or exercise the
[SSO validation rules](conformance/metadata-and-replay.md#replay).
