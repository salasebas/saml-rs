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

## Finish an SP login with an async database client

Keep session creation in the request handler. Run the whole synchronous SP
operation on a blocking worker. Inside `check_and_store_sso`, wait for the
shared store to confirm every write. Returning success when you queue the
batch can let two handlers accept the same assertion.

This adapter handles only the SSO batch for an HTTP-POST response. Pass a
closure that owns a database client and returns its commit future. The
example uses [Tokio 1.54.2](https://docs.rs/tokio/1.54.2/tokio/task/fn.spawn_blocking.html)
with the `rt-multi-thread` feature.

```rust
use saml_rs::{ReplayCache, ReplayKey, SamlError};
use std::{future::Future, time::SystemTime};

type Entry = (ReplayKey, SystemTime);
struct PostCache<F>(F);

impl<F, Fut> ReplayCache for PostCache<F>
where
	F: FnMut(Entry, Vec<Entry>) -> Fut,
	Fut: Future<Output = Result<(), SamlError>>,
{
	fn check_and_store(&mut self, _: ReplayKey, _: SystemTime) -> Result<(), SamlError> {
		Err(SamlError::Unsupported("expected an SSO batch".into()))
	}

	fn check_and_store_sso(
		&mut self,
		response: Entry,
		assertions: Vec<Entry>,
	) -> Result<(), SamlError> {
		tokio::runtime::Handle::current().block_on((self.0)(response, assertions))
	}
}
```

Move the owned login inputs and the `commit` closure into the worker.
Use an `Arc<ServiceProvider>` to share the SP. Build the validation
context there so it borrows the cache only for the call. Handle both
the worker error and the SAML error before you create a session.

```rust
let session = tokio::task::spawn_blocking(move || {
	let mut cache = PostCache(commit);
	let validation = SamlValidationContext::new(
		SystemTime::now(),
		ReplayPolicy::RequireCache(&mut cache),
	);
	sp.finish_sso_with_outstanding_logout(&idp, &pending, input, validation, &logouts)
}).await??;
```

Use the same pattern with `accept_unsolicited_sso_with_outstanding_logout`
for IdP-initiated login. Supply the current outstanding logouts for the
issuer. The SP checks for a match before storage. It still records the
batch on a match. A storage error takes precedence over
`AssertionMatchesOutstandingLogout`. Neither error permits a session.
Coordinate session creation with logouts that arrive during the write.
The SP sees only the records you pass in.

- Claim each key atomically across all clients. Keep its own absolute
  deadline, including fractional seconds. Return `ReplayDetected` for a
  live duplicate. Fail with `ReplayCacheUnavailable` if a new assertion
  expires before storage or you cannot confirm the write.
- For all-or-nothing storage, commit the assertions and response in one
  transaction. For separate writes, store the session assertion first,
  then the other assertions, and the response last. Leave
  earlier claims intact on failure. The replay transaction does
  not include your application session.
- Bound concurrent workers and set database timeouts. Keep the runtime
  running. Never call the adapter on an async task or exhaust the same
  blocking pool the database client needs to make progress.

### What cancellation changes

Dropping the wait for a started worker leaves it running. Discard its
result. A timeout or lost reply can leave committed keys. Never delete
them to retry the login. Start a fresh SSO exchange.

An async SP operation could free the worker during database I/O. It would
need to keep the validated session private, await the same batch, then
apply the same logout result. Cancellation before dispatch could skip
the write. After dispatch, cancellation still cannot guarantee rollback.
A temporary cache that returns success before shared storage lets a
session escape if any caller skips the second step. Keep the synchronous
adapter unless waiting workers limit throughput.
