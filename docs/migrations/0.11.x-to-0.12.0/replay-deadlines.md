# Check message age and replay storage

The replay record of an assertion, or of a `LogoutRequest` with
`NotOnOrAfter`, now lasts at most 48 hours plus the clock-skew allowance.
Previously, a trusted peer could keep these records until the year 9999 and
fill the cache. Records that follow `with_replay_retention` or a maximum
request age keep the duration that you set. A record that a store already
holds keeps the expiry it was written with.

| Message | Previously | Now |
| --- | --- | --- |
| Assertion with a bearer confirmation | Accepted until `NotOnOrAfter` | Accepted until `NotOnOrAfter` or 24 hours after the assertion's `IssueInstant`, whichever is earlier |
| `LogoutRequest` with `NotOnOrAfter`, received with a replay cache | Accepted until `NotOnOrAfter` | Accepted until `NotOnOrAfter` or 24 hours after its `IssueInstant`, whichever is earlier |
| Either message, when that deadline is more than 48 hours ahead | Accepted | Refused |
| `Response` with more than 16 assertions | Accepted | Refused |

Clock skew still extends each expiry. The 48-hour check ignores skew.
An IdP can still set a distant `NotOnOrAfter` if it delivers the assertion
within the acceptance window.

`NotOnOrAfter` applies alone to a message whose `IssueInstant` the runtime
cannot compare with the clock, such as one at `24:00:00Z`. The 48-hour check
still refuses a distant one.

## Handle the refusals

| Cause | Error |
| --- | --- |
| Assertion older than 24 hours, or issued more than 24 hours ahead with a far deadline | `SamlError::SubjectConfirmationInvalid` with `SubjectConfirmationReason::TimeWindowInvalid` |
| With a replay cache, a bearer deadline more than 48 hours ahead on another assertion in the response, or on a second confirmation of the accepted assertion | `SamlError::TimeWindowInvalid` with `TimeWindowField::ReplayExpiration` |
| With a replay cache, `LogoutRequest` with `NotOnOrAfter` that is older than 24 hours | `SamlError::LogoutRequestRefused` with `LogoutRequestRefusalReason::Expired` |
| The same request with the asynchronous marker, in `receive_slo_with_async` | `SamlError::TimeWindowInvalid` with `TimeWindowField::LogoutRequestNotOnOrAfter` |
| With a replay cache, `LogoutRequest` with `NotOnOrAfter` whose deadline is more than 48 hours ahead | `SamlError::TimeWindowInvalid` with `TimeWindowField::LogoutRequestIssueInstant` |
| More than 16 assertions | `SamlError::LimitExceeded` with `ResourceLimit::ResponseAssertions` |

## Upgrade

1. If a queue or a test sends stored messages, generate each message when you
   send it. Give test fixtures an `IssueInstant` within 24 hours of the
   validation instant.
2. If you must honour an older `LogoutRequest`, receive it with
   `ReplayPolicy::NoCache`. Its `NotOnOrAfter` then applies alone, and your
   application must tolerate a repeated request.
3. If several IdP connections share one replay cache, give each connection its
   own. A trusted IdP can still fill its cache until the records expire, and a
   full cache refuses every login that uses it. With `RedisStore`, use one
   namespace per connection. Namespaces share the memory of their Redis
   instance, so use separate instances when one IdP must not affect another.
   Follow the next section to keep live records.

## Upgrade replicas that share a replay store

Skip this section unless a peer writes a `NotOnOrAfter` that is more than 24
hours after the `IssueInstant` of the same assertion or `LogoutRequest`.

The previous release accepts such a message until its `NotOnOrAfter`. An
upgraded replica keeps its record only until 24 hours after the
`IssueInstant`, plus the clock-skew allowance. From then on, a replica of the
previous release that uses the same store accepts the message again.

Upgrade all replicas that share a store together. Avoid a rollback while
these messages remain valid. An older replica can accept a message again
after the upgraded replica's record expires.

## Move a connection to its own replay store

A new store does not know the messages that the old store has recorded, and
another Redis namespace is a new store. Keep the old store in use until the
records it holds now have expired:

1. Upgrade every replica with the old store in place.
2. Give the connection a `ReplayCache` that passes each call to the old store
   first and, if that succeeds, to the new one. Return the first error.
3. When every replica uses that cache, find the latest expiry among the
   records that the old store holds at that moment. Each later record is in
   both stores.
4. Remove the old store from that connection after that expiry.

If you cannot read the expiries from the store, use these bounds for step 3.
A record that an upgraded replica wrote for a `Response`, an assertion, or a
`LogoutRequest` with `NotOnOrAfter` expires within 48 hours plus the
clock-skew allowance. A record of these kinds from before the upgrade expires
at a deadline that the sender chose, which can be years ahead. Every other
record follows the replay retention or the request age window that you set.

Long-lived records can keep the old store full for years. If it fills up,
step 2 rejects new requests. Removing the store or deleting records early
can let a still-valid message through twice.
