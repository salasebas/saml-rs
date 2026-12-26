# Handle encrypted identifier refusals and retries

## Name identifier management

When both identifiers are encrypted, either decryption failure now yields
`Requester` alone. If you previously checked for `UnknownPrincipal`, handle
`Requester` without a subordinate code too. The receiver can still inspect
`reason()` and `decryption_error()` locally.

## Single logout

If the decrypted request exceeds the XML byte limit, `receive_slo` now
returns the authenticated request without a `NameID`. Handle it like any
other unreadable identifier. The built-in session matcher finds no match.
The byte limit on the incoming request still applies.

## Name identifier mapping

With `ReplayPolicy::RequireCache`, the IdP now stores the authenticated
request ID before it decrypts the source. Set a positive retention period
with `with_replay_retention`. Handle cache errors even for unreadable sources.

A repeated ID now returns `SamlError::ReplayDetected` during retention
even if the first attempt failed decryption or exceeded the work limit.
Use a fresh request ID after correcting the request. With
`ReplayPolicy::NoCache`, retries behave as before.
