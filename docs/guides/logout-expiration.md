# Logout expiration

`IdentityProvider::start_slo` always sets `NotOnOrAfter` on the
`LogoutRequest`. The IdP adds its issuance lifetime to the request's
`IssueInstant`. The default is five minutes. Changing
`IdpConfigBuilder::issuance_lifetime` also changes how long new assertions
remain valid.

The sender's role determines whether the request needs a deadline.
SAML Core §3.7.1 and the protocol schema make the attribute optional in
general. Core §3.7.3.2 requires it when the sender is a session authority,
as the IdP is here. The SP acts as a session participant and omits it.

Core also recommends that the request expire no earlier than the session's
most recent assertion. With the same issuance lifetime, a later request
expires no earlier than an assertion the IdP generated. `start_slo` never
receives the previous assertion, so it cannot check this ordering for a
different lifetime, a custom assertion, or a proxied assertion.

With a replay cache, the receiver treats a request as expired 24 hours after
its `IssueInstant`, even when `NotOnOrAfter` is later. This bounds how long
the cache keeps the request `ID`. Generate each request when you send it.
[`ReplayPolicy::NoCache`](../conformance/single-logout.md#logout-deadline-policies)
keeps the whole `NotOnOrAfter` window.

See [Single Logout](single-logout.md) for both roles.
