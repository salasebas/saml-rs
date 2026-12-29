# Handle overload before session revocation in Axum

Previously, `Saml::logout` and `Saml::logout_routes` called your local
handler before checking capacity. A local-only logout could succeed while
all slots were busy. A federated logout could return `Error::Busy` after
revoking the session.

The adapter now reserves a slot before calling your handler, even when
the handler would return `LocalLogout::local()`. On `Error::Busy`, the
session remains active. Keep the session cookie and offer to retry the
logout POST. Show a signed-out page only after logout succeeds.

For login and logout callbacks, retry the same request on `Error::Busy`
while the attempt is valid. Use `on_error` to distinguish this case from
storage failures that also return HTTP 503. A storage failure can leave
the outcome of a write unknown.

Set deadlines on application I/O. The connection now holds a slot during
revocation and [a separate slot](artifact-replay-cache.md) during artifact
resolution. If a callback starts another operation
on the same connection, it needs a second slot. With `concurrency(1)`,
defer that operation until the first one finishes. The default limit
remains eight.
