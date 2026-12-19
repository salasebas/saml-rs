# What the web adapters share

Use [saml-rs-web](src/lib.rs) inside the workspace for three browser operations.
It has no framework dependency. It uses the same `getrandom`, `url`, and
`saml-rs` as the adapters and enables no core features. Keep it unpublished.

- Call `token` separately for RelayState and the browser secret. Each call
  produces 32 random bytes as 64 lowercase hex digits. Axum also uses the
  encoder for its pending keys.
- Pass the configured public URL and the decoded path to `local_return`.
  A path must start with a single slash and contain no backslash or control
  character. [URL resolution](https://docs.rs/url/2.5.9/url/struct.Url.html#method.join)
  can remove dot segments. Check the resulting origin and leading slashes
  again before saving the target.
- Validate the POST destination first. Use `post_csp` with that URL for the
  Content Security Policy. It restricts form submission to the destination
  origin and permits the auto-submit script by its hash.

Local copies cost no workspace dependency, but every fix to these rules
would need four edits. A public core API would commit
all users to browser policy. A shared handler would need to reconcile the
different failure and storage contracts below.

## Where the responsibilities differ

The core already [checks binding parameters](../../src/binding/parameters.rs),
validates messages, determines replay claims, and supplies binding headers.
[PostForm](../../src/browser/forms.rs) owns HTML escaping, the script, and its
hash. Each adapter passes the original Redirect query or ordered POST fields
to the core. The host decides trust, account access, and session lifetime.

| Responsibility | Axum | Actix Web | Rocket |
| --- | --- | --- | --- |
| Browser correlation | [Attempt](../saml-rs-axum/src/pending.rs) checks lowercase tokens and duplicate cookies. It hashes connection, mount, peer, callback, relay, and secret. | [Pending](../saml-rs-actix-web/src/pending.rs) rejects duplicate cookies and looks up the relay and secret together. | [Pending](../saml-rs-rocket/src/sp.rs) reads CookieJar, looks up the secret, then checks relay and age before removal. |
| Pending state | [`in_memory()`](../saml-rs-axum/src/config.rs) holds 4,096 attempts across flows. The default lifetime is ten minutes. Serialized snapshots support custom stores and Redis. | Separate maps hold 4,096 logins and 4,096 logouts for five minutes. Share web::Data across workers. | Separate maps hold 1,024 of each for five minutes in managed state. |
| Replay | [Runtime](../saml-rs-axum/src/runtime.rs) accepts a shared cache. The SP stores up to 65,536 keys with `in_memory()`. | [Each role](../saml-rs-actix-web/src/lib.rs) shares 16,384 entries in process. | [Each role](../saml-rs-rocket/src/lib.rs) locks a process-local cache of 10,000 entries. |
| Return path | [HTTP helpers](../saml-rs-axum/src/http.rs) reject duplicates, U+FFFD, and paths over 4,096 bytes. They recheck stored URLs. | [Sp::login](../saml-rs-actix-web/src/sp.rs) takes the first value, allows U+FFFD, and limits paths to 4,096 bytes. | [login](../saml-rs-rocket/src/sp.rs) rejects duplicates and U+FFFD. The query guard limits input to 8,192 bytes and 32 parts. Rocket parses the result as a URI reference. |
| POST delivery | [outbound](../saml-rs-axum/src/http.rs) builds an HTML response. SP loopback HTTP needs opt-in. | [outbound](../saml-rs-actix-web/src/lib.rs) requires HTTPS for POST and appends headers to HttpResponse. | [Delivery](../saml-rs-rocket/src/lib.rs) permits loopback HTTP and sets headers in a responder. |
| ACS failure | [The ACS](../saml-rs-axum/src/login.rs) clears consumed cookies on failure. [Error](../saml-rs-axum/src/error.rs) normally renders protocol failures with 200, no-store, and a request ID. | [Sp::acs](../saml-rs-actix-web/src/sp.rs) maps refusals to 403 and other verification errors to 400. It appends the clearing cookie when the host returns a response. | [VerifiedLogin](../saml-rs-rocket/src/sp.rs) ends routing on error. Rocket discards cookie changes on catcher paths. |
| SP logout | [finish_logout](../saml-rs-axum/src/logout.rs) checks PartialLogout on success and error. It warns instead of running the completion handler. | [Sp::slo](../saml-rs-actix-web/src/sp.rs) returns 403 for Success with PartialLogout and 400 on core errors. | [slo](../saml-rs-rocket/src/sp.rs) discards the completed status. Success with PartialLogout still displays Signed out. |

All three consume a matching attempt before SAML verification. A failed
verification requires a new start even when a cookie remains. Pending state
does not replace the core's replay cache. The one-hour fallback for logout
responses is configurable on the Axum SP and fixed in the other two.

## What the browser suite does not prove

The [same nine cases](../../examples/e2e/adapters.md) passed before and after
extraction on each real server with PySAML2 in both roles. The extra
[Actix race](../../examples/e2e/actix.spec.ts) also passed both times.
The [Axum host](../saml-rs-axum/examples/contract.rs) maps RequestDenied to
403 and overrides logout completion. These results describe those hosts.

Actix Web and Rocket both mount under a prefix and deliver a verified login.
They lack the following Axum adapter capabilities.

- [SP configuration](../saml-rs-axum/src/config.rs) accepts an existing
  SpConfig, a separate entity ID, signed metadata, a connection key, and
  a clock. [Login](../saml-rs-axum/src/login.rs) carries an operation ID and
  supports per-request options such as fresh authentication, subject, and
  requested context. It also supports a separate unsolicited ACS.
- [SP and IdP routes](../saml-rs-axum/src/idp.rs) support POST and SimpleSign
  requests, SimpleSign responses, and request and response artifacts with
  SOAP resolution. Axum can select among response bindings and answer
  protocol refusals before asking the host. Actix checks for a published
  HTTPS POST ACS before the decision. Rocket builds the answer after it.
- [Logout routes](../saml-rs-axum/src/logout.rs) check Origin on local starts,
  handle inbound IdP logout, support POST and SimpleSign, and allow a local
  return path and custom completion page. The SP can consult outstanding
  logouts before accepting login. The other hosts own local revocation and
  start only Redirect logout.
- [Tenant routing](../saml-rs-axum/src/tenants.rs), [live IdP replacement](../saml-rs-axum/src/lib.rs),
  shared stores, [diagnostics](../saml-rs-axum/src/diagnostics.rs),
  [SP events](../saml-rs-axum/src/event.rs), and custom error pages are
  separate capabilities. The Axum SP also exposes concurrency, skew,
  pending lifetime, replay retention, and body limits.
- Axum checks the callback path and rejects POST queries, encoded bodies,
  and repeated content types. It bounds form fields and body read time.
  Actix delegates extraction to the host's ordered form extractor.
  Rocket checks the method, path, content type, and body limit and accepts
  exactly two fields. Neither has Axum's per-connection blocking work limit.

## Decision for Warp

Reuse the three operations above and the core's public binding and validation
APIs. Keep filters, body limits, ordered form extraction, cookie handling,
pending storage, and rejection recovery in Warp. A refused callback must
never fall through to a handler that grants access. Test that property with
composed routes. Run the same independent browser suite with a Warp host.

The [Warp host](../saml-rs-warp/README.md) runs the nine cases against
PySAML2. Its [composition test](../saml-rs-warp/examples/warp_contract/tests.rs)
also covers permissive fallback routes and recovery.
