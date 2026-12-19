# Check a Kellnr session after SAML login

Run the [Kellnr server](https://github.com/kellnr/kellnr/tree/a0540a99e352492136d7e4ff3d3e541c91c149d3)
with [saml-rs](https://github.com/salasebas/saml-rs/tree/210b643c978ed0a74c45c0f30f063116bad9125e)
as a path dependency. Compare the core with the Axum adapter from the same commit.
This local trial provides no evidence of upstream adoption,
independent security assessment or upstream endorsement.

## Run the trial

Use a disposable local environment. Anyone with access to the test IdP can
sign in as Alice. Keep port 17853 free. Never deploy the patched server or
reuse its credentials.

Use a full checkout with the pinned saml-rs commit. Install Bash, Git with
`clone --revision`, GitHub CLI, tar, Rust, Cargo, a C toolchain, CMake,
pkg-config, OpenSSL, curl with `--json`, ripgrep, SQLite, jq, and agent-browser
with Chromium. The local run used macOS, Rust 1.99.1, Git 2.50.1, and
agent-browser 0.45.1. Run from the saml-rs root.

```sh
bash interop/kellnr/run.sh
```

[The runner](run.sh) checks out Kellnr once and generates separate signing
keys for the SP and test IdP. It builds the [direct SP](direct.rs) first.
Then it adds `saml-rs-axum` by path and builds the [adapter SP](adapter.rs).
Each run starts Kellnr on loopback with a fresh SQLite database and browser.
An admin creates the non-admin account `alice` through the API and logs out.
The trial skips the frontend build.

The runner stops each server and closes its browser. Inspect
`app/direct/server.log` and `app/adapter/server.log` under the temporary
directory printed at startup. Delete that directory after the run to remove
the build, keys, cookies, and databases.

## Browser results

[The check](check.sh) reads the identity and admin flag from
`GET /api/v1/auth/state`. It checks the HTTP status of the protected
`GET /api/v1/users/me/tokens` and joins SQLite session rows to local users.
Each result below gives the identity, protected status, and session count.

| Step | Direct core | Axum adapter |
| --- | --- | --- |
| Before login | Anonymous, 401, 0 | Anonymous, 401, 0 |
| IdP returns RequestDenied (ACS 403) | Anonymous, 401, 0 | Anonymous, 401, 0 |
| Signed success for unlinked Bob (ACS 401) | Anonymous, 401, 0 | Anonymous, 401, 0 |
| Signed success for Alice | alice, 200, 1 | alice, 200, 1 |
| Local POST to `/api/v1/auth/logout` (200) | Anonymous, 401, 0 | Anonymous, 401, 0 |
| Repeat Alice's callback after logout (ACS 400) | Anonymous, 401, 0 | Anonymous, 401, 0 |

In both runs, curl sent the same saved Kellnr cookie to the protected
endpoint before logout (200) and after logout (401). For the replay,
curl sent Alice's original form fields with the browser cookies saved
before the first submission, excluding the test scenario selector.
This checks that a consumed attempt cannot start another session.
It does not isolate the replay cache from request correlation.

## What the host writes

The [patch](routes.patch) merges the trial routes into Kellnr's Axum router.
The [shared code](trial.rs) lives in `kellnr-web-ui` because its session
helper is private. Only a verified `alice@example.test` maps to `alice`.
Kellnr looks up the account and calls the same `create_session_jar` as
[password login](https://github.com/kellnr/kellnr/blob/a0540a99e352492136d7e4ff3d3e541c91c149d3/crates/web-ui/src/user.rs#L351-L374)
and the [OIDC callback](https://github.com/kellnr/kellnr/blob/a0540a99e352492136d7e4ff3d3e541c91c149d3/crates/web-ui/src/oauth2.rs#L400).
Kellnr controls access, issues its own cookie, and handles local logout.

| Responsibility | Direct core | Axum adapter |
| --- | --- | --- |
| Start and callback | Mount two handlers, render POST, extract ordered form pairs | Merge `saml.routes(complete)` and extract `VerifiedLogin` |
| Correlation | Store one pending request and compare a private cookie nonce | The adapter stores attempts and binds each to a browser cookie |
| Replay | Pass a shared `InMemoryReplayCache` to `finish_login` | Select `in_memory()` for attempts and replay protection |
| IdP denial | Inspect the core error status | Use `on_error` to preserve 403 instead of the default 200 failure page |

Chromium submitted the adapter's first POST automatically. The direct
flow needed **Continue**. Both used **Continue** for the IdP response.

## Packaging recommendation

Keep the adapter as an unpublished pilot and retain the direct example.
The SP module shrank from 111 lines to 34, including imports and excluding
the shared fixture and session code. The adapter also supports separate
pending attempts where the control has one slot. Those benefits make a
strong case for reuse. Neither path needed a new public API.

This trial used Axum 0.8.9. Publishing would commit maintainers to support
Axum version compatibility, browser cookie policy, and store behavior.
Revisit publication when an independent host wants to use the routes
and can review the API against its deployment. This single-process,
same-origin trial leaves cross-site cookies, external metadata trust,
distributed stores, certificate rotation, and SAML Single Logout untested.
Both peers read metadata generated in the test process.
