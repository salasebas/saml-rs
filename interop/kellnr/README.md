# Check a Kellnr session after SAML login

Run the [Kellnr server](https://github.com/kellnr/kellnr/tree/a0540a99e352492136d7e4ff3d3e541c91c149d3)
with [saml-rs](https://github.com/salasebas/saml-rs/tree/5379a1a4031e6c078a15ca8146e52531e71e3936)
as a path dependency. The trial tests application integration. It provides no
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

[The runner](run.sh) downloads Kellnr and build dependencies. It generates
separate signing keys and starts Kellnr on `127.0.0.1` with a fresh SQLite
database. It skips the frontend build. An admin creates the non-admin
account `alice` through the API and logs out before the browser opens.

[The browser check](check.sh) fails on any mismatch. Expect these results
in order. The protected operation is `GET /api/v1/users/me/tokens`. The
check reads only its HTTP status. It verifies identity through
`GET /api/v1/auth/state` and joins the session row to the local user.

| Step | Browser identity | Protected HTTP status | Session rows |
| --- | --- | --- | --- |
| Before login | Anonymous | 401 | 0 |
| IdP returns RequestDenied, callback returns 403 | Anonymous | 401 | 0 |
| IdP returns a successful response | alice | 200 | 1 for alice |
| Local POST to /api/v1/auth/logout returns 200 | Anonymous | 401 | 0 |

The runner stops Kellnr and closes the test browser on exit. Remove the
temporary directory printed at startup after you inspect `app/server.log`.
It contains the build, test keys, cookies, and database.

## How the adapter works

Kellnr's [password login](https://github.com/kellnr/kellnr/blob/a0540a99e352492136d7e4ff3d3e541c91c149d3/crates/web-ui/src/user.rs#L351-L374)
and [OIDC callback](https://github.com/kellnr/kellnr/blob/a0540a99e352492136d7e4ff3d3e541c91c149d3/crates/web-ui/src/oauth2.rs#L400)
already call `create_session_jar`. The [route patch](routes.patch) adds
a login start, a synthetic IdP, and an assertion consumer service under
`/api/v1/auth`. [The adapter](trial.rs) lives in `kellnr-web-ui` because
the session helper is private to that crate.

The browser submits both POST forms with **Continue**. Kellnr's content
security policy blocks inline auto-submit. The adapter binds one pending
request to a private cookie. It passes ordered form pairs to
`finish_login` with the recipient endpoint and an in-memory replay cache.
Only a validated `alice@example.test` maps to the existing `alice` account.
The adapter checks the SAML error status to distinguish a denial from
other failures. Kellnr owns the session, cookie, and local logout.

The public API covered this flow. The caller still has to retain pending
state across requests and coordinate the replay cache. The trial uses one
process and one login at a time. Both peers read metadata generated in
that process. The run leaves cross-site cookies, external metadata trust,
distributed state, certificate rotation, and SAML Single Logout untested.
