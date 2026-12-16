# Check the Axum IdP with PySAML2

Use only the local test accounts and keys. Anyone with this repository
can sign messages with those keys. The account buttons accept any visitor.

Install the repository's Rust toolchain, Bash, Node.js 24 with npm,
[uv](https://docs.astral.sh/uv/guides/scripts/) and the `xmlsec1` executable
with OpenSSL support. On macOS run `brew install libxmlsec1`. On Debian
install `xmlsec1` and `libxmlsec1-openssl`. Check with `xmlsec1 --version`.

Leave ports 3100 and 3101 free. Stop the Ruby example first. From the
repository root run

```sh
examples/axum-idp/check-pysaml2
```

On Linux, append `--with-deps` to install Chromium's system dependencies.
This can require root privileges. The command uses the shared Playwright
setup in `examples/e2e`. uv supplies Python 3.13.18, PySAML2 7.5.4 and
Flask 3.1.2 in an isolated environment.

Playwright pipes the SP metadata to Axum. The SP reads Axum's metadata
from the local server and sends a signed AuthnRequest over HTTP-Redirect.
The SP checks the browser session and RelayState before it passes the
POST response and pending request ID to PySAML2. The
[SP configuration](https://pysaml2.readthedocs.io/en/latest/howto/config.html)
requires a signed response and a signed assertion for login.
PySAML2 reads `mail` with the unspecified NameFormat. The SP maps it to the local
attribute `email` with a PySAML2 attribute converter.

Chromium selects Alice and checks that the session shows
`alice@example.com` for both NameID and mail. A fresh browser context
declines a second request. The SP must return HTTP 403 with
`RequestDenied`, then HTTP 401 at `/me`.

## Cleanup and CI cost

Playwright stops both servers on exit. Press Ctrl-C to stop a run early.
The pending request and session signing key disappear with the SP.
The Rust build, uv environment, browser cache and `examples/e2e/node_modules`
remain for reuse.

This opt-in check adds no time to Cargo tests or CI. A separate CI job
would need one Rust build, Python packages, xmlsec1 and headless Chromium.
Budget a few seconds with warm caches. On macOS the command took 3.1 s
with dependencies cached, including 1.8 s for Playwright. A cold runner
also pays for downloads and compilation. The local Rust build alone took
16 s. Run this check separately from other examples that use the same ports.
