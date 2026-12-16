# Test the Axum SP with PySAML2

Run locally. The signing keys are public. Alice needs no password.

Install Rust, Bash, Node.js 24 with npm, [uv](https://docs.astral.sh/uv/),
and `xmlsec1` with OpenSSL support. On macOS, run `brew install libxmlsec1`.
On Debian, install `xmlsec1` and `libxmlsec1-openssl`.

Free ports 14980 and 14981. From the repository root, run

```sh
examples/axum-sp/check-pysaml2
```

On Linux, add `--with-deps` if Chromium needs system libraries.
uv installs Python 3.13.18, PySAML2 7.5.4, and Flask 3.1.2.

Expect two tests to pass. PySAML2 verifies signed requests over
HTTP-Redirect and HTTP-POST. Axum checks the signed response and shows
Alice's NameID, `alice@example.com`, and her mail, `alice.work@example.com`.
The SP reads `urn:oid:0.9.2342.19200300.100.1.3` with the `uri` NameFormat.

**Sign out** ends the local session and starts Single Logout. Playwright
checks that the IdP session ends and that reopening `/` prompts for sign-in.

Press Ctrl-C to stop early. Playwright stops both servers on exit.
The command deletes the temporary IdP metadata. Dependencies stay cached.

The check runs outside Cargo tests and CI. It took 6.7 seconds on macOS
with warm caches. Allow extra time for downloads and the Rust build.
In CI, run it on demand or when a pull request changes the SP or `examples/e2e/`.
