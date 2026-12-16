# Test the Axum IdP with PySAML2

Run locally. Anyone with the test keys can sign messages.

Install Rust, Bash, Node.js 24 with npm, [uv](https://docs.astral.sh/uv/),
and `xmlsec1` with OpenSSL support. On macOS, run `brew install libxmlsec1`.
On Debian, install `xmlsec1` and `libxmlsec1-openssl`.

Free ports 3100 and 3101. From the repository root, run

```sh
examples/axum-idp/check-pysaml2
```

On Linux, add `--with-deps` if Chromium needs system libraries.
uv installs Python 3.13.18, PySAML2 7.5.4, and Flask 3.1.2.

Expect two tests to pass. Chromium checks Alice's NameID and mapped
`mail`, then verifies that declining a fresh login leaves the browser signed out.

Press Ctrl-C to stop early. Playwright stops both servers on exit.
The browser and dependencies stay cached.

This check runs outside Cargo tests and CI. On macOS it took 3.1 seconds
with warm caches. For a cold CI run, allow extra time for downloads
and the Rust build, which took 16 seconds locally.
