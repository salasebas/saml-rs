# Test the Axum SP with Shibboleth IdP

Run locally only. The SP signing key and Alice's password are public.

Install Rust, Bash, Docker, and Node.js 24 with npm. Leave ports 3047 and
8447 free. From the repository root, run

```sh
examples/axum-sp/check-shibboleth
```

On Linux, add `--with-deps` if Chromium needs system libraries.

Expect two tests to pass. Axum sends a signed login request over
HTTP-Redirect or HTTP-POST. Shibboleth 5.3.0 signs the response.
Chromium checks Alice's persistent NameID and `alice@example.org` on
`/`. A second login reuses the IdP session without a password.

**Sign out** ends the local session first. Shibboleth ends its session
and returns the logout response to Axum in a hidden frame. Opening `/`
again prompts Alice for her password.

Press Ctrl-C to stop early. The command prints both logs, stops the SP,
and removes the container and temporary metadata. Docker and Chromium
keep their caches.

The check runs outside Cargo tests and CI. It took 15 seconds on macOS
with warm caches. Allow extra time for downloads and the Rust build.
In CI, run it on demand or when a pull request changes the SP or `examples/e2e/`.
