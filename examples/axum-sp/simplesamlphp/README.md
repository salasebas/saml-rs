# Test the Axum SP with SimpleSAMLphp

Run locally only. The test account and signing keys are public.

Install Rust, Bash, Docker Compose, and Node.js 24 with npm. Leave ports
3499 and 8499 free. From the repository root, run

```sh
examples/axum-sp/check-simplesamlphp
```

On Linux, add `--with-deps` if Chromium needs system libraries.

Expect two tests to pass. SimpleSAMLphp 2.5.2 verifies signed login requests
over HTTP-Redirect and HTTP-POST. Axum verifies the signed response and
shows `alice@example.com` as the NameID and `alice.work@example.com` as the
email from `mail`.

**Sign out** removes the Axum session and starts Single Logout. When
Chromium revisits `/`, SimpleSAMLphp asks for the password again.

Press Ctrl-C to stop early. The command streams both logs and stops both
servers on exit. Docker and Playwright keep their caches.

The check runs outside Cargo tests and CI. It took 6 seconds on macOS
with warm caches. For CI, run it on pull requests that change the Axum SP
or `examples/e2e/`. Allow time for the Rust build and downloads.
