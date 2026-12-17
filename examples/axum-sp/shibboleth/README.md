# Test the Axum SP with Shibboleth IdP

Run locally only. The SP signing key and Alice's password are public.

Install Rust, Bash, Docker, OpenSSL 3 or later, and Node.js 24 with npm. Leave ports 3047, 9447 and
8447 free. From the repository root, run

```sh
examples/axum-sp/check-shibboleth
```

On Linux, add `--with-deps` if Chromium needs system libraries.

Expect four tests to pass. In the first two, Axum sends a signed login request over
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

## Request artifacts

The other two tests run a separate [Rust SP](../examples/request_artifact.rs).
Playwright serves its redirect or form and forwards the browser's ACS POST
to the same process. Shibboleth IdP 5.3.0 with OpenSAML Java 5.3.0 completes
both logins. Look for two `Artifact|POST` successes in the IdP log.

The installer omits the HTTP-Artifact SSO URL from IdP metadata. The
Dockerfile adds it and enables `shibboleth.Metadata.Index.SAMLArtifact`
on the filesystem provider that reads the trusted SP metadata. Without
that secondary index, the IdP cannot identify the SP from the artifact
and fails before sending SOAP.

The SP always signs the request and advertises `AuthnRequestsSigned`.
The fixture disables assertion encryption and enables response signing.
The Rust SP requires a signed response, checks it against the pending
request with `finish_sso`, and returns Alice's persistent NameID. It also
checks that `RelayState` round-trips as `login+a&b`.

The IdP calls `https://host.docker.internal:9447/ars/7` over mutual TLS.
Allow Docker to reach that port on the host. The script publishes a
temporary server certificate in SP metadata. The Node HTTPS listener
requires the IdP's default client credential (its signing certificate).
Only the browser ignores certificate errors. The listener passes the
authenticated SOAP request to Rust over a private pipe. Rust checks the
original request ID and XML signature element, then repeats the same
resolve locally and checks that the store withholds the request.

### Route callbacks to the issuing process

For two SP workers, route the default path `/ars/0` to worker A and
`/ars/7` to worker B. Have each worker issue only its own index and
serialize access to its own `IssuedRequestArtifacts`. The test runs B
and rejects any callback to A. Browser affinity can route the ACS POST
back to B, but the IdP makes its own SOAP connection without the browser
cookie. Sending that connection to A loses access to B's pending artifact.
