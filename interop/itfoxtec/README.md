# Resolve a signed ITfoxtec artifact response

Run once from the root of a disposable checkout with Docker and cached
Cargo dependencies. The command adds a test to reuse the artifact login
setup. Discard the checkout afterwards.

```sh
docker build -t saml-itfoxtec:4.23.1 interop/itfoxtec
echo 'include!("../../interop/itfoxtec/login.rs");' >> src/tests/artifact_sso.rs
cargo test --offline --locked --lib itfoxtec_artifact_login -- --nocapture
```

Both runs returned the same NameID.

```text
plain user@example.com
header user@example.com
```

The Rust test IdP supplies the browser artifact. ITfoxtec supplies the SOAP
reply. A saved envelope would refer to an earlier pair of request IDs.
The generator takes the current AuthnRequest and ArtifactResolve IDs and
signs with the synthetic SP key pair in `tests/fixtures/key/sp`, which
the test IdP also uses. The SP requires a signed wrapper on the simulated
server-only TLS channel. Each run uses the same pending login with replay
caching disabled. The check covers neither HTTP transport nor artifact storage.

ITfoxtec 4.23.1's [ASP.NET Core IdP](https://github.com/ITfoxtec/ITfoxtec.Identity.Saml2/blob/4.23.1/test/TestIdPCore/Controllers/AuthController.cs#L69-L92)
copies the resolution ID to `InResponseTo`. Its
[artifact serializer](https://github.com/ITfoxtec/ITfoxtec.Identity.Saml2/blob/4.23.1/src/ITfoxtec.Identity.Saml2/Request/Saml2ArtifactResponse.cs#L29-L52)
serializes the inner message before signing the wrapper. To sign both,
`SignedLogin.ToXml` returns the response that ITfoxtec's
[POST binding](https://github.com/ITfoxtec/ITfoxtec.Identity.Saml2/blob/4.23.1/src/ITfoxtec.Identity.Saml2/Bindings/Saml2PostBinding.cs#L31-L54)
already signed.

The second run adds the optional header from the
[ITfoxtec binding test](https://github.com/ITfoxtec/ITfoxtec.Identity.Saml2/blob/4.23.1/UnitTest/ITfoxtec.Identity.Saml2.Tests/Bindings/Saml2ArtifactBindingTests.cs#L57-L75).
Its foreign `Body` and `Fault` elements must not displace the SOAP body.
The existing Rust round trip checks canonicalization with a Rust signer.
This check passes each generator's UTF-8 output unchanged to
`ArtifactResolution::finish`, then checks the session from `finish_sso`.
