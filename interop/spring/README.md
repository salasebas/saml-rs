# Authenticate a Rust IdP response with Spring Security

Run these commands from the repository root with Cargo and Docker. The image
build downloads Spring Security 7.2.0 and its dependencies from Maven Central
and Shibboleth. The test runs the container without network access.

```sh
docker build -t saml-rs-spring:7.2.0 interop/spring
cargo test --test spring -- --ignored
```

Use the same image to [compare session selection](selection.md).

Expect one passing test. Rebuild the image after changing the Java peer or
its dependencies. Ordinary Cargo runs skip this test because it needs Docker.

[Spring's own test](https://github.com/spring-projects/spring-security/blob/7.2.0/saml2/saml2-service-provider/src/opensaml5Test/java/org/springframework/security/saml2/provider/service/authentication/OpenSaml5AuthenticationProviderTests.java#L466-L473)
creates the encrypted assertion with OpenSAML. Here the Rust IdP starts
login and signs a response containing an encrypted assertion. The test
decodes the HTTP-POST field and passes the original XML to Spring's
`OpenSaml5AuthenticationProvider` through standard input. It uses separate
test keys for signing and decryption.

Spring Security 7.2.0 with OpenSAML 5.2.3 authenticated the NameID `alice`
and returned `alice@example.com` for `mail` and both `reader` and `editor`
for `role`. The test covers the authentication provider. It skips the
servlet filter and request correlation because the IdP initiates login.
