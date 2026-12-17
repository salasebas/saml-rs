# Sign in and log out with Spring Security and the Rust IdP

Run these commands from the repository root with Cargo and Docker. The image
build downloads Spring Security 7.2.0 and its dependencies from Maven Central
and Shibboleth. The test runs the container without network access.

```sh
docker build -t saml-rs-spring:7.2.0-slo interop/spring
cargo test --test spring -- --ignored
```

Use the same image to [compare session selection](selection.md).

Expect one passing test. Rebuild the image after changing the Java peer or
its dependencies. Ordinary Cargo runs skip this test because it needs Docker.

[Spring's own test](https://github.com/spring-projects/spring-security/blob/7.2.0/saml2/saml2-service-provider/src/opensaml5Test/java/org/springframework/security/saml2/provider/service/authentication/OpenSaml5AuthenticationProviderTests.java#L466-L473)
creates the encrypted assertion with OpenSAML. Here the Rust IdP starts
login and signs a response containing an encrypted assertion. The test
passes the HTTP-POST field to Spring through standard input. Spring decodes
it and authenticates the XML with `OpenSaml5AuthenticationProvider`.
The IdP signs with the synthetic key under `tests/fixtures/key/idp`.
The SP decrypts and signs with the key under `tests/fixtures/key/sp`.

Spring Security 7.2.0 with OpenSAML 5.2.3 authenticated the NameID `alice`
and returned `alice@example.com` for `mail` and both `reader` and `editor`
for `role`. The IdP initiates login, so there is no login request to match.

## Check Redirect logout

Spring's [logout integration test](https://github.com/spring-projects/spring-security/blob/7.2.0/config/src/test/java/org/springframework/security/config/annotation/web/configurers/saml2/Saml2LogoutConfigurerTests.java#L435-L455)
checks the final redirect. The [default logout configuration](https://github.com/spring-projects/spring-security/blob/7.2.0/config/src/main/java/org/springframework/security/config/annotation/web/configurers/saml2/Saml2LogoutConfigurer.java#L389-L450)
selects the OpenSAML 5 resolver and validator. This test sets both logout
bindings to Redirect. Spring's [resolver](https://github.com/spring-projects/spring-security/blob/7.2.0/saml2/saml2-service-provider/src/main/java/org/springframework/security/saml2/provider/service/web/authentication/logout/BaseOpenSamlLogoutRequestResolver.java#L178-L201)
signs the query for Redirect and signs the XML for POST.

The Spring logout handler saved the request in a mock servlet session.
The Rust IdP verified the original query with `receive_slo` and matched
Alice's session index to the one it issued at login. It returned a signed
`Success` response with `respond_slo`.

Spring's [validator](https://github.com/spring-projects/spring-security/blob/7.2.0/saml2/saml2-service-provider/src/main/java/org/springframework/security/saml2/provider/service/authentication/logout/BaseOpenSamlLogoutResponseValidator.java#L54-L144)
rejected the same response with the SP certificate in place of the IdP
certificate and with a different pending request. The second check matters
because Spring accepts a missing `InResponseTo`. With the original session
and verification key, the response filter invoked the success handler and
the servlet response redirected to `/login?logout`.
