# Check Keycloak back-channel logout

The [Axum trial](../../examples/e2e/keycloak.spec.ts) starts logout at
the SP and follows a browser redirect. Here a Keycloak administrator
ends Alice's session. Keycloak sends a signed SOAP request directly to
the SP and reads its signed reply on the same connection.

Run `interop/keycloak_slo/run` from the repository root with Docker,
Rust, jq, curl 7.71+ and Python 3.10+. Use an isolated development host.
Keycloak listens on loopback port 8080. Docker must reach the temporary
HTTP listener on host port 18550, which binds to all interfaces. The
trial lets Python return secure cookies over HTTP to the local realm.

The script imports a copy of the [Axum realm](../../examples/axum-sp/keycloak/realm.json)
into Keycloak 26.8.3. It keeps both signature requirements and the
[synthetic keys](../../examples/axum-sp/keys), sets `frontchannelLogout`
to false, sets `saml_single_logout_service_url_soap` and enables
IdP-initiated login as `trial`. Keycloak also
[tests signed SOAP replies](https://github.com/keycloak/keycloak/blob/26.8.3/testsuite/integration-arquillian/tests/base/src/test/java/org/keycloak/testsuite/saml/LogoutTest.java#L309-L337).

Python reads the session index from the login form for test setup.
Rust verifies the logout request with `SoapChannel::unattested()`,
checks Alice's NameID and consumes the single test session before
signing a Success response. The trial skips ACS validation and keeps
no replay cache. It tests logout only.

On the first login, Keycloak completed logout without a warning. On
the second, the listener returned the first signed reply unchanged.
Keycloak logged `Logout response contains wrong 'inResponseTo' value`.
Both calls logged session termination. That log alone cannot prove
acceptance. [SamlProtocol.java](https://github.com/keycloak/keycloak/blob/26.8.3/services/src/main/java/org/keycloak/protocol/saml/SamlProtocol.java#L828-L941)
checks the signature when required, then the issuer and request ID.
It does not check the SAML status, so the trial checks Success itself.
