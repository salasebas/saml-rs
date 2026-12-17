# Compare session selection with Spring Security

Spring Security 7.2.0 [tests two signed assertions in one response](https://github.com/spring-projects/spring-security/blob/7.2.0/saml2/saml2-service-provider/src/opensaml5Test/java/org/springframework/security/saml2/provider/service/authentication/OpenSaml5AuthenticationProviderTests.java#L287-L296).
Its [default converter](https://github.com/spring-projects/spring-security/blob/7.2.0/saml2/saml2-service-provider/src/opensaml5Main/java/org/springframework/security/saml2/provider/service/authentication/OpenSaml5AuthenticationProvider.java#L896-L911)
reads attributes and session indexes from the first assertion. An application
that maps the `role` attribute to permissions could grant extra access if
another SP combined both assertions' roles.

## Reproduce the comparison

Run these commands from the repository root with JDK 17 and Maven 3.9.11.
Maven downloads Spring Security and its OpenSAML 5.2.3 dependencies.
The capture replaces both XML files and `issued.txt` with a fresh run.

```sh
(
  set -e
  cd tests/fixtures/interop/spring-security-7.2.0
  classpath=$(mktemp)
  mvn dependency:build-classpath -Dmdep.outputFile="$classpath"
  java -cp "$(cat "$classpath")" Capture.java
)
cargo test --locked --lib opensaml_bearer_assertions_supply_only_the_first_session
```

Run the Cargo command alone to replay the committed captures offline.
OpenSAML signs each unsolicited response with RSA-SHA256. Both bearer
assertions authenticate Alice at the same time for the same audience and
recipient. Each has its own ID, role and session index. The Rust test calls
`ServiceProvider::accept_unsolicited_sso` at the recorded issue time with a
fresh replay cache for each ordering because the assertions reuse their IDs.

## Observed sessions

| Assertion order | Spring Security role and index | saml-rs role and index |
| --- | --- | --- |
| reader, editor | reader, session-reader | reader, session-reader |
| editor, reader | editor, session-editor | editor, session-editor |

Both SPs exposed one role and one session index. The comparison reads
Spring's SAML attributes before any application mapping to authorities.
Both assertions qualify for a session, so this case leaves selection with
an ineligible first assertion untested.
