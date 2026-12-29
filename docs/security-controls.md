# SAML security controls

Use the [security policy](../SECURITY.md) to report suspected vulnerabilities privately.
See the [internal audit results](internal-audit.md) for the checks run with live peers.
See the [proposed independent review scope](security-review.md) for the pinned test baseline.
The tables cover the default build. Each control links to its rules or implementation.
The last column links to tests that exercise the control.

## Choose the receipt path

| Exchange | Public entry points and bindings | Caller responsibility | Tests |
| --- | --- | --- | --- |
| [Browser login](conformance/web-browser-sso-acceptance.md) | The IdP calls `receive_sso` for Redirect, POST, or POST-SimpleSign. The SP calls `finish_sso` or `accept_unsolicited_sso` for POST or POST-SimpleSign. | With issuer lookup, return only configured peers for this tenant. The SP resolver accepts only unsolicited POST. | [SP lookup](../tests/authn_requests_signed.rs), [IdP lookup](../tests/unsolicited_idp_resolution.rs) |
| [PAOS login](conformance/ecp.md) | The IdP calls `receive_paos_login` over SOAP. The SP calls `finish_paos_login` at its PAOS consumer. | Select trusted peers, protect each hop, and bind pending state to the initiating client. The enhanced client must compare the two consumer URLs before forwarding a response. | [Provider exchange and correlation](../tests/paos_sso.rs) |
| [HTTP-Artifact login](conformance/web-browser-sso-artifact.md) | The issuer calls `answer_artifact_resolve` over SOAP. The IdP finishes a request with `RequestArtifactResolution::finish`. The SP passes the resolved response to its login operation. | Share single-use artifact storage across replicas. Describe the actual transport protection in `SoapChannel`. Resolving a request artifact or using unsigned resolution requires mutual authentication, integrity, and confidentiality. | [Request binding](../tests/artifact_resolution/request.rs), [channel and single use](../tests/artifact_resolution.rs) |
| [Logout](conformance/single-logout.md) | Both roles call `receive_slo` and `finish_slo` over Redirect, POST, POST-SimpleSign, or SOAP. The IdP can accept asynchronous browser requests with `receive_slo_with_async`. | Browser messages require signatures. Match the authenticated subject and session indexes to local sessions before ending them. | [Signature and correlation](../tests/single_logout_conformance.rs), [SOAP destination](../src/tests/typed_slo/soap_response_destination.rs) |
| [Name identifier management](conformance/name-id-management.md) | Both roles use `receive_name_id_management_redirect` and `finish_name_id_management_redirect`. Only the IdP handles SOAP with `receive_name_id_management` and `StartedNameIdManagement::finish`. | Bind the identifier change to the authenticated peer and local account. | [Redirect](../src/tests/name_id_management_redirect.rs), [SOAP signatures](../src/tests/name_id_management_soap_signatures.rs) |
| [Mapping](conformance/name-id-mapping.md) and [attribute queries](conformance/attribute-query.md) | Over SOAP the IdP calls `answer_name_id_mapping`. The SP calls `StartedNameIdMapping::finish`, `AttributeQuery::finish` or `MultiAttributeQuery::finish`. | Authorize the requester and target for mapping. Retain the original query and authenticate the authority. | [Mapping refusals](../src/tests/name_id_mapping.rs), [query correlation](../tests/attribute_query.rs) |
| [Assertion retrieval](conformance/assertion-uri.md) | The IdP reads `AssertionId::from_uri_query` and calls `resolve_assertion`. The SP verifies the original signed bytes with `AssertionRetrieval::finish`. | Authenticate both peers and authorize the SP before lookup. Retrieval creates no session. | [Audience and expiry](../tests/web_browser_sso_generation/assertion_uri.rs) |

Treat [request initiation](conformance/request-initiation.md) and
[discovery](conformance/identity-provider-discovery.md) as login hints.
Select a configured peer. Bind [RelayState](conformance/browser-bindings.md)
to the browser session and allow only approved return destinations.

## Check the trust decisions

| Control | Default or mandatory check | Operator choice or duty | Tests |
| --- | --- | --- | --- |
| [Request authentication](../src/config/policies.rs) | The IdP allows unsigned login requests unless SP metadata requires signatures. | Call `IdpValidationPolicy::require_signed_authn_requests()` to require authentication even without the metadata flag. | [Unsigned requests and metadata flags](../tests/authn_requests_signed.rs) |
| [Signed references](../src/crypto/verify.rs) | XML signatures must cover the intended element through a same-document reference. For a successful POST response, the SP requires a signature on the response or on every assertion. | Use `AssertionSignaturePolicy::RequireSigned` to require assertion signatures even under a signed response. | [Reference targets and transforms](../src/tests/signature_reference_shape.rs), [valid and invalid coverage](../src/crypto/verify/tests/coverage.rs) |
| [Wrapping](conformance/xml-security-algorithms.md) | Verification rejects duplicate SAML IDs and an unsigned sibling assertion outside signed coverage. | Consume the returned session. Never extract identity from the original XML. | [Duplicate IDs](../src/tests/xsw.rs), [unsigned sibling](../src/tests/assertion_conditions.rs) |
| [XML input](conformance/xml-input.md) | The parser rejects DOCTYPE and bounds input and nesting, also for decrypted content. Redirect also limits DEFLATE output. | Bound HTTP requests before decoding. Configure `XmlLimits` and optionally a [schema validator](conformance/xml-schema-validation.md). | [Redirect](../src/tests/redirect_inflate_limit.rs), [SimpleSign](../src/tests/simplesign_xml_limits.rs), [metadata](../tests/metadata_xml_limits.rs), [schema callback](../tests/schema_validation.rs), [decrypted content](../src/crypto/enc/content_tests.rs) |
| [Issuer](../src/flow/response_issuer.rs) and [keys](conformance/metadata-and-replay.md) | A foreign login response issuer fails. Embedded `KeyInfo` cannot establish trust in a new key. | Pin the expected entity and its signing keys independently of the incoming message. | [Foreign issuer](../src/tests/sso_response_issuer.rs), [unknown signing key](../tests/signature_key_info.rs) |
| [Receiving endpoint](conformance/web-browser-sso-acceptance.md) | The SP checks Destination when present and the bearer Recipient. Without an explicit receiving URL it uses the pending consumer or the binding default for unsolicited login. | Supply the actual public endpoint from trusted routing configuration, especially behind a proxy. | [Both roles and alternate consumers](../tests/sso_recipient_endpoint.rs) |
| [Correlation](../src/flow.rs) | Solicited login checks `InResponseTo` against the pending request. Unsolicited login has a separate entry point. The framework adapters bind each attempt to a `__Host-` cookie and [match its name byte for byte](../crates/saml-web/src/cookie.rs). | Bind pending state to the initiating browser. Read your own `__Host-` cookies from the raw header. Never retry a failed correlated login as unsolicited. | [Saved SimpleSign request](../tests/provider_clock.rs), [bearer correlation](../src/tests/assertion_conditions/in_response_to.rs), adapter cookies in [Axum](../crates/saml-axum/tests/login/correlation.rs), [Actix Web](../crates/saml-actix-web/tests/browser.rs), [Rocket](../crates/saml-rocket/tests/correlation.rs) and [Warp](../crates/saml-warp/tests/login.rs) |
| [Audience](../src/assertion_acceptance.rs) | Every audience restriction on the selected bearer assertion must include the SP entity ID. | Configure the intended SP entity ID for each trust relationship. | [Alternatives within each group and a failing group](../src/tests/assertion_conditions.rs) |
| [Time](../src/model/validation.rs) | Login checks assertion, bearer, and session deadlines. The IdP imposes no maximum request age by default on `receive_sso`. | Synchronize clocks, limit skew, and set a request age bound. | [Session deadline](../tests/provider_clock.rs), [aged request after cache expiry](../tests/authn_requests_signed.rs) |
| [Replay](conformance/metadata-and-replay.md) | The SP needs a cache to accept POST responses, including SimpleSign responses without a detached signature. For signed SimpleSign and Artifact, the SP records assertion IDs when given a cache. With `NoCache`, the IdP can accept the same signed POST request twice. The SP keeps an assertion record for at most 48 hours plus skew and accepts at most 16 assertions per response. | Use `ReplayPolicy::RequireCache` with atomic storage shared by the replicas of one peer connection. A trusted peer can fill its store until its records expire, so give each peer its own. Record received artifacts in a separate cache, because forged ones also take entries. Set retention where no deadline can be derived. Use `OneTimeUse` data immediately and discard it. | [Missing cache](../src/tests/typed_sso.rs), [all assertion IDs](../src/tests/assertion_conditions.rs), [concurrent claims](../tests/replay_cache.rs), [far deadlines](../src/tests/assertion_conditions/replay_deadlines.rs), [artifact capacity](../crates/saml-axum/tests/artifact/budget.rs) |
| [Encryption](conformance/xml-security-algorithms.md) | RSA-v1.5 key transport requires explicit selection. By default CBC-encrypted login assertions require a response signature. Text outside the ciphertext cannot change the character encoding of decrypted content. A ConcatKDF `AlgorithmID`, `PartyUInfo`, or `PartyVInfo` that is not hexadecimal is refused before decryption. | Prefer OAEP and authenticated encryption supported by both peers. Protect decryption keys separately. | [Transport selection](../tests/conformance_algorithms.rs), [unsigned encrypted responses](../src/tests/assertion_conditions/encrypted_assertions/unsigned_responses.rs), [declarations outside the signature](../src/tests/assertion_conditions/encrypted_assertions/decrypted_context.rs), [key derivation parameters](../src/tests/typed_sso/encryption.rs) |
| [Metadata](../src/config/metadata_trust.rs) | Signed import checks the publisher against supplied trust anchors. An elapsed `cacheDuration` alone leaves metadata usable. `validUntil` limits use. | Pin publishers out of band or authenticate unsigned metadata yourself. Check the entity, role, and key use. Schedule refresh before expiry. | [Publisher pin](../src/tests/typed_sso.rs), [role keys](../tests/metadata_aggregate.rs), [refresh and expiry](../tests/metadata_validity.rs) |

## Retire a compromised signing key

Malformed messages can fail structural or signature checks. Anyone who controls
a trusted signing key can sign fresh, well-formed messages that pass those checks.
Replay storage cannot detect a new forgery with fresh IDs.

1. Disable the compromised signer. Suspend acceptance for affected peers until
   every verifier has removed the key.
2. Distribute a replacement through an independently authenticated channel.
   Remove the old key from metadata, pins, cached descriptors, and running
   configurations. Reissuing a certificate for the same [public key](../tests/signature_key_info.rs)
   preserves trust in that key.
3. Verify that peers reject the retired key and accept the replacement before
   resuming traffic. Review sessions issued during the exposure and revoke
   affected sessions.

For [external signing](../docs/guides/crypto-provider.md),
configure `Credentials::rsa_sha256_signer` with the certificate and a callback.
The application controls access to the private key operation.
The [signer](../src/crypto/sign.rs) checks the returned signature against the
certificate. Test the [published certificate](../tests/authn_requests_signed.rs)
before rollout. Revoke callback access during an incident even if the private
key never left the device.

See the [OWASP SAML Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SAML_Security_Cheat_Sheet.html)
for deployment guidance.
