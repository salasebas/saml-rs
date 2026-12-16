# Fix compile errors

[Upgrade guide](README.md)

Search for the old Rust name or the compiler error code.

## Unresolved imports and private modules

Import typed items from the crate root. For example, replace
`saml_rs::api::StartSso` with `saml_rs::StartSso`. The same changes apply to
`opensaml`.

| Old path | Replacement |
| --- | --- |
| `Saml<Sp>`, `Saml::sp(config)?` | `ServiceProvider`, `ServiceProvider::new(config)` |
| `Saml<Idp>`, `Saml::idp(config)?` | `IdentityProvider`, `IdentityProvider::new(config)` |
| `Sp`, `Idp`, `Unknown` | Remove the role parameters. |
| `raw::metadata`, `metadata::{sp,idp,generate}` | [`saml_rs::metadata`](metadata-api.md) |
| `raw::Binding` | `saml_rs::constants::Binding` |
| `xml::XmlLimits`, `xml::dom::XmlLimits`, `context::SchemaValidator` | `saml_rs::XmlLimits`, `saml_rs::SchemaValidator` |
| `crypto::{crypto_provider_info, initialize_crypto_provider, CryptoFipsStatus, CryptoProvider, CryptoProviderInfo}` | Enable a crypto provider and import the same names from the crate root. |

## Private fields and changed arguments

| Compiler error or old call | Fix |
| --- | --- |
| `EntityId::new(value)` | Use `EntityId::try_new(value)?`. Constructors reject only empty or XML whitespace-only IDs. Handle invalid local URIs at `build()` or metadata generation. |
| `from_metadata_xml_for`, `from_metadata_xml(xml, trust)` | Both descriptors take `from_metadata_xml(expected_id, xml, trust)`. Get the expected ID from trusted configuration. [Metadata trust](metadata.md) |
| `try_generate_idp_metadata` | Call `metadata::generate_idp_metadata(&input)?`. Supply at least one SSO endpoint. |
| `SpConfig`, `IdpConfig`, `SpMetadataConfig`, `IdpMetadataConfig`, `EntitySetting` | Use the role's [config builder](config.md) with the entity ID and first ACS or SSO endpoint. Replace `validate()` with `build()?` and read fields through getters. |
| `Credentials`, `DecryptionCredential` | Use [credential setters](config.md) and `X509Credential::new(certificate, key)`. |
| `PrivateKeyPem::as_str`, `Passphrase::as_str`, `CertificatePem::as_str`, `HmacSecret::as_bytes` | Read the original material from your secret store or PEM file. |
| E0639 on a struct literal | Set fields after construction or `default()`. Keep the `Started` value the operation returns. |
| E0638 on a pattern, E0004 on a policy enum | End struct patterns with `..`. Add a wildcard arm for unknown variants. |
| Removed `SamlError` variants or failing `?` conversions | [Update error matches and conversions](errors.md). |

## Missing raw methods

The old `ServiceProvider` and `IdentityProvider` imports still compile.
They now name the typed providers. Replace `from_metadata` with a local
config and a peer descriptor. Remove `raw_service_provider` and
`raw_identity_provider`.

| Old call or type | Typed replacement |
| --- | --- |
| `create_login_request`, `create_login_request_with_options` | `start_sso`. Store `started.pending.snapshot()` before sending `started.outbound`. |
| `parse_login_response_with_request_id` | Restore the pending request and pass it to `finish_sso`. Supply replay storage for HTTP-POST. |
| `parse_unsolicited_login_response`, `parse_login_response` | `accept_unsolicited_sso`. Omit `InResponseTo` entirely. An empty value fails. |
| `parse_login_request`, `create_login_response` | `receive_sso`, then `respond_sso`. Use `initiate_sso` for unsolicited responses. |
| `User`, `LoginRequestOptions`, `LoginResponseOptions`, `Subject` | [`StartSso`, `SsoAssertion`, and `SsoOutcome`](sso-results-and-identities.md) |
| `create_logout_request`, `create_logout_request_with_id`, `parse_logout_request` | `start_slo`, `receive_slo` on either role |
| `create_logout_response`, `create_logout_response_with_id` | `respond_slo` with `&Status::success()` for success |
| `parse_logout_response`, `parse_logout_response_without_request_id` | `finish_slo` with the pending request |
| `flow::flow`, `TryFrom<FlowResult>`, `raw_flow()` | Call the [receive operation](typed-operations.md) to run validation. Read fields from its result. |
| `FlowOptions`, `XmlPolicy::clock_drifts` | Set signature rules on the role policy. Use `SamlValidationContext::with_clock_skew` for [clock tolerance](logout-validation-replay.md), which defaults to five minutes each way. |
| `HttpRequest`, `BrowserInput`, `RelayStateParam`, `PendingSnapshot` | [`Inbound`, `RelayState`, and message-specific snapshots](browser-transport.md). Pass the raw query to `Inbound::redirect` or form fields to `Inbound::post`. |
| `BindingContext`, `raw_context()`, `into_raw_context()` | Match `Outbound::delivery()` or call `redirect_url()`, `post_form()`, `soap_request()`, or `soap_response()`. |

See the [SSO example](../../../examples/sso.rs) and
[logout example](../../../examples/slo.rs) for complete flows.

## Replace compatibility()

Replace `recommended()` with `default()` on `SpValidationPolicy` and
`IdpValidationPolicy`. Both builders already use these defaults.
For `compatibility()` or the former raw providers, start from the same
defaults and change only the fields your peer requires. Individual policy
enums no longer supply defaults.

| Field | Default | Former behaviour |
| --- | --- | --- |
| Both roles' `xml_signatures` | `ExcludeWeakAlgorithms` | `AllowWeakAlgorithms` |
| SP `response_signatures` | `RequireForEncryptedCbc` | `AllowUnsignedEncryptedCbc` |
| SP `audience` | `EvaluatePresentRestrictions` | Raw SP required a restriction. Use `RequireRestriction` for that rule. `compatibility()` skipped checks, which is no longer possible. |
| IdP `authn_request_signatures` | `AllowUnsigned` unless SP metadata requires signatures | Both old paths skipped verification. The IdP now verifies every present signature. |

The SP verifies every present SSO signature. Browser logout requires signed
messages. Without a crypto provider, signature requirements cause
`build()` to return `SamlError::Unsupported`. The default IdP policy builds.
The SP needs `AllowUnsignedEncryptedCbc` to build without a provider.

| Old variant or field | Replacement |
| --- | --- |
| `UnsignedForCompatibility` | `MetadataTrustPolicy::Unverified` |
| `RequireSignatureAllowingOtherCanonicalization` | `RequireSignatureAllowingInclusiveCanonicalization` |
| `RequireSignatureAllowingWeakAlgorithmsForCompatibility` | `RequireSignatureAllowingWeakAlgorithms` |
| `AllowProviderSupportedForCompatibility` | `XmlSignatureProfile::AllowWeakAlgorithms` |
| `AllowUnsignedForCompatibility`, `AllowUnsignedVerifyIfPresent` | `AllowUnsigned` on the corresponding policy |
| `AuthnRequestSigningPolicy::DoNotSignForCompatibility` | `AuthnRequestSigningPolicy::DoNotSign` |
| `LogoutPolicy`, `LogoutSignaturePolicy`, `LogoutSigning`, `validation.logout` | Remove the options and configure [logout signing](logout-validation-replay.md). |
| `DisabledForCompatibility` | `ReplayPolicy::NoCache`. HTTP-POST SSO requires a cache. |
| `AudienceValidationPolicy::Validate`, `SkipForCompatibility` | Use `RequireRestriction` for `Validate`. Replace the skip with the default. |
| `Sha1ForCompatibility`, `Rsa15ForCompatibility` | `Sha1`, `Rsa15` |
| `TripleDesForCompatibility`, `TripleDes`, `Aes128`, `Aes256` | `TripleDesCbc`, `Aes128Cbc`, `Aes256Cbc` |

## Removed helpers and constants

| Old name | Replacement |
| --- | --- |
| `build_redirect_url`, `build_redirect_octet`, `redirect_binding_query`, `append_signature` | Send the complete URL from `Outbound::redirect_url()`. |
| `saml_post_binding_form`, `try_saml_post_binding_form`, `try_post_form` | Send `outbound.post_form()?.to_html_document()` as UTF-8 HTML with `outbound.headers()`. For auto-submit under CSP, allow `PostForm::AUTO_SUBMIT_SCRIPT_HASH` in `script-src`. |
| `binding::base64_encode`, `base64_decode`, `base64_decode_with_limit` | Use the `base64` crate's padded `STANDARD` engine. Strip ASCII whitespace before decoding. For a decoded limit of `n` bytes, reject more than `n.div_ceil(3).saturating_mul(4)` compact bytes before allocation. Check the decoded length too. |
| `deflate_raw_encode`, `deflate_raw_decode`, `deflate_raw_decode_with_limit` | Use raw `flate2` streams. Read up to one byte past the limit and reject excess output. The old default was 1 MiB. |
| `xml_escape`, `html_escape`, `replace_tags_by_value`, `attr_tag` | Use a writer that escapes attribute values for the target format. |
| `template::attribute_statement_builder`, `LoginResponseAttribute`, `ATTRIBUTE_TEMPLATE`, `ATTRIBUTE_STATEMENT_TEMPLATE` | [`SsoAssertion::attributes`](sso-attributes.md) |
| `SignatureConfig`, `SignatureAction`, `signature_config`, login and logout templates | Set `TemplatePolicy::signature_prefix` and use [typed options](config.md). |
| `MessageSignatureOrder`, `message_signing_order`, `encrypt_then_sign` | Remove these unused settings. Message signing follows assertion encryption. |
| `crypto` signing, verification, and encryption helpers | Configure [signatures](signatures.md) and [encryption](encryption.md) on the role. For standalone operations, call `saml_rs::initialize_crypto_provider()` before using `bergshamra` directly. Set trust and resource limits yourself. |
| `context::set_schema_validator`, `xml::dom::DEFAULT_XML_MAX_*` | [`XmlPolicy::schema_validator` and `XmlLimits::default()`](xml-policy.md) |
| `is_valid_xml`, `xml::dom`, `xml::extract`, `util::Value` | Read typed results. For standalone XML, use an XML parser with explicit root and resource limits. |
| `validator::verify_time`, `check_status` | Receive operations check time. Read the typed outcome or handle `SamlError::StatusNotSuccess`. |
| `normalize_cert_string`, `normalize_pem_string` | Pass PEM to `CertificatePem` or `PrivateKeyPem`. |
| `uniq`, `camel_case`, `zip_object`, `generate_id`, `now_iso8601` | Use local utilities. Typed operations supply IDs and issue instants. |
| `SOAP_BINDING_URN`, `status_code::AUTH_FAILED` | `Binding::Soap.urn()`, `status_code::AUTHN_FAILED` |
| `USER_LOGOUT`, `ADMIN_LOGOUT` | Pass `urn:oasis:names:tc:SAML:2.0:logout:user` or `urn:oasis:names:tc:SAML:2.0:logout:admin` to `StartSlo::reason`. |
| `ParserType::as_str`, `constants::url_params` | `query_param()` returns `SAMLRequest` or `SAMLResponse`. Other names are `RelayState`, `SigAlg`, `Signature`, and `SAMLart`. Use `Inbound::unverified_relay_state` only for pending lookup. |

## Remove ECP and PAOS

Enhanced Client/Proxy SSO has no replacement. Remove the `*_paos_sso`
operations, `finish_paos_sso_with_outstanding_logout`, `paos_soap_fault`,
`SoapFault`, and PAOS types. Delete stored `PendingPaosSsoSnapshot` JSON.
Pending ECP logins cannot finish after the upgrade.

For clients without browsers, use a flow your IdP supports. If you need
ECP, keep that endpoint on saml-rs 0.8.
