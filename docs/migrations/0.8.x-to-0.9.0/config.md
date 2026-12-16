# Update provider configuration and policies

[Upgrade guide](README.md)

## Build each provider with its first endpoint

Move the first `acs_endpoint` or `sso_endpoint` argument into the builder.
Keep the calls that append other endpoints. Rename `mark_default()` to
`with_default()`.

| Old call | Replacement |
| --- | --- |
| `SpConfig::builder(entity_id).acs_endpoint(acs)` | `SpConfig::builder(entity_id, acs)` |
| `IdpConfig::builder(entity_id).sso_endpoint(sso)` | `IdpConfig::builder(entity_id, sso)` |
| `Saml::sp(config)?` | `ServiceProvider::new(config)` |
| `Saml::idp(config)?` | `IdentityProvider::new(config)` |

Handle metadata errors at `build()?`. Remove `MissingMetadata` branches for
missing first endpoints. Update `Debug` snapshots for renamed fields and trailing `..`.

Read config fields through getters such as `config.entity_id()` and
`config.validation()`. For metadata lists, replace `config.metadata.field`
with a slice from `config.metadata()`.

| Former field | Getter |
| --- | --- |
| `assertion_consumer_service` | `acs_endpoints()` |
| `single_logout_service` | `slo_endpoints()` |
| `single_sign_on_service` | `sso_endpoints()` |
| `manage_name_id_service` | `manage_name_id_services()` |
| `artifact_resolution_service` | `artifact_resolution_services()` |
| `name_id_format` | `name_id_formats()` |

On the SP, replace `manage_name_id_service(ManageNameIdService::redirect(url))`
with `manage_name_id_redirect_service(url)`. Pass an `EndpointUrl`. The IdP
still takes a `ManageNameIdService`.

Remove `elements_order` from both builders and config reads. Metadata follows
schema order, so `SingleLogoutService` precedes `NameIDFormat`.

## Check credentials at build time

Replace `DecryptionCredential` with `X509Credential::new(certificate, key)`
for each key pair. Add `.with_passphrase(passphrase)` for an encrypted key.
Chain these methods on `Credentials::default()`.

| Former fields | Method | Getter |
| --- | --- | --- |
| `signing_key`, `signing_key_passphrase`, `signing_certificate` | `with_signing_credential(pair)` | `signing_credential()` |
| `additional_signing_certificates` | `with_additional_signing_certificate(cert)` per certificate | `additional_signing_certificates()` |
| `encryption_certificate`, `decryption_key`, `decryption_key_passphrase`, `additional_decryption_keys` | `with_decryption_credential(pair)` per pair or `with_decryption_credentials(pairs)` | `decryption_credentials()` |
| `hmac_secret` | `with_hmac_secret(secret)` | `hmac_secret()` |

Put the former primary decryption key first. Decryption and certificate
publication follow insertion order. To publish a signing certificate alone,
add it as an additional certificate. Each pair exposes `certificate()`,
`key()`, and `passphrase()` as typed wrappers. Keep your own copy of any
secret material you need later.

In `SamlError::MissingKey` matches, replace `"signing_key"` with
`"signing_credential"` and `"decryption_key"` with `"decryption_credential"`.

With a crypto provider, `build()` returns `SamlError::Crypto` for unreadable
credentials or mismatched key pairs. Check private key PEM, passphrases,
and every certificate, including additional signing certificates. Supply
X.509 PEM without surrounding text such as `Bag Attributes`, or base64.
Use real key pairs in tests. These digests must match.

```sh
openssl pkey -in key.pem -pubout | openssl sha256
openssl x509 -in cert.pem -noout -pubkey | openssl sha256
```

When you rotate keys, match `AlgorithmPolicy::signature` to the new key family.
For EC, use `SignatureAlgorithm::EcdsaSha256` instead of the default
`RsaSha256`. A mismatch returns `SamlError::Invalid` at build time.
Unsupported methods can still fail at first use.

For `AuthnRequestSigningPolicy::Sign` with HMAC, including a
`SignatureAlgorithm::Custom` HMAC URI, pass the secret shared with the IdP
to `Credentials::with_hmac_secret`. The secret alone suffices for signing.
Without it, `build()` returns `SamlError::MissingKey("hmac_secret")`.

Without a crypto provider, supply PEM or nonempty base64 certificates.
Builders accept any `AlgorithmPolicy`, including `Aes256Gcm` and `RsaOaep`,
but return `SamlError::Unsupported` for policies that require encryption.
Check enabled features with `cargo tree -e features -i saml-rs`.

## Replace struct literals and exhaustive patterns

Start with `default()` and assign fields, even for literals that used
`..Default::default()`. This applies to `SpValidationPolicy`,
`IdpValidationPolicy`, `XmlPolicy`, `XmlEncryptionPolicy`, `AlgorithmPolicy`,
`TemplatePolicy`, `XmlLimits`, `Organization`, `SpMetadataInput`, and
`IdpMetadataInput`. The last two replace `SpMetadataConfig` and
`IdpMetadataConfig` as generation inputs.

```rust
use saml_rs::{AssertionSignaturePolicy, SpValidationPolicy, XmlPolicy};

let mut validation = SpValidationPolicy::default();
validation.assertion_signatures = AssertionSignaturePolicy::RequireSigned;
let mut xml = XmlPolicy::default();
xml.limits.max_depth = 64;
```

Use `ContactPerson::new(contact_type)` and `Endpoint::new(binding, location)`.
Move non-const initialization into a function or `std::sync::LazyLock`.
`XmlLimits::unbounded()` remains const.

End patterns for these structs with `..`. Take `Started` from the operation
that returns it and destructure it as `Started { pending, outbound, .. }`.

Add a wildcard arm when matching these non-exhaustive policies.

- `AssertionSignaturePolicy`, `ResponseSignaturePolicy`,
  `AuthnRequestSigningPolicy`, and `AuthnRequestValidationPolicy`
- `AudienceValidationPolicy`
- `AssertionEncryptionPolicy`, `IdentifierEncryptionPolicy`,
  `AttributeEncryptionPolicy`, and `Rsa15KeyTransportPolicy`

## Rename validation and replay settings

| Type | Old name | Replacement |
| --- | --- | --- |
| `SpValidationPolicy` | `authn_requests` | `authn_request_signing` |
| `IdpValidationPolicy` | `authn_requests` | `authn_request_signatures` |
| `SpValidationPolicy` | `assertions` | `assertion_signatures` |
| `SpValidationPolicy` | `responses` | `response_signatures` |
| `AudienceValidationPolicy` | `Validate` | `RequireRestriction` |
| `ReplayPolicy` | `DisabledForCompatibility` | `NoCache` |

`RequireRestriction` still rejects bearer assertions without an
`AudienceRestriction`. `EvaluatePresentRestrictions` accepts its absence.

`NoCache` skips optional replay checks. For HTTP-POST SSO, select
`ReplayPolicy::RequireCache` and supply a cache to avoid
`SamlError::ReplayCacheRequired`.

## Assign fields on `XmlEncryptionPolicy::default()`

| Old call | Replacement |
| --- | --- |
| `encrypt_assertions()` | `.assertions = AssertionEncryptionPolicy::EncryptAssertions` |
| `encrypt_ids()` | `.identifiers = IdentifierEncryptionPolicy::EncryptIdentifiers` |
| `encrypt_attributes()` | `.attributes = AttributeEncryptionPolicy::EncryptAttributes` |
| `with_max_decryption_work(n)` | `.max_decryption_work = n` |
| `max_decryption_work()` | `.max_decryption_work` |
| `with_rsa15_key_transport_decryption_allowed()` | `.rsa15_key_transport = Rsa15KeyTransportPolicy::AllowDecryption` |

With `EncryptAssertions`, the SP returns `SamlError::EncryptionRequired` for
mixed plaintext and encrypted assertions. Configure the IdP to encrypt every
assertion. If you accept plaintext, keep the default `PlaintextAssertions`
and a decryption credential for encrypted assertions.

## Replace templates with typed options

Remove these fields from `TemplatePolicy`.

| Removed field | What to use |
| --- | --- |
| `relay_state` | Set `StartSso::redirect().relay_state(RelayState::try_new("/home")?)` per request. The default sends none. The pending request records the value for verification. |
| `login_request_template` | Set endpoints, bindings, and NameID formats on the provider. Pass preferences to `StartSso`. For `StartSso::extension`, parse standalone XML with `ExtensionElement::from_xml`. Declare every namespace and use a non-SAML root namespace. |
| `login_response_template` | Replace `LoginResponseTemplate` with `SsoAssertion` for subject, attributes, authentication context, and instant. `SsoOutcome::Failure` now renders an error response. |
| `logout_request_template` | Call `start_slo` with a `LogoutSubject` containing the principal and session indexes. Set the reason URI with `StartSlo::reason`. |
| `logout_response_template` | Pass the received request and actual status to `respond_slo`. Set plain text with `RespondSlo::status_message`. |

Remove imports of `LOGOUT_REQUEST_TEMPLATE` and `LOGOUT_RESPONSE_TEMPLATE`.
Logout has no outbound options for custom `Consent`, `Extensions`, or
`StatusDetail`. Both roles write the issuer. Use the peer's endpoint for the
chosen binding. Return SOAP responses on the original HTTP exchange.
`IdpConfigBuilder::issuance_lifetime` controls `NotOnOrAfter` on IdP requests.
SP requests omit it.

## Update XML prefixes and snapshots

Replace `SignatureConfig::prefix` with `TemplatePolicy::signature_prefix`.
Remove `tag_prefix_encrypted_assertion`. Encrypted assertions use
`tag_prefix_assertion`. Choose XML NCNames that never start with `xml` in any
case. Invalid prefixes now return `SamlError::Invalid` at `build()`.

`AuthnRequest`, `ArtifactResolve`, `ArtifactResponse`, and SOAP name identifier
management messages now honor `tag_prefix_protocol` and `tag_prefix_assertion`.
Defaults remain `samlp` and `saml`. Embedded artifact messages retain their
original prefixes.

Match namespace URIs and local names. Typed `AttributeValue` elements declare
schema prefixes locally. If the assertion prefix is `xs` or `xsi`, the
corresponding schema prefix becomes `xsd` or `xsi1`.
