# How to upgrade from 0.8 to 0.9

This guide covers `saml-rs` and `opensaml`. See the
[changelog](../../../CHANGELOG.md) for compatible additions.

The final version of `samlet` and `samlify` is `0.8.3`. If you use either
crate, switch to `saml-rs` before upgrading the API. Keep your
dependency key, version requirement, `default-features` and `features` in
`Cargo.toml`. Add `package = "saml-rs"` to keep your Rust imports unchanged.

```toml
# Replaces samlet = "0.8"
samlet = { package = "saml-rs", version = "0.8" }
```

For `samlify`, use `samlify` as the key instead. Run `cargo check` before
changing the version. If you prefer the standard import path, change the
dependency key to `saml-rs` and use `saml_rs` in Rust. If you depend on
the Git repository, keep the `git` source and set `package = "saml-rs"`
before updating to a commit that removes the alias.

After 0.9, [Versioning](../../../README.md#versioning) limits when a minor
release can break, and a renamed API keeps its old name for one minor release.

## Topics

Check the topics that affect your integration.

- [Fix compile errors](compile-errors.md)
- [Move off the hidden modules](public-imports.md)
- [Move off the raw API](raw-api.md)
- [Update SSO attributes](sso-attributes.md)
- [Update SSO results and identities](sso-results-and-identities.md)
  - [Update SSO session debug snapshots](sso-results-and-identities.md#update-sso-session-debug-snapshots)
  - [Require an exact authentication context](sso-results-and-identities.md#require-an-exact-authentication-context)
- [Honor the requested NameID format](name-id-policy.md)
- [Honor the requested NameID namespace](name-id-policy-namespace.md)
- [Configure the NameID format your service provider requests](sp-name-id-format-default.md)
- [Update metadata configuration and trust](metadata.md)
- [Update metadata imports and accessors](metadata-api.md)
- [Supply the collapsed metadata entity ID](metadata-entity-id.md)
- [Correct metadata signing flags](metadata-signing-flags.md)
- [Update SSO response signing](sso-response-signatures.md)
- [Move schema validation into XML policy](xml-policy.md)
- [Update XML resource limit names](xml-resource-limits.md)
- [Rename the signature and replay policies](signature-and-replay-policies.md)
- [Update AuthnRequest signature verification](authn-request-signatures.md)
- [Update truncated XML HMAC signatures](hmac-truncation.md)
- [Move peers from PBKDF2 to ConcatKDF key derivation](pbkdf2-key-derivation.md)
- [Authenticate browser logout messages](logout-authentication.md)
- [Send one principal identifier per logout request](logout-request-identifier.md)
- [Record the issuer of outstanding logouts](outstanding-logout.md)
- [Upgrade logout, validation, and replay code](logout-validation-replay.md)
- [Borrow the logout subject](logout-validation-replay.md#borrow-the-logout-subject)
- [Answer logout and NameID Management requests on the correct channel](response-bindings.md)
- [Match typed `SamlError` variants](errors.md)
- [Handle SSO error responses with missing correlation data or mismatched RelayState](sso-error-correlation.md)
- [Upgrade RelayState, pending state, and inbound message code](browser-transport.md)
- [Look up a pending request by RelayState](browser-transport.md#look-up-a-pending-request-by-relaystate)
- [Upgrade typed config code](config.md)
- [Upgrade SOAP, artifact resolution, and discovery cookie code](soap-artifact-discovery.md)
- [Match artifact refusal reasons](artifact-refusals.md)
- [Rename the SOAP body type and channel variants](soap-body-and-channel.md)
- [Prepare SOAP payloads without processing instructions](soap-processing-instructions.md)
- [Upgrade typed operation options and name identifier management code](typed-operations.md)
- [Remove Enhanced Client/Proxy SSO](ecp-removal.md)
- [Send SAML responses for refused requests](request-refusals.md)
- [Send SAML errors when an SP omits a required request signature](authn-request-refusals.md)
- [Update signing keys for SOAP name identifier management](soap-name-id-signatures.md)
- [Handle encrypted NameID management identifiers without a crypto provider](name-id-decryption-unavailable.md)
- [Update signing keys for SOAP artifact resolution](soap-artifact-signatures.md)
- [Handle SOAP artifact response size errors](artifact-response-budget.md)
- [Configure ECDSA and Ed25519 signing](elliptic-curve-signing.md)
- [Read received formats without surrounding whitespace](format-whitespace.md)
- [Handle browser binding parameter errors](browser-binding-parameters.md)
- [Import peers from a federation aggregate](metadata-aggregate.md)
- [Check messages against the URL that received them](receiving-url-checks.md)
- [Look up artifact resolution endpoints by role](artifact-index-per-role.md)
- [Handle identity provider response value errors](idp-response-values.md)
- [Send timeout logout reasons only from the identity provider](session-authority-logout-reasons.md)
- [Keep AllowCreate false in AuthnRequests](allow-create-default.md)
- [Handle status shape errors and SOAP replies](status-and-soap-replies.md)
- [Handle attribute name errors and encryption key choice](attribute-output.md)
- [Handle SSO responses with alternative assertions and confirmations](bearer-alternatives.md)
- [Read requested formats without surrounding whitespace](requested-format-whitespace.md)
- [Select assertion consumer services within one SP role](acs-index-per-role.md)
- [Answer at the default ACS of the selected binding](default-acs-binding.md)
- [Send logout status messages with visible text](logout-status-message.md)
- [Encrypt for a usable key and write its certificate](outbound-encryption-keys.md)
- [Handle SSO sessions without a NameID](sso-without-name-id.md)
- [Replace calls to `constants::digest_for_signature`](remove-digest-for-signature.md)
- [Use plural names for metadata generation collections](metadata-generation-collections.md)
- [Sign encrypted assertions for the response they arrive in](decrypted-assertion-signatures.md)
- [Read metadata endpoints only in the metadata namespace](metadata-endpoint-namespace.md)
- [Require a `validUntil` on the metadata root](root-valid-until.md)
- [Encrypt logout and name identifier management for the receiving role](logout-and-nim-encryption-role.md)
- [Handle NameID value errors from the identity provider](identity-provider-name-id-checks.md)
- [Repeat unsigned and refused requests without a replay error](replay-storage.md)
- [Read metadata name identifier formats only in the metadata namespace](metadata-name-id-format-namespace.md)
- [Give each published contact a detail](contact-person-detail.md)
- [Use a non-SAML namespace for AuthnRequest extensions](extension-namespaces.md)
- [Give AuthnRequests a ProviderName with visible text](provider-name-whitespace.md)
- [Answer AuthnRequests refused for their signature or age](authn-request-signature-and-age-refusals.md)
- [Answer requests for a confirmation method other than bearer](requested-subject-confirmations.md)
- [Pass the authentication time of each SSO assertion](required-authn-instant.md)
- [Handle strings that hold only non-XML whitespace](xml-whitespace.md)
- [Handle responses with an invalid `AuthnContext`](authn-context-choice.md)
- [Handle documents with a malformed XML declaration](xml-declaration.md)
- [Handle unsigned HTTP-POST-SimpleSign messages](unsigned-simplesign.md)
- [Accept SSO responses whose assertions name the principal differently](sso-assertion-subjects.md)
- [Send an `AuthnStatement` in every successful SSO response](sso-authn-statement.md)
- [Read the SSO session deadline as a `SystemTime`](session-deadline-system-time.md)
- [Expect an answer for an empty artifact](empty-artifact.md)
- [Remove artifacts of a retired resolution endpoint](artifact-endpoint-retirement.md)
- [Send the ArtifactResponse for store, signature, and request failures](artifact-resolve-answers.md)
- [Handle relative status codes in name identifier management responses](name-id-management-status.md)
- [Set the signature prefix on `TemplatePolicy`](signature-placement.md)
- [Answer malformed name identifier management requests](name-id-management-malformed-requests.md)
- [Start reference transform lists with the enveloped-signature transform](enveloped-signature-transform.md)
- [Handle peer metadata with a malformed indexed endpoint](indexed-endpoint-fields.md)
- [Send AuthnRequests to a published https sign-on endpoint](sso-https-endpoint.md)
- [Send logout and name identifier management messages to a published https endpoint](logout-and-nim-https-endpoint.md)
- [Handle responses with undeclared attributes on `Conditions`](conditions-attributes.md)
- [Handle requests whose `ID` cannot be written as `InResponseTo`](request-id-in-response-to.md)
- [Handle assertions with child elements inside text values](assertion-text-values.md)
- [Answer AuthnRequests with more than one `NameIDPolicy`](repeated-name-id-policy.md)
- [Handle assertions with a second `Subject`](assertion-second-subject.md)
- [Send AuthnRequests with signed extension content over HTTP-POST](redirect-signed-content.md)
- [Handle blank NameID strings in service provider requests](service-provider-name-id-strings.md)
- [Handle invalid attribute service indices](attribute-service-index.md)
- [Answer AuthnRequests with an unusable binding, unreadable content, or a later version](authn-request-content-refusals.md)
- [Handle attributes in a namespace and namespace declarations](attribute-namespaces.md)
- [Check peer metadata that writes `use` with a prefix](metadata-key-use.md)
- [Read decrypted elements with the namespaces of their encrypted element](decrypted-element-namespaces.md)
- [Check SOAP logout signatures in their envelope](soap-logout-signatures.md)
- [Import peer metadata that publishes one key in each `X509Data`](metadata-x509data-keys.md)
- [Handle unsigned responses whose assertions are each signed](assertion-signatures-in-unsigned-responses.md)
- [Handle the limits on namespace names](namespace-name-references.md)
- [Handle documents with a malformed processing instruction target](processing-instruction-targets.md)
- [Handle browser binding messages that declare another encoding](browser-payload-encoding.md)
- [Handle peer signatures outside the SAML signature shape](signature-reference-shape.md)
- [Expect a `PrefixList` in signatures over `xsi:type` values](signed-xsi-type-namespaces.md)
- [Read attribute values by kind](attribute-value-kinds.md)
- [Sign AuthnRequests for identity providers that want them signed](unsigned-authn-requests.md)
- [Handle encrypted elements that name their ciphertext with `CipherReference`](cipher-reference.md)

[All migration guides](../README.md)
