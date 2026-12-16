# Request and issue NameIDs

[Upgrade guide](README.md)

## Check the SP defaults

Without a configured format, `start_sso` now sends
`<samlp:NameIDPolicy AllowCreate="true"/>`. The IdP chooses the format and
can create or link an identifier. Check `name_id.format()` before you use
the value as an email address or account key.

To restore both previous defaults, configure the SP builder.

```diff
+let mut validation = SpValidationPolicy::default();
+validation.name_id_creation = NameIdCreationPolicy::DoNotAllowCreate;
 let config = SpConfig::builder(entity_id, acs)
+    .validation(validation)
+    .name_id_format(NameIdFormat::EmailAddress)
     .credentials(credentials)
     .build()?;
```

`NameIdCreationPolicy::default()` now returns `AllowCreate`. Transient
requests still omit `AllowCreate`.

Regenerate and republish SP metadata. An empty format list now omits
`NameIDFormat`. If you call `generate_sp_metadata` directly and require
email addresses, set
`input.name_id_formats = vec![name_id_format::EMAIL_ADDRESS.into()]`.

## Answer the request at the IdP

If the SP sends multiple policies, `receive_sso` returns
`SamlError::AuthnRequestRefused` with
`AuthnRequestRefusalReason::RepeatedNameIdPolicy`. Pass the refusal to
`respond_sso_refusal` or `respond_sso_refusal_artifact`.

Before `respond_sso` or `respond_sso_artifact`, read
`request.message().name_id_policy()`.

- For a specific standard format, set it on the identifier, for example
  `NameId::new(verified_email).with_format(NameIdFormat::EmailAddress)`.
  Otherwise the IdP uses its first configured format. A mismatch returns
  `SamlError::NameIdPolicyFormatMismatch`.
- For `encrypted`, keep the underlying format. Set
  `xml.encryption.identifiers = IdentifierEncryptionPolicy::EncryptIdentifiers`
  on the IdP's `XmlPolicy` and obtain the SP's encryption certificate.
  Assertion encryption alone leaves the subject without an `EncryptedID`
  and triggers `SamlError::NameIdPolicyRequiresEncryptedId`.
- If the policy sets `SPNameQualifier`, authorize the SP through trusted
  affiliation metadata or local configuration. Look up the principal in
  that namespace and set `with_sp_name_qualifier` on the identifier.
  A namespace mismatch returns `SamlError::Invalid` even for omitted or
  `unspecified` formats. With either format, a persistent or pairwise
  transient identifier for the direct recipient can omit the qualifier.

If you cannot satisfy the policy, including `entity` with a qualifier,
pass this outcome instead of an assertion.

```rust,ignore
let status = Status::responder()
	.with_subordinate(SubordinateStatusCode::invalid_name_id_policy());
let outcome = SsoOutcome::Failure(status);
```

## Validate identifiers before sending

Both roles reject blank NameID values, `NameQualifier`, `SPNameQualifier`,
`SPProvidedID`, and `NameIdChange::NewId` with `SamlError::Invalid`.
Blank means empty or entirely XML whitespace. Omit absent qualifiers.

For IdP responses, logout, and identifier management, check the effective
format. Apply the same value limits to replacement identifiers.

- Limit persistent and transient values to 256 characters. Identifier
  management rejects transient identifiers.
- For `entity`, use an absolute URI reference of at most 1,024 characters
  after whitespace collapse. Omit all qualifiers and `SPProvidedID`.

For logout and identifier management, reuse the issued identifier.
`ServiceProvider::start_name_id_management_redirect` now forwards even
persistent values over 256 characters. Store `SsoSession::logout_subject()`
unchanged to match incoming logout requests. A blank value yields `None`.
If a qualifier is blank, end the local session without initiating SLO.

## Update stored formats

Received `NameID` and `NameIDPolicy` formats now lose surrounding XML
whitespace. Each internal run becomes one space. Match named variants or
the normalized `NameIdFormat::Custom` URI, including `encrypted`, across
SSO, logout, and identifier management.
