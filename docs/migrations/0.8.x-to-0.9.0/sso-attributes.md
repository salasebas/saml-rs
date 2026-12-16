# Read and issue SSO attributes

[Upgrade guide](README.md)

## Read values by kind

`AttributeValue` is now a non-exhaustive enum. `as_str()` returns
`Option<&str>` and yields `Some` only for `Text`. Replace `map` with
`and_then` when you read an optional value.

```rust,ignore
let mail = session.attributes().first_value("mail").and_then(AttributeValue::as_str);
```

| Received value | How to read it |
| --- | --- |
| Text, including an empty string | Use `as_str()`. |
| Empty with `xsi:nil="true"` or `"1"` | Replace `is_null()` with `matches!(value, AttributeValue::Null)`. |
| A single SAML `NameID` surrounded only by XML whitespace | Use `name_id()`. Include the issuer and the entire `NameId`, including qualifiers, in account keys. |
| Other content with child elements | Replace `structured_xml()` with a match on `AttributeValue::Structured(content)` and call `content.xml()`. |

Invalid boolean syntax or content in a nil value causes
`SamlError::ProtocolProfile`. Ask the IdP to omit `xsi:nil` when it sends content.

Match normalized `NameFormat` values. The SP trims XML whitespace and
collapses internal runs to one space. Standard URIs now match named variants.
Attributes with identical `Name` and normalized format merge. Equality now
includes the first element's `FriendlyName`. Set it with `with_friendly_name`
in expected values.

## Check XML attributes on incoming messages

Both roles now read only unprefixed SAML attributes across all bindings,
including decrypted content. Namespace declarations and prefixed attributes
supply no value. Ask peers to send unprefixed required attributes.
A missing `Attribute` name causes `SamlError::ProtocolProfile` even though
`Name=""` still parses.

A prefixed `ID` can trigger `ProtocolProfile` and cannot establish signature
coverage. Missing coverage can cause `SignedReferenceMismatch` or
`PotentialWrappingAttack` for multiple assertions.

## Issue attributes at the IdP

Replace `LoginResponseTemplate::attributes` with `SsoAssertion::attributes`.
These checks prevent `SamlError::Invalid` in SSO and artifact responses.

- Supply a nonblank `Name`. Omit blank `FriendlyName` labels. Use an empty
  string for an empty value. Whitespace alone fails.
- For `AttributeNameFormat::Uri`, supply an absolute URI reference without
  padding. Use `Basic` or `Unspecified` for short names like `mail`.
  `with_name_format` recognizes standard URIs even in padded `Custom` values.
- Use `AttributeValue::new` for text or `AttributeValue::from` for a
  `NameId`. The IdP rejects null and structured values. Both metadata
  generators accept only text.

## Check subject and pairwise identifiers

For `subject-id` and `pairwise-id`, use `SubjectId::try_new` or
`PairwiseId::try_new`, then `Attribute::from`. Send each identifier once
with the URI name format and one `uniqueID@scope` value. Keep the unique ID
in one case and the scope lowercase. The IdP omits `xsi:type`.

At the SP, `SsoSession::subject_id()` and `pairwise_id()` now recognize
padded URI and unspecified formats. Handle `Ok(None)` for absence and
`SamlError::ProtocolProfile` for malformed identifiers. Verify that the
issuer can assert the scope before selecting an account.

## Configure encryption

An SP without a decryption credential now returns `SamlError::Unsupported`
for encrypted attributes or subject identifiers. Load the private key and
certificate with `Credentials::with_decryption_credential` and republish
metadata, or ask the IdP to stop encrypting those values.

Publish encryption certificates on the first SP role that lists the
receiving assertion consumer service. The IdP tries eligible keys in
metadata order and uses the first usable key. No certificate on that role
causes `SamlError::MissingMetadata`. If all keys fail, the IdP returns the first
`SamlError::Crypto`. Attribute encryption alone needs no key when
the assertion has no attributes.
