# Import peer metadata and select endpoints

[Upgrade guide](README.md)

## Verify signatures at import

Replace `Metadata::verify_signature*`, `crypto::verify_metadata_signature*`,
and `MetadataSignatureVerification` with descriptor import. Pin the publisher's
certificates and supply the expected entity ID. The old verifiers could return
`Ok(false)`, which passed through `?`.

```rust
use saml_rs::{CertificatePem, IdpDescriptor, SamlError};

fn import(xml: &str, pins: &[CertificatePem]) -> Result<IdpDescriptor, SamlError> {
    IdpDescriptor::from_signed_metadata("https://idp.example.com/metadata", xml, pins)
}
```

Use the same method on `SpDescriptor`. For an explicit trust policy,
call `from_metadata_xml(expected_id, xml, trust)`. For custom XML limits or schema
validation, use `from_metadata_xml_with_xml_policy`. Limits also apply to
verification. See [metadata readers and generators](metadata-api.md).

Import checks the signature before processing peer keys.

- `SamlError::SignatureMissing` means the document is unsigned.
  `SamlError::SignatureVerification` means no pinned certificate verified it.
- `SamlError::SignedReferenceMismatch` indicates an invalid signature shape.
  Require exactly one signature directly under the root, with one reference
  to the root's `#ID` and the enveloped-signature transform.
- `RequireSignature` allows only enveloped-signature and exclusive
  canonicalization transforms. Rename
  `RequireSignatureAllowingOtherCanonicalization` to
  `RequireSignatureAllowingInclusiveCanonicalization` for Canonical XML 1.0
  or 1.1 with or without comments.
- `RequireSignature` rejects MD5 and RIPEMD-160 with
  `SamlError::AlgorithmUnsupported` and refuses RSA keys below 2048 bits.
  `RequireSignatureAllowingWeakAlgorithms` permits these where
  the crypto provider supports them.

Replace `UnsignedForCompatibility` with `Unverified` only if you establish
origin and integrity independently. It skips even a present signature.

Replace `signed_entity_descriptor_xml()` with `signed_metadata_xml()` and
`was_verified_with_pinned_certificates()` with `signed_metadata_xml().is_some()`.
`Some` identifies the signed entity or enclosing group verified under your
policy at import. Check expiry separately. `Unverified` always yields `None`.

## Import groups and check expiry

Pass the complete federation document to
`MetadataAggregate::from_xml(xml, trust, limits)?`. Pin the federation
publisher and size limits for the feed. Call `idp_descriptor` or `sp_descriptor`
by entity ID to reuse root verification and retain inherited attributes and
validity bounds. Handle `SamlError::MetadataEntityNotFound` and
`SamlError::DuplicateMetadataEntity`. Ask the publisher to resolve duplicates.

To require a root expiry within 14 days, apply the optional check immediately
after importing an aggregate or descriptor.

```rust
use saml_rs::{MetadataAggregate, SamlError};
use std::time::{Duration, SystemTime};

fn check_expiry(feed: MetadataAggregate, now: SystemTime) -> Result<MetadataAggregate, SamlError> {
    feed.require_root_valid_until(now, Duration::from_secs(14 * 86_400))
}
```

Child expiry dates do not count. Handle
`SamlError::MetadataRootValidUntilRefused` with `RootValidUntilReason::Missing`
or `BeyondMaxValidity`. After a refused refresh, use previously accepted
descriptors only until they expire.

## Correct peer XML

Ask the publisher to correct and re-sign affected documents.

- Use `urn:oasis:names:tc:SAML:2.0:metadata` for every enclosing group,
  entity, endpoint, and `NameIDFormat`. Place entities directly in groups
  and endpoints and formats directly in selected roles. Foreign elements
  disappear from lookups. A single-entity import can fail with
  `MissingMetadata("EntityDescriptor")`.
- Leave `entityID` and `validUntil` unprefixed. Trim the configured entity ID
  and replace internal XML whitespace runs with one space to match
  `entity_id()`. Midnight at `24:00:00Z` now means the start of the next day.
- Write `AuthnRequestsSigned`, `WantAssertionsSigned`, and
  `WantAuthnRequestsSigned` without prefixes. Use `true`, `1`, `false`, or
  `0`. Invalid values and metadata-qualified flags fail with
  `SamlError::Invalid`. Other namespaces are ignored. Missing flags mean false.
- Only unqualified `KeyDescriptor` attributes named `use` restrict key
  purpose. A key with only `md:use="encryption"` now also verifies signatures.
  Check key assignments if you see `NoTrustedCertificate` or `SignatureVerification`.

## Publish one certificate per key

Ask peers to publish each key in a separate `KeyDescriptor` with one
end-entity certificate in `ds:X509Data`. Since 0.8.1, each group supplies
one key, even with renewals or an unordered chain. Only the leaf key
verifies peer signatures or receives encrypted content.

With crypto enabled, handle these import errors.

| Error | Cause |
| --- | --- |
| `SamlError::Invalid` | Unrelated keys, a cycle, or an incomplete or unverifiable chain. SHA-1 links require `crypto-legacy-algorithms`. |
| `SamlError::Crypto` | A certificate in a chain fails to load. |
| `SamlError::LimitExceeded` with `ResourceLimit::X509DataCertificates` | More than 8 certificates in one group. |
| `SamlError::LimitExceeded` with `ResourceLimit::X509ChainCertificates` | More than 32 certificates across distinct multi-certificate groups in selected roles per lookup. Identical texts in the same order count once. |

Match both limits separately from `Invalid`. Messages signed by an issuer
key fail with `SignatureVerification`. For artifact or NameID management
requests, check `RequestDenied` and read `AnsweredArtifact::error()` or
`RefusedNameIdManagement::signature_error()`.

## Select endpoints by role

Check every SAML 2.0 SP `AssertionConsumerService` and IdP
`ArtifactResolutionService`. Import returns `SamlError::Invalid` for missing
`Binding`, missing or empty `Location`, missing or noninteger `index`, or
invalid `isDefault`. Use the signing flag boolean values. Import still accepts
empty bindings, whitespace-only locations, and out-of-range integers.
Artifact accessors can return empty strings and reject indexes outside
0 through 65535.

For unsolicited SSO and requests without an ACS URL or index, use the
requested or selected response binding. The first SAML 2.0 SP role offering
that binding determines the default ACS within that binding. A later role's
`isDefault="true"` cannot override it. This also applies to
`assertion_consumer_location`, refusals, and artifact responses. If no
endpoint matches, handle `SamlError::MissingMetadata("AssertionConsumerService")`
when trying another binding. The first published binding in your order wins.

For an ACS index repeated within one role, the first endpoint wins across
all bindings, including PAOS. Across roles, a shared index returns
`SamlError::Invalid`. Match the variant because the message changed.
Send the ACS URL or a unique index to avoid ambiguity.

`IdpMetadata::artifact_resolution_services()` now allows repeated indexes
across roles. Duplicates within a role still fail. Replace a list search
with `metadata.artifact_resolution_service(artifact.endpoint_index())?`.
Expect `Ok(None)` for an absent index and `SamlError::Invalid` if several
roles publish that index. Artifact issuance and resolution now tolerate
unrelated indexes shared across roles.
