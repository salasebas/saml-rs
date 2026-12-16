# Import peer metadata that publishes one key in each `X509Data`

Since 0.8.1, each `ds:X509Data` of a peer's `KeyDescriptor` gives one key
for verifying the peer's signatures and for encrypting to it.

- A `ds:X509Data` with one certificate gives that certificate's key, as
  before.
- A `ds:X509Data` with a certificate chain gives the key of the certificate
  in which the chain ends, in any order. The certificates of its issuers
  verify no signature and receive no encrypted content. In 0.8.0,
  every certificate verified the peer's signatures, so the key of a
  certificate authority in the chain also signed for the peer. Encryption
  used the first certificate, which is the issuer when the chain lists it
  first.
- Several certificates of one public key, such as a renewed certificate,
  give that key.
- Each `ds:X509Data` of a `ds:KeyInfo` gives its own key, as before.

With a crypto provider, metadata import refuses a `ds:X509Data` of several
certificates that does not identify one key. `IdpDescriptor::from_metadata_xml`,
`SpDescriptor::from_metadata_xml`, `MetadataAggregate::idp_descriptor`,
`MetadataAggregate::sp_descriptor`, `Metadata::from_xml`, `IdpMetadata::from_xml`,
and `SpMetadata::from_xml` return:

- `SamlError::Invalid` when the certificates do not identify one key. That
  key issued no certificate of another public key, and the certificates of
  every other public key reach it through the certificates they issued.
  Examples of refused shapes are two unrelated certificates for a key
  rollover, a chain that lacks a link, two certificates that each issued
  the other, and a certificate outside the chain.
- `SamlError::Crypto` when one of the certificates does not load.
- `SamlError::LimitExceeded` with the new
  `ResourceLimit::X509DataCertificates` when the `ds:X509Data` holds more
  than 8 certificates. If you matched `SamlError::Invalid` for this limit
  in 0.8.1, match `SamlError::LimitExceeded` and its `limit` field instead.
- `SamlError::LimitExceeded` with `ResourceLimit::X509ChainCertificates`
  when distinct multi-certificate groups across the selected roles contain
  more than 32 certificates. Each aggregate lookup counts separately.
  Import counts identical certificate texts in the same order once and
  skips single-certificate groups when it counts. If you matched
  `SamlError::Invalid` for this limit in 0.8.4, match the new limit instead.
  If a peer exceeds the limit, ask it to publish only the end-entity
  certificate for each key.

As in 0.8.1, `IdpDescriptor` and `SpDescriptor` verify a required signature
before they process the role's `ds:X509Data`. If both checks would fail,
the import returns the signature error. For unsigned metadata,
[match `SamlError::SignatureMissing`](errors.md#match-signaturemissing-for-unsigned-metadata)
even if the role publishes two unrelated keys in one `ds:X509Data`.

Import checks a link only between certificates of two public keys, and a
link counts only when bergshamra verifies it. On a build without
`crypto-legacy-algorithms`, such a link signed with SHA-1 fails, so import
refuses a chain that needs it. The refusals apply to a `KeyDescriptor` whose `use` is
`signing`, `encryption`, or absent. In 0.8.0, import accepted these shapes.

`Metadata::x509_certificates` still lists every certificate, issuer
certificates included.

If a peer's import now fails, ask the peer to publish each key in its own
`KeyDescriptor`, with one certificate in its `ds:X509Data`, as the SAML V2.0
Metadata Interoperability Profile §2.5.1 requires.

Since 0.8.1, a message signed with the key of a certificate authority in
the peer's chain fails signature verification.

- The receive and finish operations, such as `finish_sso` and `receive_slo`,
  return `SamlError::SignatureVerification`.
- `answer_artifact_resolve` returns an `AnsweredArtifact` whose `release()` is
  `ArtifactRelease::RequestDenied`. `AnsweredArtifact::error` returns the
  verification error.
- `receive_name_id_management` returns `NameIdManagementReceipt::Refused`,
  whose `reason()` is `NameIdManagementRefusal::RequestDenied`.
  `RefusedNameIdManagement::signature_error` returns the verification error.
