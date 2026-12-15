# Handle peer signatures outside the SAML signature shape

This change affects service providers and identity providers that verify
signed messages, assertions, or metadata. If you already use 0.8.1, check
how you [handle signature processing limits](#handle-signature-processing-limits).

## Check the signature shape

In 0.8.0, the verifier ran any transform that the crypto provider implements,
such as XPath, XSLT, and Base64, under every profile except `StrictRsaSha2`,
and it ran them before it checked `SignatureValue`. Under the same profiles
it accepted a reference with an empty `URI` or an XPointer, more than one
reference, a signature beside the element it signs, and a repeated
`SignedInfo` or other signature child. Under
`XmlSignatureProfile::AllowProviderSupportedForCompatibility`, the 0.8
default, it also accepted a `ds:Object`.

The verifier checks the signature shape under every profile before it
resolves a reference or verifies a signature value. It checks every
`ds:Signature` in a received SAML message, the body message's own signature
over SOAP, and the root signature of signed metadata.

- Use one `Reference` whose `URI` is `#` followed by an ID.
- Use the enveloped-signature transform, optionally followed by one
  canonicalization transform.
- Omit `ds:Object`.
- Include one `SignedInfo`, `SignatureValue`, `CanonicalizationMethod`,
  `SignatureMethod`, `Transforms`, `DigestMethod`, and `DigestValue`.
- Include at most one `KeyInfo` and one `HMACOutputLength`.
- Omit comments in `SignedInfo` when its `CanonicalizationMethod` keeps
  comments.

For a signature to authenticate an element, its reference must resolve to
the element that contains the signature.

The canonicalization transform is exclusive canonicalization, with or
without comments. Except under `StrictRsaSha2`, it can also be inclusive
Canonical XML 1.0 or 1.1. `StrictRsaSha2` now accepts exclusive
canonicalization with comments, which Core §5.4.3 and §5.4.4 list, both in
`SignedInfo` and as the transform.

The service provider and identity provider receive operations report the
error that matches the input.

| Input | Error |
| --- | --- |
| A transform outside the list, or a `Transform` element outside the XML-DSig namespace | `SamlError::AlgorithmUnsupported` |
| A `URI` that is empty, `#` alone, or an XPointer | `SamlError::ReferenceResolution` with `ReferenceResolutionReason::UnsupportedReferenceUri` |
| A `URI` outside the document, as in 0.8 | `SamlError::ReferenceResolution` with `ReferenceResolutionReason::ExternalReference` |
| Any other shape, including a verified signature that references an element other than the one that contains it | `SamlError::SignedReferenceMismatch` |

Over SOAP, a `URI` that is not `#` followed by the message `ID`, an empty or
XPointer one included, fails with `SamlError::SignedReferenceMismatch`. SOAP
logout and the SOAP artifact resolution and name identifier management
initiators, `ArtifactResolution::finish` and `StartedNameIdManagement::finish`,
return it. The responders, `answer_artifact_resolve` and
`receive_name_id_management`, answer such a request with `Requester` and
`RequestDenied` when they would otherwise answer it, and
`AnsweredArtifact::error` and `RefusedNameIdManagement::signature_error`
return the error as its cause. For a request whose `Version` declares a
later major version, which no such status may answer, they return the error
itself. Signed metadata import refuses most of these
shapes with `SamlError::SignedReferenceMismatch`, as in 0.8.0, and now also
refuses a second canonicalization transform, a transform before the
enveloped-signature transform, and a repeated child.

In 0.8.0, such a signature failed with `SamlError::SignatureVerification` after
verification, or the verifier ignored it when it was not directly in the
message or in one of its assertions.

Signatures that saml-rs writes with the default
`AlgorithmPolicy::signed_reference_transforms` have this shape, and so does
the default output of the OpenSAML, PySAML2, SimpleSAMLphp, crewjam/saml,
ruby-saml, and samlify signers for an element with an `ID`. A
`signed_reference_transforms` list with a second canonicalization transform
or another transform signs messages that a saml-rs peer refuses. No option
accepts another shape. If a peer's messages now fail with one of these
errors, ask the peer to sign each element with an enveloped signature over
its own `ID`, with the enveloped-signature and exclusive canonicalization
transforms, as SAML Core §5.4 describes.

## Handle signature processing limits

Version 0.8.1 introduced three fixed limits. If you matched
`SamlError::Invalid` with `ERR_XML_LIMIT_EXCEEDED`, match
`SamlError::LimitExceeded` and its `limit` and `maximum` fields instead.
Changing `XmlLimits` does not raise these limits.

| `limit` | `maximum` | What to ask the peer to change |
| --- | --- | --- |
| `ResourceLimit::XmlSignatures` | 16 signatures per message | Remove unnecessary signatures, including those in extensions. |
| `ResourceLimit::SignedInfoElements` | 64 elements per `SignedInfo`, including itself | Remove extra elements from `SignedInfo` and keep one reference. |
| `ResourceLimit::CanonicalizationWorkPerElement` | 32 units per document element across all processed signatures | Use exclusive canonicalization and list only the prefixes the signature needs in each `InclusiveNamespaces` `PrefixList`. |

The 16-signature limit now spans verification before and after decryption.
A signed response with 14 signed plaintext assertions and one signed
encrypted assertion uses all 16 slots. A signature checked again after
decryption counts again.

Each signature costs one unit per element plus one for each prefix listed
on its `CanonicalizationMethod` and reference transform. An inclusive
reference transform, or no canonicalization transform, also costs one unit
per namespace binding in scope at each element. Each full KiB of prefixes
and namespace names across those bindings adds one unit per inclusive pass.
The verifier compares the total with 32 times the document's element count.
