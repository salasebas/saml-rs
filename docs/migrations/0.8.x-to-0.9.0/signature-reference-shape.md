# Handle peer signatures outside the SAML signature shape

This change affects a service provider or identity provider whose peer signs
messages, assertions, or metadata in a form that SAML Core §5.4 does not ask
a signer for. No code fails to compile.

In 0.8, the verifier ran any transform that the crypto provider implements,
such as XPath, XSLT, and Base64, under every profile except `StrictRsaSha2`,
and it ran them before it checked `SignatureValue`. Under the same profiles
it accepted a reference with an empty `URI` or an XPointer, more than one
reference, a signature beside the element it signs, and a repeated
`SignedInfo` or other signature child. Under
`XmlSignatureProfile::AllowProviderSupportedForCompatibility`, the 0.8
default, it also accepted a `ds:Object`.

0.9 checks each signature that it verifies, under every profile, before it
resolves a reference or verifies a signature value. That is every
`ds:Signature` in a received SAML message, the body message's own signature
over SOAP, and the root signature of signed metadata. Each signature must
have:

- one `Reference`, whose `URI` is `#` followed by the `ID` of the element
  that contains the signature;
- the enveloped-signature transform, optionally followed by one
  canonicalization transform;
- no `ds:Object`;
- one `SignedInfo`, `SignatureValue`, `CanonicalizationMethod`,
  `SignatureMethod`, `DigestMethod`, and `DigestValue`, and at most one
  `KeyInfo`, `Transforms`, and `HMACOutputLength`;
- no comment in `SignedInfo` when its `CanonicalizationMethod` keeps
  comments.

The canonicalization transform is exclusive canonicalization, with or
without comments. Except under `StrictRsaSha2`, it can also be inclusive
Canonical XML 1.0 or 1.1. `StrictRsaSha2` now accepts exclusive
canonicalization with comments, which Core §5.4.3 and §5.4.4 list, both in
`SignedInfo` and as the transform.

In the service provider and identity provider receive operations, a
message that breaks these rules fails with one of these errors:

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
shapes with `SamlError::SignedReferenceMismatch`, as in 0.8, and now also
refuses a second canonicalization transform, a transform before the
enveloped-signature transform, and a repeated child.

In 0.8, such a signature failed with `SamlError::SignatureVerification` after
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
