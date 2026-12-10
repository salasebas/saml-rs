# XML signature processing

This page covers inbound embedded-signature processing in the public XML
verification functions and the internal verifier used by typed and raw flows.
It does not claim conformance with an entire SAML profile or binding.

| Rule | Actor and condition | Scope and basis |
| --- | --- | --- |
| References in every processed signature stay within the input document | Library verifier, before resolving references or executing transforms, including optional signatures outside SAML candidate positions | Library policy. Core §5.4.2 requires a SAML signer to reference the ID of the signed assertion or protocol message. It does not require a receiver to reject every extension signature with other references. Rejecting such references before processing prevents local-file resolution by the dependency |
| Reference transforms, the size of `SignedInfo`, and the number and canonicalization work of signatures are checked before processing | Library verifier, for every processed signature, including invalid and unrelated signatures | Library policy beyond Core §5.4.4's permission to reject other transforms. Every profile allows only the enveloped-signature transform followed by at most one canonicalization transform, and the strict profile allows only XML-DSig enveloped-signature and exclusive canonicalization transforms. A `SignedInfo` holds at most 64 elements, a message at most 16 processed signatures, and those signatures canonicalize each element of the message at most 32 times. The rules and errors are in [XML security algorithms](xml-security-algorithms.md) |
| Every processed signature has the shape of a SAML signature | Library verifier, before resolving references or executing transforms, for every processed signature, including invalid and unrelated signatures | Library policy. Core §5.4.2 requires a SAML signer to write an enveloped signature with a single `ds:Reference` to the `ID` of the signed element, and states no receiver rejection. Under every profile, a reference `URI` that is empty, `#` alone, or an XPointer returns `SamlError::ReferenceResolution` with `ReferenceResolutionReason::UnsupportedReferenceUri`. A second `Reference`, a missing `Transforms`, a `ds:Object`, a second `SignedInfo`, `SignatureValue`, `KeyInfo`, `CanonicalizationMethod`, `SignatureMethod`, `HMACOutputLength`, `Transforms`, `DigestMethod`, or `DigestValue`, and a comment in a `SignedInfo` whose `CanonicalizationMethod` keeps comments return `SamlError::SignedReferenceMismatch`. The dependency reads the first of each repeated child and canonicalizes `SignedInfo` without comments, so a repeated child or such a comment would sit outside the checks of this library or outside the signature |
| A signature that authenticates the accepted content references the element that contains it | Library verifier, after cryptographic verification, for each signature that covers the accepted content | Library policy. Core §5.4.2 makes a SAML signature enveloped in the element it signs. A verified signature whose one reference resolves to another element, such as a sibling or an ancestor, returns `SamlError::SignedReferenceMismatch` |
| A reference covers an element only when the verifier resolved it to that element and it names the element's unqualified `ID`, or its unqualified `AssertionID` when it has no `ID` | Library verifier, after cryptographic verification, for the covered content and for each signature a flow reports | Library policy. Core §5.4.2 requires the signer to reference the `ID` of the signed element, and the SAML schemas declare `ID` and `AssertionID` in no namespace. The dependency matches `ID` by local name in any namespace, so a reference that it resolved through a prefixed `ID` covers no element. A document in which two `ID` or `AssertionID` attributes, prefixed or not, carry the same value is refused with `SamlError::PotentialWrappingAttack` before any signature is processed |
| Public verification success includes covered content | Library verifier, after cryptographic verification | Library API contract. Assertion-bearing protocol responses retain their existing direct-Assertion coverage and extraction rules. Other documents require root coverage. A signature over a different sibling object is insufficient |

The [protocol schema](https://docs.oasis-open.org/security/saml/v2.0/saml-schema-protocol-2.0.xsd)
places optional `ds:Signature` and `samlp:Extensions` children on
`RequestAbstractType` and `StatusResponseType`. `ExtensionsType` permits
foreign-namespace elements with lax processing. Signature placement alone
therefore does not describe every XML-DSig signature the dependency processes.

[Core §§5.4.2–5.4.4](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf)
distinguish the signed assertion or protocol message from its XML container.
For SAML signature verifiers, §5.4.4 requires preservation of message content
when other transforms are accepted. The preflight restrictions above are
implementation controls, not a new receiver `MUST` inferred from signer rules.
[Approved Errata 05](https://docs.oasis-open.org/security/saml/v2.0/errata05/os/saml-v2.0-errata05-os.html)
E91's Object recommendation is enforced under every profile before any
signature is verified. E93's correction to Profiles §4.1.3.5 permits a signed Assertion
or Response for HTTP-POST browser SSO. This change preserves that choice.

The pinned `bergshamra-dsig` 0.12.0
[`DsigContext`](https://github.com/kushaldas/bergshamra/blob/9fcc0c1e1cc0145fb0b8cf417aaa694a635f212c/crates/bergshamra-dsig/src/context.rs)
has no option to disable relative-file references. Its
[`verify` source](https://github.com/kushaldas/bergshamra/blob/9fcc0c1e1cc0145fb0b8cf417aaa694a635f212c/crates/bergshamra-dsig/src/verify.rs)
resolves references and executes transforms before verifying `SignatureValue`.
The first-signature function processes the first XML-DSig descendant in
document order. The all-signatures function processes every XML-DSig
descendant and turns individual processing failures into invalid results.
Preflight uses the same namespace-aware dependency DOM and document order.
