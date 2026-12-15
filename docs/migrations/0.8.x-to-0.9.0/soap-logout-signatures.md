# Check SOAP logout signatures in their envelope

`receive_slo` and `finish_slo` now verify the signature of a SOAP
`LogoutRequest` or `LogoutResponse` where the message sits in the received
envelope. SOAP artifact resolution and SOAP name identifier management verify
their signatures the same way, as
[Update signing keys for SOAP artifact resolution](soap-artifact-signatures.md)
and
[Update signing keys for SOAP name identifier management](soap-name-id-signatures.md)
describe. In 0.8, the crate verified a copy of the body element. The copy kept
the namespaces in scope but lost an `xml` attribute, such as `xml:lang` or
`xml:space`, that the envelope sets. Inclusive canonicalization covers those
attributes.

A message that the peer signed in its envelope with inclusive
canonicalization under such an attribute failed with
`SamlError::SignatureVerification`. It now verifies. The reverse also
changed: if the SOAP layer changes an `xml` attribute that the signed message
inherits after an inclusive signature was made, for example by adding
`xml:lang` to the `Body`, the signature now fails with
`SamlError::SignatureVerification`, where 0.8 accepted it. Ask the peer to
sign the message in the envelope it sends, or to sign with exclusive
canonicalization, which SAML Core §5.4.3 recommends.

## Ask SOAP logout peers for one `#ID` reference

The signature must have one `ds:Reference` whose `URI` is `#` followed by the
message `ID`. Its transforms must be the enveloped-signature transform,
optionally followed by one canonicalization transform, as
[Handle peer signatures outside the SAML signature shape](signature-reference-shape.md)
describes for every received signature. SAML Core §5.4.2 requires that
reference form of signers, and Core §5.4.4 lets a verifier reject other
transforms. Unless `XmlSignatureProfile::StrictRsaSha2` was selected, 0.8
also accepted these forms on SOAP logout:

- a `#xpointer(id('…'))` reference
- a whole-document reference, `URI=""` or `#xpointer(/)`, over the message
  alone
- other transforms

A signature with one of those references now returns
`SamlError::SignedReferenceMismatch`, because SOAP logout checks the
reference against the message `ID` before the general shape check. A
signature with another transform returns `SamlError::AlgorithmUnsupported`.
A second canonicalization transform, or one before the enveloped-signature
transform, returns `SamlError::SignedReferenceMismatch`.

HTTP-POST logout signatures follow the general shape rules, and return the
errors that the shape guide lists.

## Expect `SignatureMissing` before the logout checks for unsigned SOAP logout

With `SoapChannel::unattested()`, an unsigned SOAP logout message now returns
`SamlError::SignatureMissing` before the checks of the logout message, such as
its issuer, and for a `LogoutRequest` its `ID`, `Version`, and
`IssueInstant`. The schema and protocol profile checks of the message come
first, as on the browser bindings, so a `LogoutResponse` without `ID`,
`Version` 2.0, or a UTC `IssueInstant` returns `SamlError::ProtocolProfile`
first. A `SchemaValidator` configured in `XmlPolicy` also checks the envelope
first. In 0.8, an unsigned message that failed a logout check could return
`SamlError::ProtocolProfile` or another validation error first.

Without a crypto provider, the same unsigned message returns
`SamlError::SignatureMissing`. In 0.8, it returned `SamlError::Unsupported`. A
signed message still returns `SamlError::Unsupported`.
