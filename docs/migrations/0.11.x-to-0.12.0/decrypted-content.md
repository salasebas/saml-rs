# Handle refused content in encrypted elements

An `xmlns` declaration outside an XML signature could change how the crate
read the content of an encrypted element. A `NameID` of `josÃ©@example.com`
could become `josé@example.com`, which may be another account. The crate also
parsed that content before it applied `XmlLimits` and the document type
refusal, so an unsigned message could keep a CPU busy.

Decryption now reads the content as UTF-8 and applies those checks first. It
also refuses content that has a character outside ASCII and contains
`encoding="iso-8859-1"` or `encoding='iso-8859-1'`, in any letter case, in its
first 200 bytes. You need no code change. If a peer sends such content, ask the
peer to remove that text, for example from an attribute value.

## Content that does not declare XML

Check the attributes on `EncryptedData`.

- A nonempty `Type` must end in `#Element` or `#Content`.
- If `Type` is absent or empty, a nonempty `MimeType` must contain `xml`.

Previously, the crate accepted other declarations if the plaintext wrapped
the expected element, as in `<x><saml:Assertion>...</saml:Assertion></x>`. Ask the
peer to encrypt the expected element itself and to declare it with
`Type="http://www.w3.org/2001/04/xmlenc#Element"`.

## The text of decrypted XML

For an `AttributeValue` with child elements, `StructuredValue::xml` now
returns the original XML text. Previously, the crate rewrote `<x></x>` as
`<x/>` and normalized line endings. Account for these differences if you
compare or store the text. Parsed values stay the same.

## Key agreement parameters

A ConcatKDF `AlgorithmID`, `PartyUInfo`, or `PartyVInfo` with a character
outside ASCII could cause a panic during decryption. The crate ignored other
values that were not hexadecimal. Decryption now refuses both with
`SamlError::Unsupported`. Ask the peer to send hexadecimal digits, such as
`PartyUInfo="00"`. An empty value stays valid.

## How each operation reports a refusal

Each operation reports these refusals as it reports other content that it cannot
decrypt. For example, `finish_sso` returns an error for an encrypted
assertion, and `receive_sso` returns `RequestedSubjectIdentifier::EncryptedId`
for a requested subject.
