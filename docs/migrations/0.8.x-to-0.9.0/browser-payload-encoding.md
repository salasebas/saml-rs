# Handle browser binding messages that declare another encoding

This change affects code that receives SAML messages over HTTP-Redirect,
HTTP-POST, or HTTP-POST-SimpleSign. No code fails to compile.

saml-rs 0.8 read a browser binding message, after base64 and DEFLATE
decoding, as UTF-8 whatever its XML declaration named. saml-rs now reads the
message as XML 1.0 §4.3.3 reads bytes without transport information about
their encoding:

- A message that starts with the UTF-16 byte order mark `FE FF` or `FF FE`
  is read as UTF-16. saml-rs 0.8 refused it. Its declaration, if it names an
  encoding, must name `UTF-16`.
- A message that starts with the UTF-8 byte order mark is read as UTF-8, as
  before. Its declaration, if it names an encoding, must name `UTF-8`.
- Any other message is read in the encoding that its declaration names,
  `UTF-8`, `ISO-8859-1`, or `US-ASCII`, and as UTF-8 when it names none.

The names are compared without regard to case. A message whose declaration
names another encoding, such as `windows-1252`, `latin1`, or `UTF-16` without
a byte order mark, now fails with `SamlError::Xml` before any signature is
checked. A message that declares `US-ASCII` and has a byte above `7F` fails
the same way. saml-rs 0.8 accepted both when their bytes were UTF-8.

Three kinds of peer are affected:

- A peer that writes ISO-8859-1 and declares it. saml-rs 0.8 refused its
  message when it had a byte above `7F`, and now reads it.
- A peer that writes another encoding, such as windows-1252, and declares
  it. Ask the peer to configure its serializer to write UTF-8 or ISO-8859-1.
- A peer that writes UTF-8 bytes under a declaration that names another
  encoding, such as `<?xml version="1.0" encoding="ISO-8859-1"?>`. saml-rs
  now reads each byte above `7F` of such a message as one ISO-8859-1
  character. An XML signature over the message then fails with
  `SamlError::SignatureVerification`, and a SimpleSign signature fails with
  `SamlError::Unsupported`. An unsigned message, or one with an
  HTTP-Redirect signature, is accepted with those characters and no error.
  Ask the peer to declare `encoding="UTF-8"` or to leave the `encoding` out.

When the peer changes what it sends, it computes any HTTP-Redirect or
SimpleSign signature over the new message. A peer whose message carries a
declaration that names UTF-8, or no declaration, is not affected.

A signed SimpleSign message, one with `SigAlg` and `Signature`, fails with
`SamlError::Unsupported` when its bytes are not the UTF-8 form of its
characters: a message in UTF-16, or in ISO-8859-1 with a byte above `7F`.
The binding does not say how such a message is signed.

A `SchemaValidator` receives the decoded characters. The XML declaration of a
UTF-16 or ISO-8859-1 message still names that encoding, so a validator that
hands the string's bytes to an XML parser must tell the parser that they are
UTF-8.

SOAP envelopes and metadata are not affected. saml-rs reads a document that
you pass as a Rust string as the characters of that string, whatever its
declaration names.
