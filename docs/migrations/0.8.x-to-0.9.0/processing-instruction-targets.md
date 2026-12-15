# Handle documents with a malformed processing instruction target

This change affects code that receives SAML messages, SOAP envelopes, or
metadata. No code fails to compile.

saml-rs now checks the target of every processing instruction in a received
document. The target must be an XML `NCName`: a name of XML name characters
with no colon, as XML 1.0 §2.6 and Namespaces in XML 1.0 §7 require. saml-rs
0.8 checked only that the target was not `xml`, so it accepted a document
with a processing instruction such as `<?publisher:note data?>` or
`<?1note data?>`. That document now fails with `SamlError::Xml`. A received
SOAP envelope fails with `SamlError::SoapEnvelope` with the `Client` fault
code, and its source is the XML error.

A processing instruction with a target such as `<?publisher-note data?>` is
read as before, and saml-rs acts on none. If a peer sends a malformed target,
ask the peer to fix it.
