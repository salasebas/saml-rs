# Expect a `PrefixList` in signatures over `xsi:type` values

This change affects code that compares the XML that saml-rs signs as text,
such as a test that holds an expected `Response`. No code fails to compile,
and no option writes the 0.8.0 form.

Since 0.8.1, an embedded XML signature names the prefixes of the signed element's
`xsi:type` values in an `ec:InclusiveNamespaces` `PrefixList` on its exclusive
canonicalization transform. Exclusive canonicalization signs a namespace
declaration only where an element or attribute name uses its prefix. In 0.8.0
the transform had no `PrefixList`, so anyone who held a signed response could
change the namespace that `xsi:type="xs:string"` names and keep the signature
valid.

Before (0.8.0):

```xml
<ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
```

Since 0.8.1:

```xml
<ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"><ec:InclusiveNamespaces xmlns:ec="http://www.w3.org/2001/10/xml-exc-c14n#" PrefixList="xs"/></ds:Transform>
```

A signature carries the list when the element it signs holds an `xsi:type`
value in plaintext at the time of signing:

- A `Response` or `Assertion` from `respond_sso`, `initiate_sso`,
  `respond_sso_artifact`, or `initiate_sso_artifact` with a typed text value.
  The identity provider omits `xsi:type` for `subject-id` and `pairwise-id`.
  If any value of an attribute is a `NameId`, it also omits `xsi:type` for
  every value of that attribute, including text. For other text values it
  writes `xsi:type="xs:string"`, or `xsd:string` when the assertion prefix
  is `xs`. The identity provider encrypts attributes before
  it signs the assertion, and the assertion before it signs the response. A
  signature whose element holds the values only in encrypted form gets no
  list.
- An `AuthnRequest` sent over HTTP-POST whose `StartSso::extension` element
  holds an `xsi:type` value. `StartSso::extension` replaces the 0.8 request
  template, whose content was signed without the list. An unprefixed value
  adds `#default` to the list.

Other signed messages are written as before. A transform list that selects
`TransformAlgorithm::CanonicalXml` gets no `PrefixList`, because Canonical XML
signs every declaration in scope. HTTP-Redirect and HTTP-POST-SimpleSign
signatures cover the message text itself and do not change.

`start_sso` now returns `SamlError::Invalid` for a signed HTTP-POST request
whose extension element has an `xsi:type` prefix with U+1680 OGHAM SPACE MARK
in it, unless the reference transforms select Canonical XML instead of
exclusive canonicalization. That character is legal in an XML name, but the signature provider reads
it as a separator inside the `PrefixList`. Rename such a prefix.

A verifier that implements exclusive canonicalization reads the list, saml-rs
0.8 included. The typed parser of simplesamlphp/xml-security 2.3.2 refuses
the `#default` token. If such a peer receives your requests, write each
`xsi:type` value in an extension element with a prefix.

To upgrade, update the XML that your tests expect, or parse the signed XML and
compare its values instead of its text.
