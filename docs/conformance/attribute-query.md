# Attribute query over SOAP

Code: `src/api/attribute_query.rs`, `src/attribute_query.rs`, `src/metadata/authority.rs`, `src/config/metadata_trust.rs`, `src/soap.rs`

Import the authority with `AttributeAuthority::from_signed_metadata` or
choose a trust policy with `AttributeAuthority::from_metadata_xml`.

Select a trusted authority with `sp.attribute_authority(&aa)`. Call
`query(subject, name)` to use the SP's entity ID and clock. Send
`query.request()` over SOAP and pass the synchronous response to
`query.finish(xml, channel)`. The SP reads the clock again at receipt.
To supply the requester and both times yourself, use `AttributeAuthority::query`
and `AttributeQuery::finish`. Browser login never starts a query.
Core §3.3 and Profiles §6 define the exchange. Approved Errata 05 E49
identifies an attribute by both its name and its name format.

The statuses hold on builds with a crypto provider. Without one, signature
verification is unavailable. Authenticate metadata outside the crate. The
[SOAP envelope rules](artifact-resolution.md#soap-envelope-rules) apply.

## Support

| Feature | Section | Requester | Authority |
| --- | --- | --- | --- |
| Attribute query over SOAP | Profiles §6, Bindings §3.2 | [Partial](#partial-support) | Not supported |

## Partial support

The requester reads the SOAP service of a SAML 2.0 attribute authority in
one standalone entity. It does not import the authority's keys or attribute
profiles. It requests one URI-named attribute for a plaintext NameID.
It accepts success without an assertion or one unsigned plaintext assertion
with one attribute statement and the requested attribute. XML signatures,
encryption, multiple assertions and response extensions are outside this subset.

## Rules

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Select an AttributeService from AttributeAuthorityDescriptor | Optional | Metadata §2.4.7, Profiles §6.5 | `AttributeAuthority::from_signed_metadata` and `AttributeAuthority::from_metadata_xml` |
| Send the requester issuer and subject | Mandatory | Profiles §6.4.1, Core §3.3.2 | `AttributeAuthority::query` |
| Check the response issuer and its entity format, status and request ID | Mandatory | Profiles §6.4.2, Core §3.2.2 | `AttributeQuery::finish` |
| Request one attribute without a value filter | Optional | Core §3.3.2.3 | `AttributeAuthority::query` |
| Enforce the time bounds and every audience restriction | Mandatory | Core §2.5.1.1, §2.5.1.4 | Always |

## Library policies

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Require the authority to return the same NameID and qualifiers and the requested attribute name and format | Prevent substitution of another subject or attribute | Core §3.3.2.3, §3.3.4, E49 | Always |
| Select the first HTTPS SOAP endpoint without credentials or a fragment. Check entity and role expiry at both ends | Avoid sending the identifier to a stale service or over cleartext | Metadata §2.4.7 | Always |
| Require mutual authentication, confidentiality and integrity | The channel protects the subject and authenticates both unsigned messages | Profiles §6.3 | Always |
| Require the authority as assertion issuer and the requester in an audience restriction. Reject a response Destination | The requester trusts one authority and has no receiving URL on the synchronous channel | Profiles §6.4.2, Core §3.2.2 | Always |
| Accept no confirmation, empty sender-vouches or one bearer confirmation for this requester and request. Check its time bounds without skew | The authenticated authority vouches for the subject. The requester cannot check address constraints | Profiles §§3.2, 3.3 | Always |
| Consume the query once | A fresh random request ID binds the response to one exchange | Core §3.2.2 | Always |

## Application duties

| Duty | Level | Section |
| --- | --- | --- |
| Authenticate the metadata, authorize the authority for this subject and attribute, and enforce metadata refresh | Library policy | Metadata §2.4.7 |
| Send the request directly and synchronously with its headers | Mandatory | Profiles §6.3.1, Bindings §3.2 |
| Authenticate the configured peer, disable redirects and attest the actual channel to `finish` | Library policy | Profiles §6.3, Bindings §3.2 |
