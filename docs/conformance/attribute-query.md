# Attribute query over SOAP

Code: `src/api/attribute_query.rs`, `src/attribute_query.rs`, `src/soap/query.rs`, `src/metadata/authority.rs`, `src/metadata/key_certificates.rs`, `src/crypto/verify.rs`, `src/config/metadata_trust.rs`, `src/soap.rs`

Import the authority with `AttributeAuthority::from_signed_metadata` or
choose a trust policy with `AttributeAuthority::from_metadata_xml`.

Select a trusted authority with `sp.attribute_authority(&aa)`. Call
`query(subject, name)` for one attribute or `query_many(subject, &names)`
for a collection. Both use the SP's entity ID and clock. Send
`query.request()` over SOAP and pass the synchronous response to
`query.finish(xml, channel)`. The SP reads the clock again at receipt.
For standalone use, pass the requester and send time to
`AttributeAuthority::query` or `AttributeAuthority::query_many` and the
receipt time to `finish`. Browser login never starts a query.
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
one standalone entity. It requests all values of one or more explicit
URI names for a plaintext NameID. It accepts success without an assertion
or one plaintext assertion with one nonempty attribute statement.
The authority can return any subset in any order. Encryption,
multiple assertions, attribute profiles and response extensions remain outside
this subset.

## Request several attributes

Pass unique absolute URI names. Core §3.3.2.3 gives an empty selection
the meaning “all attributes”, so the requester rejects it. The authority
can omit names under its release policy. Look up each result by name even
though `finish` preserves request order.

```rust,ignore
let names = ["urn:oid:0.9.2342.19200300.100.1.3", "urn:oid:2.5.4.42"];
let query = sp.attribute_authority(&aa).query_many(subject, &names)?;
let (xml, channel) = post_mtls(query.request())?;
let released = query.finish(&xml, channel)?;
let uri = released.in_format(&AttributeNameFormat::Uri);
let mail = uri.text_values(names[0])?;
let given_name = uri.text_values(names[1])?;
```

An absent name yields `None`. A present attribute without values yields
`Some(vec![])`. Only success without an assertion yields empty `Attributes`.
An omission alone does not tell you why the authority withheld a name.

## Handle a SOAP fault

If you need a fault code, keep the HTTP status and the response body.
Call `query.finish_with_fault(xml, channel)` once on the same exchange.
For a standalone query, pass the receipt time as the third argument.
For `query_many`, match `MultiAttributeQueryOutcome::Response(attributes)` or
`MultiAttributeQueryOutcome::Fault(code)`. Both paths check the channel and metadata validity before reading the body.

```rust,ignore
match (status, query.finish_with_fault(xml, channel)?) {
    (200, AttributeQueryOutcome::Response(attribute)) => use_optional_attribute(attribute),
    (500, AttributeQueryOutcome::Fault(code)) => record_transport_failure(code),
    _ => return Err("unexpected HTTP status for SOAP reply".into()),
}
```

The code is a `ReceivedSoapFaultCode`. Keep it internal. Do not retry
automatically or treat the fault as a verified SAML refusal. Malformed
replies and unsuccessful SAML statuses still return `Err`. Use `finish`
when you need only the attribute. It rejects SOAP faults with
`SamlError::ProtocolProfile`.

## Verify a signed reply

Use the same API for signed and unsigned replies. The SP applies
`SpValidationPolicy::xml_signatures` to each direct signature on the
`Response` or `Assertion`.
The default and the standalone query use `ExcludeWeakAlgorithms`.
Select `StrictRsaSha2` on the SP to require RSA with SHA-2.
[Algorithm support](xml-security-algorithms.md#signature-algorithms-by-build)
also depends on the crypto provider. Supply trusted metadata
with the signing certificate on the role that advertises the SOAP endpoint.
The [peer test](../../tests/attribute_query.rs) uses a local certificate
from a private temporary directory and a curl helper that authenticates both
ends. In that test, `MAIL` is `urn:oid:0.9.2342.19200300.100.1.3`.

```rust
let query = sp.attribute_authority(&aa).query(NameId::new("alice"), MAIL)?;
let xml = post(&dir, query.request())?;
let channel = SoapChannel::mutually_authenticated_confidential();
let mail = query.finish(&xml, channel)?.ok_or("missing mail")?;
assert_eq!(mail.text_values()?, ["a@example.org", "b@example.org"]);
```

`Ok(None)` means the authority returned success without an assertion.
Treat `Err` as a failed exchange.

Run the [PySAML2 7.5.5 peer](../../interop/attribute_query.py) from the
repository root with uv, OpenSSL, curl and xmlsec1 on PATH.

```sh
uv run --python 3.12 interop/attribute_query.py
cargo test --locked --lib attribute_query
cargo test --locked --test attribute_query
```

PySAML2 parses the request and signs the response with RSA-SHA256. The test
checks selector order and format, reversed release order, each single-name
subset, both mail values, tampering after signing, an unrelated request ID,
expiry, an empty release and a signed Responder error over mutual TLS. For the empty release the peer
uses PySAML2's response builder directly. Rust tests cover assertion-only
and dual signatures, including an invalid inner signature under a valid
response signature.

## Rules

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Select an AttributeService from AttributeAuthorityDescriptor | Optional | Metadata §2.4.7, Profiles §6.5 | `AttributeAuthority::from_signed_metadata` and `AttributeAuthority::from_metadata_xml` |
| Send the requester issuer and subject | Mandatory | Profiles §6.4.1, Core §3.3.2 | `AttributeAuthority::query` and `AttributeAuthority::query_many` |
| Check the response issuer and its entity format, status and request ID | Mandatory | Profiles §6.4.2, Core §3.2.2 | `AttributeQuery::finish` and `MultiAttributeQuery::finish` |
| Request attributes without value filters | Optional | Core §3.3.2.3 | `query` and `query_many` |
| Enforce the time bounds and every audience restriction | Mandatory | Core §2.5.1.1, §2.5.1.4 | Always |

## Library policies

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Require the authority to return the same NameID and qualifiers and only requested names in URI format | Prevent substitution of another subject or attribute | Core §3.3.2.3, §3.3.4, E49 | Always |
| Reject repeated response names and empty statements | Avoid merging ambiguous releases or treating malformed content as an empty release | Core §2.7.3, §3.3.2.3, E49 | Always |
| Select the first HTTPS SOAP endpoint without credentials or a fragment. Check entity and role expiry at both ends | Avoid sending the identifier to a stale service or over cleartext | Metadata §2.4.7 | Always |
| Verify every direct Response and Assertion signature with the selected role's signing or unspecified-use X.509 keys | Bind each signature to its parent. A valid signature cannot excuse another invalid signature | Core §5.4, Metadata §2.4.1.1 | Always |
| Require mutual authentication, confidentiality and integrity | Protect the subject and authenticate the request and any unsigned response fields | Profiles §6.3 | Always |
| Require the authority as assertion issuer and the requester in an audience restriction. Reject a response Destination | The requester trusts one authority and has no receiving URL on the synchronous channel | Profiles §6.4.2, Core §3.2.2 | Always |
| Accept no confirmation, empty sender-vouches or one bearer confirmation for this requester and request. Check its time bounds without skew | The authenticated authority vouches for the subject. The requester cannot check address constraints | Profiles §§3.2, 3.3 | Always |
| Consume the query once | A fresh random request ID binds the response to one exchange | Core §3.2.2 | Always |

## Application duties

| Duty | Level | Section |
| --- | --- | --- |
| Authenticate the metadata, authorize the authority for this subject and every requested attribute, and enforce metadata refresh | Library policy | Metadata §2.4.7 |
| Send the request directly and synchronously with its headers | Mandatory | Profiles §6.3.1, Bindings §3.2 |
| Authenticate the configured peer, disable redirects and attest the actual channel to `finish` | Library policy | Profiles §6.3, Bindings §3.2 |
