# Assertion retrieval by URI

Code: `src/api/assertion_uri.rs`, `src/binding/query.rs`, `src/xml/fragment.rs`

An IdP can keep an `IssuedAssertion` from `Outbound::issued_assertion` and
answer a GET with `IdentityProvider::resolve_assertion`. A back end that
knows the assertion ID from the SP session can retrieve the signed XML
without the browser form. Retrieval creates no session.

Normative text is [Bindings §3.7](https://docs.oasis-open.org/security/saml/v2.0/saml-bindings-2.0-os.pdf)
and [Core §3.3.1](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf).
[Approved Errata 05](https://docs.oasis-open.org/security/saml/v2.0/errata05/os/)
E24 requires HTTP URI support when claiming this binding. E29 makes it optional for an IdP. E31 clarifies
that an ID query cannot contain wildcards. See the [application example](../../site/src/content/docs/reference/coverage.md#assertion-retrieval-by-uri).

The statuses hold on builds with a crypto provider. Without one the IdP
cannot issue a signed assertion and the SP requester is unavailable.

## Support

| Feature | Section | Responder | Requester |
| --- | --- | --- | --- |
| Assertion request by ID over HTTP URI | Bindings §3.7 | [Partial](#issued-assertions) | [Partial](#issued-assertions) |
| Assertion request by ID over SOAP | Core §3.3.1, Profiles §6 | Not supported | Not supported |
| Service endpoint in metadata | Bindings §3.7.5.5, Metadata §2.4.3 | Supported | [Partial](#issued-assertions) |

## Partial support

### Issued assertions

- **Supported:** One individually signed assertion from a login response sent by HTTP-POST or HTTP-POST-SimpleSign.
- **Not supported:** Artifact delivery, unsigned assertions and whole-assertion encryption. An artifact carries a handle. A response signature cannot authenticate a detached assertion, and returning plaintext would undo encryption.

The SP requires one URI service and one plaintext assertion with its own
verified signature. It retains a SHA-256 digest of the standalone XML in
the session. A peer that reserializes the assertion cannot use this flow.
Revisit that limit if a peer needs equivalent serializations and can bind
them to the same signed content.

## Rules

The [metadata validity rules](metadata-and-replay.md#metadata-validity)
apply to the authenticated SP at retrieval and to the IdP before and after GET.

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Publish the URI binding endpoint when offering retrieval | Recommended | Bindings §3.7.5.5 | `assertion_id_request_service` |
| Read a single `ID` without wildcards from the raw query | Mandatory | Bindings §3.7.5.1 | `AssertionId::from_uri_query` |
| Return the same assertion on repeat reads or give no assertion | Mandatory | Bindings §3.7.2.1 | `resolve_assertion` |
| Supply `application/samlassertion+xml`, `Cache-Control: no-cache, no-store` and `Pragma: no-cache` | Recommended | Bindings §3.7.4, §3.7.5.2 | `IssuedAssertion::headers` |

## Library policies

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Send a GET with only the original ID from the accepted login | Use the endpoint syntax that every URI authority must support. | Bindings §3.7.5.1 | `start_assertion_retrieval` |
| Require one HTTPS URI endpoint without credentials, query, fragment or ResponseLocation | Avoid ambiguous destinations and disclosure of the ID. The query prohibition comes from Bindings §3.7.5.1. | Bindings §3.7.3 | Always |
| Match the authenticated IdP, exact bytes, current signature, original issuer, all audience restrictions and bounded Conditions without skew. Exclude OneTimeUse | Prevent substitution and reuse of a single-use assertion. | Bindings §3.7.3, Core §2.5 | `AssertionRetrieval::finish` |
| Release only to the authenticated SP in the original audience at the issuing IdP and within the original Conditions interval, without skew | An ID visible in a browser cannot authorize access to a bearer assertion. | Bindings §3.7.3, Core §2.5 | Always |
| Retain only on request and require an assertion signature | The caller controls exposure of personal data and the recipient can verify the standalone XML. | Bindings §3.7.3 | `issued_assertion` |

## Application duties

Authenticate and authorize the SP independently of the ID over a protected
channel before lookup. Protect the store, omit query strings from logs and
delete entries by `IssuedAssertion::not_on_or_after`. For this API, use mutual
HTTPS authentication, pass the authenticated IdP identity to `finish`, bound
the download and disable redirects. See the
[transport requirements](idp-sp-operational-modes.md#application-duties).

| Duty | Level | Section |
| --- | --- | --- |
| Offer an HTTP endpoint with a single `ID` parameter and no pre-existing query. Never reuse a URI for a different assertion or allow proxy caching | Mandatory | Bindings §3.7.2.1, §3.7.5.1, §3.7.5.2 |
| Send the returned XML with `IssuedAssertion::headers`. Use 403 for refusal before lookup and 404 for absent or withheld entries | Recommended | Bindings §3.7.4, §3.7.5.2, §3.7.5.4 |
| Authenticate the responder and protect the integrity and confidentiality of the exchange | Recommended | Bindings §3.7.3, §3.7.5.3 |

## Not supported

- SOAP requires a synchronous request and a status-bearing `Response` with issuers (Profiles §§6.3–6.4). The URI operation returns only the assertion.
- A general assertion repository remains outside this login flow.

## Peer evidence

PySAML2 7.5.5 defaults to URI for this service
([`config.py:157`](https://github.com/IdentityPython/pysaml2/blob/v7.5.5/src/saml2/config.py#L157)).
Its [URI helper](https://github.com/IdentityPython/pysaml2/blob/v7.5.5/src/saml2/httpbase.py#L257-L278)
sends a single ID without relay state and adds RelayState when supplied.
The [high-level request](https://github.com/IdentityPython/pysaml2/blob/v7.5.5/src/saml2/client.py#L500-L516)
uses SOAP. The [URI exchange test](https://github.com/IdentityPython/pysaml2/blob/v7.5.5/tests/test_68_assertion_id.py#L89-L109)
exercises the separate binding path.
