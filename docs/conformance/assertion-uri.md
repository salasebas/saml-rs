# Assertion retrieval by URI

Code: `src/api/assertion_uri.rs`, `src/binding/query.rs`, `src/xml/fragment.rs`

An IdP can keep an `IssuedAssertion` from `Outbound::issued_assertion` and
answer a GET with `IdentityProvider::resolve_assertion`. A back end that
knows the assertion ID from the SP session can retrieve the signed XML
without the browser form. Retrieval creates no session.

Normative text is [Bindings §3.7](https://docs.oasis-open.org/security/saml/v2.0/saml-bindings-2.0-os.pdf)
and [Core §3.3.1](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf).
[Approved Errata 05](https://docs.oasis-open.org/security/saml/v2.0/errata05/os/)
E24 requires HTTP URI support and E29 makes this binding optional for an IdP.

The statuses hold on builds with a crypto provider. Without one the IdP
cannot issue a signed assertion.

## Support

| Feature | Section | Responder | Requester |
| --- | --- | --- | --- |
| Assertion request by ID over HTTP URI | Bindings §3.7 | [Partial](#issued-assertions) | Not supported |
| Assertion request by ID over SOAP | Core §3.3.1, Profiles §6 | Not supported | Not supported |
| Service endpoint in metadata | Bindings §3.7.5.5, Metadata §2.4.3 | Not supported | Not supported |

## Partial support

### Issued assertions

- **Supported:** One individually signed assertion from a login response sent by HTTP-POST or HTTP-POST-SimpleSign.
- **Not supported:** Artifact delivery, unsigned assertions and whole-assertion encryption. An artifact carries a handle. A response signature cannot authenticate a detached assertion, and returning plaintext would undo encryption.

## Rules

The [metadata validity rules](metadata-and-replay.md#metadata-validity)
apply to the authenticated SP at retrieval time.

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Read a single `ID` without wildcards from the raw query | Mandatory | Bindings §3.7.5.1 | `AssertionId::from_uri_query` |
| Return the same assertion on repeat reads or give no assertion | Mandatory | Bindings §3.7.2.1 | `resolve_assertion` |
| Supply `application/samlassertion+xml`, `Cache-Control: no-cache, no-store` and `Pragma: no-cache` | Recommended | Bindings §3.7.4, §3.7.5.2 | `IssuedAssertion::headers` |

## Library policies

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Release only to the authenticated SP in the original audience at the issuing IdP and within the original Conditions interval, without skew | An ID visible in a browser cannot authorize access to a bearer assertion. | Bindings §3.7.3, Core §2.5 | Always |
| Retain only on request and require an assertion signature | The caller controls exposure of personal data and the recipient can verify the standalone XML. | Bindings §3.7.3 | `issued_assertion` |

## Application duties

Authenticate and authorize the SP independently of the ID over a protected
channel before lookup. Protect the store, omit query strings from logs and
delete entries by `IssuedAssertion::not_on_or_after`. See the
[transport requirements](idp-sp-operational-modes.md#application-duties).

| Duty | Level | Section |
| --- | --- | --- |
| Serve GET at an endpoint without a pre-existing query. Never reuse a URI for a different assertion or allow proxy caching | Mandatory | Bindings §3.7.2.1, §3.7.5.1, §3.7.5.2 |
| Send the returned XML with `IssuedAssertion::headers`. Use 403 for refusal before lookup and 404 for absent or withheld entries | Recommended | Bindings §3.7.4, §3.7.5.2, §3.7.5.4 |
| Publish the endpoint separately if peers discover it in metadata | Recommended | Bindings §3.7.5.5 |

## Not supported

- SOAP requires a synchronous request and a status-bearing `Response` with issuers (Profiles §§6.3–6.4). The URI operation returns only the assertion.
- Configure the endpoint directly or supply `AssertionIDRequestService` in external metadata. The crate has no requester for either binding.
