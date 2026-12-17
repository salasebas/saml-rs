# Identity Provider Discovery

Code: `src/discovery.rs`, `src/xml/any_uri.rs`

After authentication, the application can call
`IdentityProvider::common_domain_cookie` and send the returned cookie.
`respond_sso` leaves the cookie to the application. The service provider
has no cookie reader. The crate claims neither operational mode.

Profiles §4.3 defines the cookie (§4.3.2), how to set it (§4.3.3), and how
to read it (§4.3.4), as renumbered by Approved Errata 05 E32. Both session
and persistent cookies record past use (E63). Neither proves that the user
still has a session at a listed provider. Core §8.3.6 defines entity
identifiers. The
[Identity Provider Discovery Service Protocol and Profile](https://docs.oasis-open.org/security/saml/Post2.0/sstc-saml-idp-discovery-cs-01.pdf)
(SAMLDS, Committee Specification 01) is a separate exchange.

## Support

### Common domain cookie

| Feature | Section | Identity provider | Service provider |
| --- | --- | --- | --- |
| Build the common domain cookie `_saml_idp` | Profiles §4.3.2 | Supported | — |
| Append this identity provider to the list in an existing cookie | Profiles §4.3.2 | Supported | — |
| Choose a session-only or a persistent cookie | Profiles §4.3.2, E63 | Supported | — |
| Set the cookie after the principal authenticates | Profiles §4.3.3 | Supported | — |
| Read the cookie to learn which identity providers a principal uses | Profiles §4.3.4 | — | Not supported |
| Relay the `AuthnRequest` through the HTTP server in the common domain | Profiles §4.3.4 | — | Not supported |

### Discovery service protocol

| Feature | Section | Service provider | Discovery service |
| --- | --- | --- | --- |
| HTTP request to the discovery service | SAMLDS §2.4.1 | Not supported | Not supported |
| Choice of the identity provider | SAMLDS §2.4.2 | — | Not supported |
| HTTP redirect back to the service provider | SAMLDS §2.4.3 | Not supported | Not supported |
| `idpdisc:DiscoveryResponse` endpoints in metadata | SAMLDS §2.5 | Not supported | — |

## Rules

<a id="identity-provider"></a>

### Identity provider: `common_domain_cookie`

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Name the cookie `_saml_idp` | Mandatory | Profiles §4.3.2 | Always |
| Write the value as base64 entity identifiers separated by one space, then URL-encode it | Mandatory | Profiles §4.3.2 | Always |
| Write only URI entity identifiers of at most 1024 characters, including those carried over from the existing cookie | Mandatory | Profiles §4.3.2, Core §8.3.6 | Always |
| Append this identity provider to the list | Recommended | Profiles §4.3.2 | Always |
| Move this identity provider to the end when it is already listed | Optional | Profiles §4.3.2 | Always |
| Set `Path=/`, `Domain=.{common-domain}`, and `Secure` | Mandatory | Profiles §4.3.2 | Always |
| Make the cookie session-only or persistent | Optional | Profiles §4.3.2, E63 | `CommonDomainCookieLifetime` |

## Library policies

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Require an ASCII host name of at most 253 characters without a leading or trailing period. Each label must contain 1 to 63 letters, digits, or hyphens and cannot start or end with a hyphen | Browsers match the cookie `Domain` against DNS host names. This check excludes `;`, spaces, and other header syntax from `Set-Cookie`. | Profiles §4.3.2 | Always |
| Reject a final label of digits or a `0x` or `0X` prefix followed by zero or more hexadecimal digits | The WHATWG URL parser treats such hosts as IPv4 addresses (`1.2.3`, `2130706433`) or rejects them (`example.123`). Only host names allow cookie `Domain` matching across subdomains (RFC 6265 §5.1.3). | Profiles §4.3.2 | Always |
| Accept a persistent lifetime from 1 to 2147483647 whole seconds | Other values would be written as `Max-Age=0`, truncated, or overflow a 32-bit cookie parser. | Profiles §4.3.2 | Always |
| Treat a raw `+` as base64 unless treating it as a space preserves more entries | Form encoding writes spaces as `+`. A framework that already decoded percent escapes may also expose a literal base64 `+`. | Profiles §4.3.2 | Always |
| Keep existing entries in order. Skip empty entries and any that fail to decode from base64 to a UTF-8 URI of at most 1024 characters | One bad entry need not erase the history or prevent the recommended append. | Profiles §4.3.2 | Always |
| Read a `%` that does not begin a two-digit hexadecimal escape as itself | The entries around a broken escape still decode, so the history they hold is kept. | Profiles §4.3.2 | Always |
| Reject an existing value over 8192 bytes, and drop the oldest entries until the name and value fit in 4096 bytes | A resource limit, and Chromium discards a larger cookie. | — | Always |

[SimpleSAMLphp CDC v1.2.0](https://github.com/simplesamlphp/simplesamlphp-module-cdc/blob/v1.2.0/src/Server.php#L211-L227)
also moves the current identity provider to the end. Its
[cookie reader](https://github.com/simplesamlphp/simplesamlphp-module-cdc/blob/v1.2.0/src/Server.php#L387-L408)
throws when a decoded identifier fails its URI check.
[Shibboleth SP 3.5.2](https://codeberg.org/Shibboleth/cpp-sp/src/tag/3.5.2/shibsp/lite/CommonDomainCookie.cpp#L61-L69)
drops an entry that is not base64 and keeps every decoded one.
[OpenSAML C++ 3.3.2](https://codeberg.org/Shibboleth/cpp-opensaml/src/tag/3.3.2/saml/util/CommonDomainCookie.cpp#L43-L69)
reads every `+` as a space, because it always receives the raw cookie
header. It also keeps an entry that is not base64 as its text and writes it
back. This crate skips that entry instead, because writing it back would
carry over an identifier that is not a URI.

## Application duties

| Duty | Level | Section |
| --- | --- | --- |
| After the principal authenticates, write the cookie that `common_domain_cookie` returns | Optional | Profiles §4.3.3 |
| When the application sets the cookie, write `CommonDomainCookie::set_cookie_header` as the whole `Set-Cookie` value, or write its `NAME`, `value`, `PATH`, `domain`, and `lifetime` with another cookie API and mark the cookie `Secure` | Mandatory | Profiles §4.3.2 |

<a id="not-implemented"></a>

## Not supported

- Cookie retrieval by the SP (Profiles §4.3.4). Conformance Table 2 makes
  retrieval optional for SP and SP Lite.
- The SP side of SAMLDS includes the §2.4.1 request, the §2.4.3
  response, and `idpdisc:DiscoveryResponse` endpoints in SP metadata (§2.5).
  The application chooses the identity provider and passes its
  `IdpDescriptor` to `start_sso`.
- The discovery service receives the request (§2.4.1), chooses the identity
  provider (§2.4.2), and redirects the browser (§2.4.3) back to
  the service provider.
