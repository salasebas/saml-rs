# Identity Provider Discovery

Code: `src/discovery.rs`, `src/discovery_service.rs`, `src/metadata/generate.rs`, `src/xml/any_uri.rs`

After authentication, the application can call
`IdentityProvider::common_domain_cookie` and send the returned cookie.
`respond_sso` leaves the cookie to the application. The service provider
can call `ServiceProvider::suggested_idp_from_cookie` without configuring
an external service. The crate claims neither operational mode.

For example, `https://east.example.org` can set the cookie for
`example.org` after login. On a top-level HTTPS visit to
`sp.example.org`, the SP can read it directly. Both hosts share a site.
This works without third-party cookies. The parent domain must cover both
hosts and cannot be a public suffix. An unrelated domain cannot set the
cookie. See [MDN on Domain, Secure and SameSite](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie).
Use a domain whose subdomains can all see the history. Cookies can be
blocked, overwritten or cleared. There is no timestamp to check.

Profiles §4.3 defines the cookie (§4.3.2), how to set it (§4.3.3), and how
to read it (§4.3.4), as renumbered by Approved Errata 05 E32. Both session
and persistent cookies record past use (E63). Neither proves that the user
still has a session at a listed provider. Core §8.3.6 defines entity
identifiers. The
[Identity Provider Discovery Service Protocol and Profile](https://docs.oasis-open.org/security/saml/Post2.0/sstc-saml-idp-discovery-cs-01.pdf)
(SAMLDS, Committee Specification 01) is a separate exchange.

For an external chooser, set `SpConfigBuilder::discovery_service`. Redirect
the browser to `ServiceProvider::discovery_request`. At the dedicated GET
callback, pass the raw query and your trusted metadata aggregate to
`sp.discovered_idp(query, &peers)?`. It looks up the unauthenticated hint
only in that aggregate. Pass the selected descriptor to `start_sso`.
For a separate peer store, read the hint with `sp.discovery_response(query)?`.
Bind the callback to the browser session. Stop on cancellation or an
unknown selection. Never fetch metadata from the returned identifier.

## Support

### Common domain cookie

| Feature | Section | Identity provider | Service provider |
| --- | --- | --- | --- |
| Build the common domain cookie `_saml_idp` | Profiles §4.3.2 | Supported | — |
| Append this identity provider to the list in an existing cookie | Profiles §4.3.2 | Supported | — |
| Choose a session-only or a persistent cookie | Profiles §4.3.2, E63 | Supported | — |
| Set the cookie after the principal authenticates | Profiles §4.3.3 | Supported | — |
| Read a single-provider hint from the common domain cookie | Profiles §4.3.4 | — | Supported |
| Relay the `AuthnRequest` through the HTTP server in the common domain | Profiles §4.3.4 | — | Not supported |

### Discovery service protocol

| Feature | Section | Service provider | Discovery service |
| --- | --- | --- | --- |
| Interactive single-selection request | SAMLDS §2.4.1 | Supported | Not supported |
| Choice of the identity provider | SAMLDS §2.4.2 | — | Not supported |
| Single-selection redirect back to the service provider | SAMLDS §2.4.3 | Supported | Not supported |
| Publish a single `idpdisc:DiscoveryResponse` in metadata | SAMLDS §2.5 | Supported | — |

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

### Service provider with an external discovery service

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Send the URL-encoded SP `entityID` with a GET request | Mandatory | SAMLDS §2.4.1 | Always |
| Include `return` when the service has no SP metadata | Mandatory | SAMLDS §2.4.1 | Always |
| Include `return` even when the service has SP metadata | Optional | SAMLDS §2.4.1 | Always |
| Exclude the response parameter from the callback query | Mandatory | SAMLDS §2.4.1 | Always |
| Override the default `entityID` parameter with `returnIDParam` | Optional | SAMLDS §2.4.1 | `DiscoveryService::with_return_id_param` |
| Support the single selection policy by omitting `policy` | Mandatory | SAMLDS Conformance (p. 6), §2.4.1 (p. 9) | Always |
| Read the selected IdP identifier or report no selection when the parameter is absent | Mandatory | SAMLDS §2.4.3 | Always |
| Publish a callback in the SP role's `Extensions` | Optional | SAMLDS §2.5 | `SpConfigBuilder::discovery_service` or `SpMetadataInput::discovery_response` |
| Give each published `DiscoveryResponse` an index and set `Binding` to the discovery protocol URI | Mandatory | SAMLDS §2.5 | Always |

[OpenSAML Java 5.3.0](https://codeberg.org/Shibboleth/java-opensaml/src/tag/5.3.0/opensaml-saml-api/src/main/java/org/opensaml/saml/ext/idpdisco/DiscoveryResponse.java#L25-L33)
models the indexed endpoint. Shibboleth SP 3.6.1
[starts at index 1 unless configured](https://codeberg.org/Shibboleth/cpp-sp/src/tag/3.6.1/shibsp/handler/impl/SAMLDSSessionInitiator.cpp#L64-L103),
[sends the configured response name](https://codeberg.org/Shibboleth/cpp-sp/src/tag/3.6.1/shibsp/handler/impl/SAMLDSSessionInitiator.cpp#L288-L296)
and [stops on a callback without a choice](https://codeberg.org/Shibboleth/cpp-sp/src/tag/3.6.1/shibsp/handler/impl/SAMLDSSessionInitiator.cpp#L158-L175).

## Library policies

[Shibboleth SP 3.6.1](https://codeberg.org/Shibboleth/cpp-sp/src/tag/3.6.1/shibsp/handler/impl/CookieSessionInitiator.cpp#L83-L96)
uses one entry by default. With
[`followMultiple`](https://codeberg.org/Shibboleth/cpp-sp/src/tag/3.6.1/shibsp/handler/impl/CookieSessionInitiator.cpp#L57-L62)
it uses the last entry. The SP here leaves that choice to the user.

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Suggest only one raw cookie with one valid entry. Decode raw `+` as space and `%2B` as plus. Limit input to 8192 bytes before decoding | Salvaging a malformed list could turn ambiguous history into a single choice. The limit bounds allocation like the writer's limit | Profiles §4.3.4 | `suggested_idp_from_cookie` |
| Suggest only a unique IdP in the supplied metadata that passes the SP's expiry check | A cookie can name a removed provider or outlive the metadata | Profiles §4.3.4 | `suggested_idp_from_cookie` |
| Reject repeated, blank or non-UTF-8 selections | An invalid selection cannot identify one peer reliably and must remain distinct from cancellation | SAMLDS §2.4.3 | Always |
| Require HTTPS URLs without credentials or fragments for `DiscoveryService` | Protect the browser exchange and keep all parameters visible to the server | SAMLDS §2.4.1 | Always |
| Reserve discovery parameters on the service URL and use only unreserved ASCII in response names | Avoid conflicting parameters and delimiters when services append the name literally | SAMLDS §2.4.1 | Always |
| Keep the callback query in `return` only. Publish one endpoint at index 1 | The service ignores that query when matching metadata. The index follows Shibboleth's first endpoint | SAMLDS §2.5 | `DiscoveryService` |
| Require an ASCII host name of at most 253 characters without a leading or trailing period. Each label must contain 1 to 63 letters, digits, or hyphens and cannot start or end with a hyphen | Browsers match the cookie `Domain` against DNS host names. This check excludes `;`, spaces, and other header syntax from `Set-Cookie`. | Profiles §4.3.2 | Always |
| Reject a final label of digits or a `0x` or `0X` prefix followed by zero or more hexadecimal digits | The WHATWG URL parser treats such hosts as IPv4 addresses (`1.2.3`, `2130706433`) or rejects them (`example.123`). Only host names allow cookie `Domain` matching across subdomains (RFC 6265 §5.1.3). | Profiles §4.3.2 | Always |
| Accept a persistent lifetime from 1 to 2147483647 whole seconds | Other values would be written as `Max-Age=0`, truncated, or overflow a 32-bit cookie parser. | Profiles §4.3.2 | Always |
| When writing, treat a raw `+` as base64 unless treating it as a space preserves more entries | Form encoding writes spaces as `+`. A framework that already decoded percent escapes may also expose a literal base64 `+`. | Profiles §4.3.2 | Always |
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

- Relaying the request through the common domain server (optional, Profiles §4.3.4).
- Passive discovery and custom policies (optional, SAMLDS §2.4.1). The SP
  omits `isPassive` and `policy` for interactive single selection.
- Importing discovery endpoints (SAMLDS §2.5). The SP only publishes them.
- The discovery service receives the request (§2.4.1), chooses the identity
  provider (§2.4.2), and redirects the browser (§2.4.3) back to
  the service provider.
