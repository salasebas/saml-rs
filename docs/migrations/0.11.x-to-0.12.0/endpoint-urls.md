# Check endpoint URLs for control characters and surrounding whitespace

`EndpointUrl::try_new`, string parsing and constructors such as
`SsoEndpoint::redirect` and `AcsEndpoint::post` now return
`SamlError::Invalid` for any control character or leading or trailing
whitespace. Previously, the URL parser could ignore characters that the
library kept in the endpoint string.

Check configured URLs before upgrading. For example, replace
`"https://idp.example.com/sso\n"` with `"https://idp.example.com/sso"`.
Confirm the exact URL with the peer. The library preserves accepted URLs
as written for comparisons with `Destination` and `Recipient`.

XML Schema whitespace collapse still runs before typed conversion. If a
peer sends a control such as U+007F or a trailing nonbreaking space, ask
the peer to correct the URL. These characters survive collapse and can
prevent conversion to `EndpointUrl`. Redirects check the endpoint before
adding query parameters, including when sending an artifact. For a SOAP
logout response with such a destination, `LogoutResponse::destination`
returns `None`.
