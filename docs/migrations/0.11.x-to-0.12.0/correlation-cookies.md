# Check the names of incoming correlation cookies

The Actix Web, Axum, Rocket and Warp adapters now match the `__Host-` cookie
of a login or logout attempt byte for byte. Actix Web and Rocket previously
also accepted names that became `__Host-` only after percent-decoding or
trimming. A sibling host could set such a cookie.

| Incoming `Cookie` header | Before | Now |
| --- | --- | --- |
| `__Host%2D...=secret` | Accepted by Actix Web, and by Rocket with `cookie` before 0.18.4 | Ignored, HTTP 403 without the exact cookie |
| U+00A0 before `__Host-...` | Accepted by Actix Web and Rocket | Ignored, HTTP 403 without the exact cookie |
| `__Host-... =secret`, with a space before `=` | Accepted by Actix Web, Axum and Rocket | Ignored, HTTP 403 without the exact cookie |
| The exact cookie twice | Rocket used the last one | HTTP 400 from every adapter |
| The exact cookie beside a cookie with non-ASCII bytes | HTTP 400 from Axum and Warp, and from Actix Web if the bytes are not UTF-8 | Accepted, but Rocket still drops a header that is not UTF-8 |

The adapters no longer decode or unquote the cookie value. The secrets that
they issue contain only hexadecimal digits, so browsers need no change.

Forward the `Cookie` header as the browser sent it. Change any proxy or
middleware that decodes cookies and writes the header again. In a test that
builds the header, copy the exact `name=value` pair from `Set-Cookie`. Rocket's
adapter ignores the local test client's cookie jar if you supply a `Cookie` header.

Adapter cookie names stay the same. Pending attempts can finish if your
store retains them across the upgrade.

## Update a copy of the Axum SP example

Every router in the example now names its session cookie `__Host-sp_session`
instead of `sp_session`. The standalone router also renames its pending cookie
`saml_pending_<RelayState>`, with `Path=/saml/acs`, to
`__Host-saml_pending_<RelayState>`, with `Path=/`. The adapter routers keep the
pending cookie that `saml-axum` sets.

If you copied the example, rename the cookies that your copy sets and read them
with `saml_web::request_cookie`. The example used the first cookie of a name.
It now answers HTTP 400 when `request_cookie` returns an error, which it does
for a repeated name or a value that is not UTF-8. Users must sign in again
after you deploy the new names. The browser keeps each old cookie until it
expires, and the application ignores it.
