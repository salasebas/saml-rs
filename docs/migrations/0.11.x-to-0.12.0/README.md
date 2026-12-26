# How to upgrade from 0.11 to 0.12

If you use `saml-actix-web`, [check the encoding of incoming SAML forms](actix-forms.md).

If you use `saml-axum`, [handle overload before session revocation](axum-overload.md).

If you supply identifiers or attributes for outgoing messages,
[check their XML characters](xml-characters.md).

If you configure endpoints or read them from metadata,
[check endpoint URLs for control characters and surrounding whitespace](endpoint-urls.md).

If you receive encrypted identifiers, [check refusals and retries](encrypted-identifiers.md).
