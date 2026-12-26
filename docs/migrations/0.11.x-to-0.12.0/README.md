# How to upgrade from 0.11 to 0.12

If you use `saml-actix-web`, [check the encoding of incoming SAML forms](actix-forms.md).

If you use a framework adapter or copied the Axum SP example,
[check the names of incoming cookies](correlation-cookies.md).

If you use `saml-axum`, [handle overload before session revocation](axum-overload.md).

If you receive HTTP-Artifact messages or send login requests by artifact,
[store received artifacts separately](artifact-replay-cache.md).

If you supply identifiers or attributes for outgoing messages,
[check their XML characters](xml-characters.md).

If you configure endpoints or read them from metadata,
[check endpoint URLs for control characters and surrounding whitespace](endpoint-urls.md).

If you receive encrypted identifiers, [check refusals and retries](encrypted-identifiers.md).

If you receive encrypted assertions, identifiers, or attributes,
[check the content that decryption now refuses](decrypted-content.md).

If you accept logins, or receive logout requests with a replay cache,
[check message age and replay storage](replay-deadlines.md).
