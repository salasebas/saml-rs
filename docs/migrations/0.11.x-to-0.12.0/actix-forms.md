# Check the encoding of incoming Actix Web forms

The Actix Web adapter now returns HTTP 400 for POST, SimpleSign and artifact
forms with U+FFFD in any field name or value. Actix replaces invalid UTF-8
with that character, so the adapter cannot tell a literal U+FFFD from a
decoding error. Previously, the IdP could return a changed `RelayState`.

Send UTF-8 form fields. If your application uses U+FFFD in `RelayState`,
send an opaque ASCII token and keep the original value on the server.
Handler signatures and `web::FormConfig` settings stay the same.
