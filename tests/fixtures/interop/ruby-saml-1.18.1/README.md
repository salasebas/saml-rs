# Replay signed ruby-saml logout messages over HTTP-POST

Run the Rust tests from the repository root. They use the saved form values
and capture time, so you do not need Ruby.

```sh
cargo test --locked --test single_logout_conformance ruby_saml_post
```

The Rust IdP received exactly one session index, `_ruby_session`, from the
SP's request. In a separate exchange, the IdP accepted the SP's response
for pending request `_idp_logout`. The same signed response gave
`InResponseToMismatch` for `_other_logout`. The response test disables replay
caching to check the same response twice.

[Devise SAML](https://github.com/apokalipto/devise_saml_authenticatable/blob/302876bc38755dece88612bbfd2176e21ebf3cf7/app/controllers/devise/saml_sessions_controller.rb#L55-L97)
passes the session index to ruby-saml and answers an IdP request with its ID.
Devise uses Redirect, as does the [python3-saml test](../../../python_slo/README.md).
Redirect signs query parameters. Here ruby-saml signs the XML inside each
base64 form field.

## Replace the captures

Run these commands with Ruby 3.4.9. Each run generates new message IDs,
timestamps, and signatures with the test key in `tests/fixtures/key/sp`.

```sh
gem install ruby-saml -v 1.18.1
ruby tests/fixtures/interop/ruby-saml-1.18.1/capture.rb
cargo test --locked --test single_logout_conformance ruby_saml_post
```

ruby-saml defaults to [Redirect and compression](https://github.com/SAML-Toolkits/ruby-saml/blob/v1.18.1/lib/onelogin/ruby-saml/settings.rb#L267-L299).
The capture selects POST and disables compression for both messages.
It enables [request signing](https://github.com/SAML-Toolkits/ruby-saml/blob/v1.18.1/lib/onelogin/ruby-saml/logoutrequest.rb#L140-L145)
and uses RSA-SHA256. For POST, ruby-saml
[signs the response](https://github.com/SAML-Toolkits/ruby-saml/blob/v1.18.1/lib/onelogin/ruby-saml/slo_logoutresponse.rb#L152-L157)
whenever it has the signing key and certificate.
