# Reproduce the HTTP-POST signatures

The Axum examples test SP-initiated login with one signing configuration
per IdP. Shibboleth signs the response. SimpleSAMLphp also signs the
assertion. To compare both settings on each IdP, start login at the IdP.
This avoids saving a pending request with each capture.

Use a disposable checkout. Run the commands
from the repository root. Use the local test credentials only.

## Shibboleth IdP 5.3.0 with OpenSAML 5.3.0

Build the [pinned example](../../../examples/axum-sp/shibboleth/Dockerfile).
The unsolicited flow has no signed request, so clear the request signing
flag in the container's copy of the SP metadata.

```sh
docker build -t post-shib examples/axum-sp/shibboleth
docker run -d --name post-shib -p 127.0.0.1:8447:8447 post-shib
docker exec post-shib sed -i 's/AuthnRequestsSigned="true"/AuthnRequestsSigned="false"/' metadata/sp.xml
docker restart post-shib
```

Open `https://localhost:8447/idp/profile/SAML2/Unsolicited/SSO?providerId=http://localhost:3047/saml/metadata`.
The local server uses a self-signed certificate. Capture `response.xml`
as described below. Keep the same container so both messages use the same
key. Enable [assertion signing](https://shibboleth.atlassian.net/wiki/spaces/IDP5/pages/3199508680)
and repeat for `both.xml`.

```sh
docker exec post-shib sed -i 's/p:signResponses="true"/p:signResponses="true" p:signAssertions="true"/' conf/relying-party.xml
docker restart post-shib
docker cp post-shib:/opt/shibboleth-idp/credentials/idp-signing.crt ./idp-signing.crt
```

Copy the certificate body into
`tests/fixtures/interop/shibboleth-5.3.0/idp.xml`. After both logins, run `docker rm -f post-shib`.

## SimpleSAMLphp 2.5.2

In [the example](../../../examples/axum-sp/simplesamlphp/),
change Alice's `mail` in `authsources.php` to `alice@example.org`.
Leave `uid` unchanged. Start the IdP with
`docker compose -p post-php -f examples/axum-sp/simplesamlphp/compose.yaml up -d --build`.

Open `http://127.0.0.1:8499/module.php/saml/idp/singleSignOnService?spentityid=http://localhost:3499/saml/metadata`.
Capture `both.xml` first. The IdP defaults to
[signing the assertion](https://github.com/simplesamlphp/simplesamlphp/blob/v2.5.2/modules/saml/src/IdP/SAML2.php#L1139-L1142).
Add `'saml20.sign.assertion' => false,` beside `saml20.sign.response`
in `saml20-idp-hosted.php`. Run the build command again and capture
`response.xml`. Run
`docker compose -p post-php -f examples/axum-sp/simplesamlphp/compose.yaml down`
when done.

## Capture and check each response

1. Use a fresh browser session. Preserve the network log across redirects.
   Sign in as `alice` with password `alice-password`.
2. Inspect the POST to `/saml/acs`. The SP need not be running. Set
   `SAMLResponse` to the form-decoded field value. Run only the command
   for the current IdP and signing configuration. Preserve the XML bytes.

   ```sh
   printf '%s' "$SAMLResponse" | openssl base64 -d -A > tests/fixtures/interop/shibboleth-5.3.0/response.xml
   printf '%s' "$SAMLResponse" | openssl base64 -d -A > tests/fixtures/interop/shibboleth-5.3.0/both.xml
   printf '%s' "$SAMLResponse" | openssl base64 -d -A > tests/fixtures/interop/simplesamlphp-2.5.2/both.xml
   printf '%s' "$SAMLResponse" | openssl base64 -d -A > tests/fixtures/interop/simplesamlphp-2.5.2/response.xml
   ```

3. After all four captures, confirm that you replaced the Shibboleth
   certificate. SimpleSAMLphp reuses the example key. Set the Unix seconds
   in `tests/external_sso_post.rs` to a time inside each response's
   validity window. If the five-minute windows do not overlap, use a
   separate validation time for each capture in the disposable checkout.
4. Run `cargo test --locked --test external_sso_post`. Both tests pass.
   Each session has mail `alice@example.org`. Shibboleth returns persistent
   NameID `YOMDXWUCEQQXIYD2CZKJAQPTWOLANORF`. SimpleSAMLphp returns
   `alice@example.com`. Only the double signature satisfies the test's
   requirement for direct assertion coverage in `both.xml`.
