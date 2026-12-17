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
as described below. Keep the same container so all three messages use the same
key. [Capture the encrypted NameID](#encrypt-only-the-shibboleth-nameid) next.
Then enable [assertion signing](https://shibboleth.atlassian.net/wiki/spaces/IDP5/pages/3199508680)
and repeat for `both.xml`.

```sh
docker exec post-shib sed -i 's/p:signResponses="true"/p:signResponses="true" p:signAssertions="true"/' conf/relying-party.xml
docker restart post-shib
docker cp post-shib:/opt/shibboleth-idp/credentials/idp-signing.crt ./idp-signing.crt
```

Copy the certificate body into
`tests/fixtures/interop/shibboleth-5.3.0/idp.xml`. After all three logins, run `docker rm -f post-shib`.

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

3. After all five captures, confirm that you replaced the Shibboleth
   certificate. SimpleSAMLphp reuses the example key. Set the Unix seconds
   in `tests/external_sso_post.rs` to a time inside each response's
   validity window. If the five-minute windows do not overlap, use a
   separate validation time for each capture in the disposable checkout.
4. Run `cargo test --locked --test external_sso_post`. All three tests pass.
   The four signature cases check mail `alice@example.org`. Shibboleth returns persistent
   NameID `YOMDXWUCEQQXIYD2CZKJAQPTWOLANORF`. SimpleSAMLphp returns
   `alice@example.com`. Only the double signature satisfies the test's
   requirement for direct assertion coverage in `both.xml`.

## Encrypt only the Shibboleth NameID

[Shibboleth IdP 5](https://shibboleth.atlassian.net/wiki/spaces/IDP5/pages/3199508364/ProfileConfiguration-SAML2)
can encrypt identifiers separately from assertions. This protects the
persistent account link while the SP can still read the assertion.
[OneLogin's response test](https://github.com/SAML-Toolkits/python3-saml/blob/v1.16.0/tests/src/OneLogin/saml2_tests/response_test.py#L115-L117)
checks the value. Here the SP also needs both qualifiers to identify the
parties that share the link.

Use the same Shibboleth container before you enable assertion signing.
In its `metadata/sp.xml`, remove `use="signing"` from the Axum SP's
`KeyDescriptor` so the IdP can use the certificate for encryption too.
Insert this child after `ds:KeyInfo`. Without it the IdP used SHA-1 for OAEP.

```xml
<EncryptionMethod Algorithm="http://www.w3.org/2009/xmlenc11#rsa-oaep">
  <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
  <xenc11:MGF xmlns:xenc11="http://www.w3.org/2009/xmlenc11#"
      Algorithm="http://www.w3.org/2009/xmlenc11#mgf1sha256"/>
</EncryptionMethod>
```

```sh
docker exec post-shib sed -i 's/p:signResponses="true"/p:encryptNameIDs="true" p:signResponses="true"/' conf/relying-party.xml
docker restart post-shib
```

Repeat the unsolicited login. Decode the field as for `response.xml` and save it as
`tests/fixtures/interop/shibboleth-5.3.0/encrypted-id.xml`.
Remove `p:encryptNameIDs="true"` before you capture `both.xml`.
Set the encrypted ID test clock to the first whole second after
`IssueInstant`. Return to the assertion signing step above.

Shibboleth signed the response with RSA-SHA256 and encrypted the subject
identifier with AES-128-GCM and RSA-OAEP with SHA-256 and MGF1-SHA256.
`accept_unsolicited_sso` returned the same persistent ID as `response.xml`,
with `NameQualifier` set to `https://localhost:8447/idp` and
`SPNameQualifier` set to `http://localhost:3047/saml/metadata`.
