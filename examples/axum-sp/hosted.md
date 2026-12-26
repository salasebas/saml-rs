# Test the Axum SP with a hosted identity provider

Use this optional check after the [local walkthrough](README.md). Run it
only in a dedicated test tenant you have permission to use. Create a
separate app and assign only a synthetic account. Skip the trial if you
cannot isolate it.

## Register the service provider

Serve the example behind a trusted HTTPS proxy to `127.0.0.1:3000`.
Restrict access to the testers. Preserve the browser's Origin header.
Disable request and response capture, including query strings, headers,
and bodies. The example can include message values in errors. Discard
its output during hosted tests. Keep credentials, assertions, and personal
data out of logs, screenshots, and fixtures.

Replace `sp.example.org` with your test host throughout.

| SP setting | Value |
| --- | --- |
| Entity ID and metadata URL | `https://sp.example.org/saml/metadata` |
| Assertion consumer service (ACS), HTTP-POST | `https://sp.example.org/saml/acs` |
| Start login | `https://sp.example.org/login` |
| Single logout (SLO) return, HTTP-Redirect only | `https://sp.example.org/saml/slo` |

Generate a fresh signing key and matching certificate for this app.
Never reuse the public example keys. The SP signs login requests. Give
the provider only the public certificate for request verification.
Use plaintext assertions with a signed assertion or signed response.
Configure the app for one provider below.

### Microsoft Entra ID

1. In the test enterprise app, [configure SAML](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/add-application-portal-setup-sso).
   Set **Identifier** to the SP entity ID, **Reply URL** to the ACS,
   and **Sign on URL** to the login URL.
2. Select [Sign SAML assertion with SHA-256](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/certificate-signing-options).
   Download **Federation Metadata XML** from the app's SAML certificates.
3. Map **Unique User Identifier (Name ID)** to the test user's principal
   name. For [group claims](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/how-to-connect-fed-group-claims),
   emit group object IDs. A missing group list can mean overage.
4. Set **Logout URL** to the SLO return URL for the
   [Redirect logout trial](https://learn.microsoft.com/en-us/entra/identity-platform/single-sign-out-saml-protocol).
   If Entra rejects the reply URL, compare the registered scheme, host,
   path, and trailing slash with the ACS.

### Okta

1. In the [SAML integration wizard](https://help.okta.com/oie/en-us/content/topics/apps/aiw-saml-reference.htm),
   use the ACS for **Single sign-on URL**, recipient, and destination.
   Set **Audience URI (SP Entity ID)** to the SP entity ID.
   Keep the static URL for this check. **Signed Requests** switches
   to dynamic URLs.
2. Set **Assertion Signature** to **Signed** and use RSA-SHA256 and
   SHA256 for signature and digest. Download the app's IdP metadata
   from **Sign On**.
3. Use **EmailAddress** and the synthetic email as the application
   username. Add a group attribute statement named `groups` with
   format **Unspecified**. Filter for the test group. If the claim
   is absent, check the filter and membership.
4. Skip [Okta's POST logout response](https://help.okta.com/oie/en-us/content/topics/apps/apps_single_logout.htm).
   The example accepts only GET at the SLO return URL.

### Google Workspace

1. [Add a custom SAML app](https://knowledge.workspace.google.com/admin/apps/set-up-your-own-custom-saml-app).
   Download the Google IdP metadata. Enter the ACS URL and SP entity ID.
2. Leave **Signed response** unchecked so Google signs the assertion.
   Use the synthetic primary email as **Name ID**.
3. Under **Group membership**, select the test group and set the app
   attribute to `groups`. If Google denies access, check that the
   service is on for the test account.
4. The custom app instructions specify no SLO return setting. Skip SLO
   unless you can confirm a compatible Redirect exchange.

## Start the example

The SP trusts the file without checking its metadata signature. Obtain it
from the authenticated admin console. Verify the IdP entity ID, endpoints,
and signing certificate against the test app's settings before startup.
Repeat the checks after key rotation. Keep the files outside the checkout
and restrict the private key to the account running the example.

From the repository root, replace the paths and copy the exact IdP
`EntityDescriptor` attribute `entityID` into `IDP_ENTITY_ID`.

```sh
cargo build -p axum-sp
unset SPID_LEVEL
export SP_PUBLIC_BASE_URL=https://sp.example.org/
export IDP_ENTITY_ID='replace-with-the-test-idp-entity-id'
export IDP_METADATA_FILE=/private/test/idp.xml
export SP_CERTIFICATE_FILE=/private/test/sp-cert.pem
export SP_PRIVATE_KEY_FILE=/private/test/sp-key.pem
cargo run -p axum-sp >/dev/null 2>&1
```

Open the metadata URL and compare the SP entity ID, ACS, and certificate
with the registration. If startup fails, check the file paths and confirm
that you used the IdP issuer rather than its login URL.

## Run the manual checks

1. In a fresh browser profile, open the login URL and sign in. Expect
   **Signed in as** with the test NameID. Starting from an app tile can
   bypass the pending login. The page shows no groups.
2. For logout, first confirm that the IdP metadata offers a Redirect
   `SingleLogoutService` and the app returns by Redirect. Click **Sign out**.
   Expect **Signed out** at `/saml/slo`. Check the IdP session separately.
   The SP removes its local session before sending the request, so local
   sign-out alone cannot prove SLO.
3. For a browser mismatch, start another login in a fresh profile.
   At the IdP prompt, clear only the SP site's cookies before signing in.
   Expect HTTP 400 at the ACS and no `__Host-sp_session` cookie. This checks
   the browser binding before SAML validation. If the same error occurs
   during normal login, check HTTPS and cross-site cookie settings.
4. To check an ACS mismatch, temporarily replace the only registered
   ACS path with `/saml/wrong` on the same test host. Leave the SP
   unchanged. Start a fresh login. Expect the IdP to reject the requested
   ACS. A 404 at the wrong path does not count as rejection by the IdP.
   Restore the registration and repeat the successful login.
5. Close the profiles, end any remaining IdP sessions, stop the SP,
   and remove the test assignment and app.

## Trial record

No authorized hosted tenant was available. Record only the date, provider,
method, and outcome of each check. Keep skipped checks unverified.

| Provider | Method | Login | Browser mismatch | ACS mismatch | Redirect logout |
| --- | --- | --- | --- | --- | --- |
| Microsoft Entra ID | Manual | Unverified | Unverified | Unverified | Unverified |
| Okta | Manual | Unverified | Unverified | Unverified | Unverified |
| Google Workspace | Manual | Unverified | Unverified | Unverified | Unverified |

No automated hosted checks ran. `cargo test -p axum-sp` uses an in-process
IdP and cannot establish compatibility with these services.
