# Try a local Axum identity provider with ruby-saml

Use a test account to sign in to a Ruby service provider (SP) or decline
the request. The [in-process example](../sso.rs) uses saml-rs on both sides.
Here [ruby-saml 1.18.1](https://github.com/SAML-Toolkits/ruby-saml/tree/v1.18.1)
creates the request and verifies the response independently.

Run this unpublished example only on your own machine. Anyone with the
repository has the signing keys. The account buttons perform no authentication.

For Python, test the IdP with [PySAML2](pysaml2.md) or
[Django and python3-saml](django-sp/README.md).
[Check account links and permissions](migration/README.md) before you replace PySAML2 with Axum.

## Compare what two SPs receive

Run two signed HTTP-POST exchanges in memory. This mode uses a fixed clock
and simulates Alice's authentication. It needs no metadata on stdin.

```sh
cargo run -p axum-idp -- --policies
cargo test -p axum-idp
```

The browser demo calls `account("alice@example.com", "alice@example.com")`
after you choose Alice. It sends her email as both the NameID and `mail`.
The policy demo uses a different persistent NameID for each SP. Both ask
for `mail` in the basic format and the groups `reader` and `admin`.

| SP | Alice's authorized values | Values the SP accepts |
| --- | --- | --- |
| Library | Basic `mail` | `mail = alice@example.com` |
| Reports | Groups `reader` and `staff` | `groups = reader` |

In [the comparison loop](src/policies.rs), replace the call to `exchange` to force a new login.
The last two arguments give the session age and whether Alice can interact.

```rust
let session = exchange(
	peer,
	Some(service()),
	|login| login.force_authentication().attribute_consuming_service_index(7),
	Some(Duration::from_secs(60)),
	true,
)?;
```

[The session policy](src/policies/session.rs) reuses a session younger than
15 minutes unless the SP sets `ForceAuthn`. A new login needs interaction.
If the SP sets `IsPassive`, the IdP returns `NoPassive` when it would need
to prompt, even with both flags set. If interaction is unavailable for
another reason, it returns `AuthnFailed`. The example ranks password authentication below MFA.
It uses the same `AuthnContextStrengths` for session selection and issuance.
A password session cannot satisfy `Better` than a password. The example
simulates a fresh MFA login when interaction is allowed. For `Maximum`, it
chooses the strongest available method within the bound. A request above
MFA yields `NoAuthnContext`.

[The release policy](src/policies/release.rs) starts with the authenticated
SP's grants. It filters by name, format, and value for the selected service.
An omitted index selects the metadata default. Without a service, the SP
gets no attributes. An unknown index or an unmet required attribute yields
`RequestDenied`.

The demo trusts metadata it creates locally and requires signed requests.
In your application, authenticate metadata before registration. Bind the
session to the user, record the actual authentication time and method, and
store a random persistent identifier for each account and SP. Replace
`alice_id` and the grants with lookups for that account. Keep replay caches
across exchanges.


## Install the Ruby dependencies

Use the repository's Rust toolchain and Ruby with RubyGems. The walkthrough
uses Ruby 3.4.9. Run these commands from the repository root.

```sh
gem install ruby-saml:1.18.1 webrick:1.9.2
```

## Test both decisions in Chromium

Install Bash and Node.js 24 with npm. Leave ports 3100 and 3101 free.
Run the check from the repository root.

```sh
examples/axum-idp/check-ruby
```

The command installs the locked dependencies in `examples/e2e/` and downloads
Chromium to the Playwright cache. On Linux, add `--with-deps` to install
Chromium's system dependencies. This can require root privileges.

Playwright starts both servers and checks the NameID and mail attribute
that Ruby reads for Alice. A fresh browser context declines the next login.
Ruby must return HTTP 403 and report `Responder => RequestDenied`.
The tests run one at a time because each server stores one pending login.
Playwright stops both servers on exit. The dependencies and browser stay
cached for the next run.

This check runs locally. Adding it to CI would require Ruby, the two gems,
a Rust build, and Chromium. It needs no Docker service or external account.

## Start both processes manually

1. Pipe the SP metadata into the identity provider (IdP). Use only the
   output of the local script. The IdP checks the entity ID but trusts
   the supplied certificate and assertion consumer service (ACS) URL.

   ```sh
   ruby examples/axum-idp/sp.rb metadata | cargo run -p axum-idp
   ```

2. After you see `IdP ready`, start the SP in a second terminal. It reads
   the [IdP metadata](http://127.0.0.1:3101/metadata) once at startup.

   ```sh
   ruby examples/axum-idp/sp.rb
   ```

## Try a decision

Open [the SP login](http://127.0.0.1:3100/login). Keep the numeric host
so that the browser sends the SP cookie to the ACS. The SP redirects your
browser with a signed AuthnRequest. The IdP verifies the raw query and
checks for replay before it shows the accounts.

Choose Alice, Bob, or Carol within five
minutes. The IdP signs the assertion and response. Your browser posts the
form to the Ruby ACS. If JavaScript is off, select **Continue**.
The SP checks the cookie and RelayState, then asks ruby-saml to validate
the response against the request ID and IdP certificate. For Alice you see

```text
Signed in as alice@example.com
Mail: alice@example.com
```

Open the SP login again and choose **Decline**. The IdP returns
`Responder / RequestDenied`. The SP shows `No login` with HTTP 403.
Treat error text as diagnostic only. Ruby can report an unsuccessful
status before it verifies the signature.

## Follow the decision in Axum

The [login handler](src/main.rs) selects the configured SP and passes the raw
Redirect query, public login URL, and replay cache to `receive_login`. The
decision form carries a random token. The browser also receives an independent
HttpOnly cookie scoped to `/decision`. The handler consumes the pending
request once when both values match. It rejects decisions after five minutes.
An abandoned request stays in memory until the next login or shutdown.
For a timely decision, the handler calls `respond_login`
with the account's assertion or `SsoOutcome::request_denied()`.

The demo uses `BrowserDelivery::AllowLoopbackHttp.outbound(&response)`
from the unpublished `saml-rs-axum` adapter. It sets the SAML headers and a
Content Security Policy that permits the auto-submit script and the ACS origin.
The adapter enables the core serde feature. Its standard IdP routes require
HTTPS. For those routes, keep the extracted `IdpLogin` on the server until
the browser returns, then call `accept` or `deny` once.

## Reset and limitations

Start each attempt at the SP login. Each process keeps one pending login.
A new attempt replaces the previous one. Neither process creates a login
session or implements logout. To clear pending state and the replay cache,
press Ctrl+C in both terminals. Restart both processes in order. The next
login replaces the browser cookie.

A production application needs HTTPS, private signing keys, trusted
metadata, user authentication, and a policy for releasing attributes.
Bind decisions to authenticated sessions, store pending requests and
replay records across workers, and enforce session expiry and logout.

## Verify a Nextcloud session with separate SP URLs

Use Bash, Docker, an authenticated GitHub CLI, curl, jq, OpenSSL, shasum,
tar, and xmllint. Leave ports 3100 and 3101 free. Run the check from the
repository root with the public test keys under `tests/fixtures/key`.

```sh
examples/axum-idp/check-nextcloud
```

The check starts Nextcloud 33.0.12 with SQLite and installs
[SSO & SAML authentication 8.6.0](https://apps.nextcloud.com/apps/user_saml).
[Nextcloud's settings](https://github.com/nextcloud/user_saml/blob/v8.6.0/lib/SAMLSettings.php#L154-L180)
default the SP entity ID to the metadata route. The check sets it to
the ID that Axum expects. Nextcloud still publishes its own assertion
consumer service (ACS) route in the metadata.

Nextcloud signs a login request. Axum verifies the request and signs
Carol's response. The check reads both URLs from the assertion before
it submits the form. [Nextcloud's ACS](https://github.com/nextcloud/user_saml/blob/v8.6.0/lib/Controller/SAMLController.php#L336-L381)
checks the response against the request ID and reads the attributes.
The check queries the current user with the same session cookie.

Expect these values. Nextcloud maps `mail` to the user ID. Carol's NameID
is `carol@example.com`, so the two identifiers give different results.

```text
Audience=http://127.0.0.1:3100/metadata Recipient=http://127.0.0.1:3100/apps/user_saml/saml/acs
carol.work@example.com
```

The check requires the `user_saml` backend. It stops Axum and removes
the container, its anonymous volumes, and the temporary files on exit.

### Run the same check with the Axum adapter

Install Node.js 24 and use OpenSSL with `req -addext` support. Keep the
same two ports free. Run this command from the repository root.

```sh
SAML_RS_AXUM_ADAPTER=1 examples/axum-idp/check-nextcloud
```

The [test IdP](../../crates/saml-rs-axum/examples/nextcloud.rs) mounts
`Idp::routes` and requires signed requests. The runner starts two temporary
[TLS listeners](../e2e/nextcloud-tls.ts) on loopback. It trusts the certificate
it just created and loads SP metadata from that Nextcloud instance.

Without the test session, the IdP returns HTTP 403 and Nextcloud's user API
returns HTTP 401. For the next login, the runner sends a random bearer token
only to the IdP. The handler accepts Carol. The adapter rejects a replay
before calling the handler again. Expect HTTPS URLs with temporary ports and the same
Nextcloud account, `carol.work@example.com`.
