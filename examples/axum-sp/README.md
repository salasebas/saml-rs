# Axum service provider example

`axum-sp` is a service provider that signs a user in to a protected page
through a local Keycloak, then logs the user out. It uses only the typed
`saml-rs` API: `start_sso`, `finish_sso`, `start_slo`, and `finish_slo`.

The package is not published, and the `saml-rs` crate does not include it.

## Run the tests

The tests need no network, Docker, or Keycloak. An `IdentityProvider` from
`saml-rs` answers the requests in the same process:

```sh
cargo test -p axum-sp
```

## Sign in through Keycloak

You need Docker. Run these commands from the repository root.

1. Start Keycloak 26.6.0 with the committed `saml-rs` realm:

   ```sh
   docker compose -f examples/axum-sp/compose.yaml up -d
   ```

   Keycloak is ready when
   `curl -sf http://127.0.0.1:8080/realms/saml-rs/protocol/saml/descriptor`
   prints the realm metadata.

2. Start the service provider:

   ```sh
   cargo run -p axum-sp
   ```

   The log shows `serving listen_address="127.0.0.1:3000"`.

3. Open `http://localhost:3000/` in a browser. The service provider sends you
   to the Keycloak sign-in page.
4. Sign in as `alice` with the password `alice-password`. The browser returns
   to `http://localhost:3000/` and shows `Signed in as alice@example.com`.
5. Click **Sign out**. Keycloak ends its session and returns you to
   `/saml/slo`, which shows `Signed out`.
6. Stop Keycloak:

   ```sh
   docker compose -f examples/axum-sp/compose.yaml down
   ```

The service provider is at `localhost` and Keycloak is at `127.0.0.1`. They are
two sites, so the browser applies its cross-site cookie rules to the POST that
Keycloak sends to the assertion consumer service. Chrome keeps a `Secure`
cookie that `http://localhost` sets. If your browser drops it, sign-in fails
with `Bad request.` at `/saml/acs`. Serve the service provider over HTTPS
instead.

## Read the log

Each SAML step logs the operation and outcome. The request ID appears once
the handler has a request. If RelayState extraction fails, the handler logs
the error and returns HTTP 403 before looking up the request. A missing
RelayState returns HTTP 400.

Axum's `Form` extractor replaces invalid UTF-8 with the replacement character
before the ACS receives the POST fields. The logout handler passes the raw
Redirect query to saml-rs, which rejects invalid UTF-8 in SAML parameters.

```text
INFO operation="start_sso" request_id="_38ad91db2d9518826956cb4eed3fd95aa12cad1b" outcome="sent"
INFO operation="finish_sso" request_id="_38ad91db2d9518826956cb4eed3fd95aa12cad1b" outcome="signed_in" issuer="http://127.0.0.1:8080/realms/saml-rs" assertion_id="ID_c14bcc9b-5952-4f62-a8c4-d5d8735e3488"
WARN operation="start_sso" outcome="error" error=MissingMetadata("SingleSignOnService")
WARN operation="finish_sso" outcome="bad_request" reason="missing pending-login cookie"
```

The request ID is the `AuthnRequest` or `LogoutRequest` ID. Keycloak returns it
as `InResponseTo`. The handlers log no `NameID`, attribute value, or RelayState. The
`Debug` form of a `SamlError` can quote values from the message, such as the
`Destination` URL.

## Configure it

Environment variables override the defaults, which match the committed realm.

| Variable | Default |
| --- | --- |
| `SP_PUBLIC_BASE_URL` | `http://localhost:3000/` |
| `LISTEN_ADDRESS` | `127.0.0.1:3000` |
| `IDP_ENTITY_ID` | `http://127.0.0.1:8080/realms/saml-rs` |
| `IDP_METADATA_FILE` | `keycloak/idp-metadata.xml` |
| `SP_CERTIFICATE_FILE` | `keys/sp-cert.pem` |
| `SP_PRIVATE_KEY_FILE` | `keys/sp-key.pem` |
| `SESSION_MAX_LIFETIME_SECONDS` | `28800` |

The service provider reads the IdP metadata file as trusted, without a
signature. Load it only from a file you control. Logout goes to the IdP's
first `https` `SingleLogoutService`, or to the local Keycloak's `http` one when
the IdP publishes no `https` endpoint.

The keys in `keys/` and in `keycloak/realm.json` are for this example only.
Anyone can read them, so never use them anywhere else. If you change the realm
key, fetch the metadata again:

```sh
curl -sf http://127.0.0.1:8080/realms/saml-rs/protocol/saml/descriptor \
  > examples/axum-sp/keycloak/idp-metadata.xml
```

## Where each check lives

| Check | Owner |
| --- | --- |
| Signature, issuer, audience, destination, `InResponseTo`, time windows, and replay | `finish_sso` and `finish_slo` in `saml-rs` |
| The pending login belongs to the browser that started it | The ACS looks up the request by RelayState and the independent secret in `saml_pending_<RelayState>` |
| A duplicate RelayState cannot consume a pending request | Both handlers call `Inbound::unverified_relay_state` before the store lookup |
| Each pending login and logout finishes once and expires after ten minutes | The in-memory stores in `src/store.rs` |
| One replay cache for every ACS request | `main.rs` builds one `InMemoryReplayCache` and passes it to `router` |
| Login returns only to this origin | `src/return_url.rs` resolves `return` with `Url::join` |
| Only a page on this origin can log the user out | The logout handler compares the `Origin` header with `SP_PUBLIC_BASE_URL` |
| A session ends at the maximum lifetime, or at an earlier `SessionNotOnOrAfter` | The ACS handler in `src/handlers.rs` |
| TLS, and limits on how many logins one client may start | The deployment |

## Concurrent logins and replicas

Each login sets its own cookie so two tabs can return in either order, even
when both start without cookies. The ACS consumes only the matching request
and redirects to its saved URL. Both tabs share `sp_session`. The last session
cookie the browser accepts determines which account it uses.

Limit login starts per client. Abandoned attempts leave cookies for up to ten
minutes and can exhaust browser cookie or request header limits.

The demo loses all state on restart. Within one process, pass the same
`Arc<Stores>` and replay cache to `router_with_stores` for each router.
Across processes, use the same SP configuration, synchronize clocks and
provide shared storage for three purposes.

- **Pending requests.** Store the request snapshot, expiry and return URL
  under the RelayState and cookie secret. Protect the record against changes.
  Atomically remove and return a live match once, even if validation later
  fails. Restore it with `PendingAuthnRequest::from_snapshot` and call
  `finish_sso`. Share pending logouts by RelayState with the same expiry
  and single-use rules.
- **Replay protection.** Implement `ReplayCache` with atomic checks and
  writes across replicas. Retain each key until its replay deadline.
- **Application sessions.** Let every replica resolve the session ID, enforce
  its deadline and see logout immediately.
