# saml-rs

[![crates.io](https://img.shields.io/crates/v/saml-rs.svg)](https://crates.io/crates/saml-rs)
[![docs.rs](https://img.shields.io/docsrs/saml-rs)](https://docs.rs/saml-rs)
[![codecov](https://codecov.io/gh/salasebas/saml-rs/branch/main/graph/badge.svg)](https://codecov.io/gh/salasebas/saml-rs)

saml-rs is a pure Rust library for SAML 2.0. Use it to accept logins as a
service provider (SP) or issue them as an identity provider (IdP).

With a crypto provider, both roles support browser single sign-on,
Enhanced Client/Proxy (ECP) login, artifact resolution, Single Logout,
and metadata exchange. Both support name identifier management over
HTTP-Redirect. The IdP also supports it over SOAP. Your application
handles HTTP, authentication, sessions, and storage.

The [coverage matrix](docs/conformance/idp-sp-operational-modes.md#feature-matrix)
lists the flows and bindings each role supports. For full and Lite mode
requirements, see [how the build, security policy, and host affect conformance](docs/conformance/idp-sp-operational-modes.md#what-blocks-each-mode).
If a flow is missing, [open an issue](https://github.com/salasebas/saml-rs/issues)
with the flow you need and the product you use.

## Get started

- **Existing web app.** Mount the
  [Axum](crates/saml-axum/README.md), [Actix Web](crates/saml-actix-web/README.md),
  [Rocket](crates/saml-rocket/README.md) or [Warp](crates/saml-warp/README.md) adapter.
  Compare the same local Kellnr login [with Axum](interop/kellnr/adapter.rs)
  and [with the core crate](interop/kellnr/direct.rs). Loopback HTTP keeps the
  trial on one machine. In-memory stores lose state on restart and cannot
  coordinate replicas. Use HTTPS and shared storage across instances.
- **Direct core use.** Choose this path if you handle HTTP and storage yourself.
  See the [published API](https://docs.rs/saml-rs/latest/saml_rs/) for the version on crates.io.

With Rust 1.89 or newer, install the published crate in your project.

```sh
cargo add saml-rs
```

Import the crate as `saml_rs`. For an older release, choose the version on
[docs.rs](https://docs.rs/crate/saml-rs) or browse the corresponding
[archived guides and examples](docs/archive.md).
See the [migration guides](docs/migrations/README.md) before upgrading.

## Install from main

The [integration guides](docs/guides/README.md) and examples below use `main`.

```sh
cargo add saml-rs --git https://github.com/salasebas/saml-rs.git --branch main
```

For the API in a checkout, run `cargo doc -p saml-rs --open`.

## Accept a login on main

Pin the IdP's metadata signing certificate independently.
Configure the public assertion consumer service (ACS) URL once at startup.

```rust
use saml_rs::{AcsEndpoint, CertificatePem, Credentials, EndpointUrl, IdpDescriptor,
              SamlError, ServiceProvider, SsoResponseBinding};

fn setup(keys: Credentials, xml: &str, pins: &[CertificatePem])
    -> Result<(ServiceProvider, IdpDescriptor, EndpointUrl), SamlError>
{
    let acs = EndpointUrl::try_new("https://sp.example.com/acs")?;
    let sp = ServiceProvider::builder("https://sp.example.com/metadata")
        .acs_endpoint(AcsEndpoint::new(SsoResponseBinding::Post, acs.clone()))
        .credentials(keys)
        .build()?;
    let idp = IdpDescriptor::from_signed_metadata("https://idp.example.com/metadata", xml, pins)?;
    Ok((sp, idp, acs))
}
```

In both handlers, select the same trusted IdP with `sp.identity_provider(&idp)`.

```rust
use saml_rs::{
    AuthnRequest, EndpointUrl, IdentityProviderPeer, Inbound, PendingAuthnRequest,
    RelayState, ReplayCache, SamlError, SsoResponse, SsoSession, Started,
};

fn login(
    idp: IdentityProviderPeer<'_>,
    state: RelayState,
) -> Result<Started<AuthnRequest>, SamlError> {
    idp.login().relay_state(state).post()
}

fn finish(
    idp: IdentityProviderPeer<'_>,
    pending: PendingAuthnRequest,
    acs: EndpointUrl,
    input: Inbound<SsoResponse>,
    cache: &mut dyn ReplayCache,
) -> Result<SsoSession, SamlError> {
    idp.finish_login(&pending).recipient_endpoint(acs).inbound(input, cache)
}
```

1. Generate a random `RelayState` for each login. Save `started.pending` under
   that key in the browser's server-side session.
2. Return `started.outbound.post_form()?.to_html_document()` as HTML with
   `started.outbound.headers()`.
3. At the POST ACS, build `Inbound::post_pairs(pairs)`
   with every field, including duplicates. Use `input.unverified_relay_state()?`
   only to take the live request for this browser. Stop if the lookup fails.
4. Pass the same input and the route's configured public URL to `finish`.
   Use a replay cache shared by all handlers that can accept the response.
5. On success, [match the issuer and full stable NameID to a linked account](docs/guides/service-provider-sso.md#identify-the-account)
   before creating a local session. Reject unknown accounts. Then
   [map the verified attributes](docs/guides/service-provider-sso.md#map-attribute-names-to-your-fields)
   for immediate use. If `session.is_one_time_use()` is true, do not retain
   the assertion or its contents. Otherwise, save `session.issuer()` with
   `session.logout_subject()` for logout.

For the example IdP's Basic attributes, read `mail` with `require_text` and
all optional roles with `text_values`. If you use first-match lookups, see
[how to choose an attribute match](docs/migrations/0.9.x-to-0.10.0/attribute-lookups.md).

## Issue a login on main

[Configure the IdP and verify the SP's metadata](docs/guides/identity-provider-sso.md#calls).
Pass `idp.service_provider(&sp)` to the handler. Your application checks the
request's authentication and login requirements, authenticates the user and
decides which attributes to release. Return `None` to deny an accepted request.

```rust
use saml_rs::{AuthnRequest, FormField, Outbound, Received, ReplayCache, SamlError,
              ServiceProviderPeer, SsoAssertion, SsoOutcome, SsoResponse};
use std::time::Duration;

fn answer(
    app: ServiceProviderPeer<'_>,
    url: saml_rs::EndpointUrl,
    fields: Vec<FormField>,
    cache: &mut dyn ReplayCache,
    authenticate: impl FnOnce(&Received<AuthnRequest>) -> Result<Option<SsoAssertion>, SamlError>,
) -> Result<Outbound<SsoResponse>, SamlError> {
    let request = app.receive_login(Duration::from_secs(300))
        .recipient_endpoint(url)
        .post(fields, cache)?;
    match authenticate(&request)? {
        Some(assertion) => app.respond_login(&request, assertion).post(),
        None => app.respond_login(&request, SsoOutcome::request_denied()).post(),
    }
}
```

Return `response.post_form()?.to_html_document()` as HTML with `response.headers()`.

## Try a login on main

From the root of a `main` checkout, run [both sides of a login](examples/sso.rs)
in one process. Rustup installs the Rust version that the checkout pins. To
use an older one, follow the
[Rust 1.89 instructions](docs/guides/README.md#run-on-rust-189).

```sh
cargo run -p saml-rs --example sso
```

The SP verifies the response and prints the NameID, required mail address,
and optional roles. Try a denied login and [Single Logout](examples/slo.rs)
with a stored subject.

```sh
cargo run -p saml-rs --example sso -- --deny
cargo run -p saml-rs --example slo
```

For Enhanced Client/Proxy (ECP) login, run the [PAOS example](examples/paos.rs)
with `cargo run -p saml-rs --example paos`. The crate implements the
[SP and IdP operations](docs/conformance/ecp.md). Supply your own enhanced
client. Publishing a PAOS endpoint leaves browser login defaults unchanged.

| To build on `main` | Start here |
| --- | --- |
| A service provider | [SP guide](docs/guides/service-provider-sso.md) · [Axum and Keycloak example](examples/axum-sp/README.md) |
| An Axum app | [Try the adapter](crates/saml-axum/README.md) or [mount the standalone routes](examples/axum-sp/README.md#mount-saml-routes-in-an-existing-app) |
| An Actix Web app | [Mount the adapter](crates/saml-actix-web/README.md) |
| A Rocket app | [Mount the Rocket adapter](crates/saml-rocket/README.md) |
| A Warp app | [Compose SAML filters with protected routes](crates/saml-warp/README.md) |
| An identity provider | [IdP guide](docs/guides/identity-provider-sso.md) · [Axum and ruby-saml example](examples/axum-idp/README.md) · [Laravel attribute check](https://github.com/salasebas/saml-rs/tree/main/interop/laravel) |
| Single Logout | [Logout guide](docs/guides/single-logout.md) · [Example](examples/slo.rs) |
| Other flows and bindings | [Conformance records and known gaps](docs/conformance/README.md) |

## Security

saml-rs forbids unsafe Rust and has had no external security audit.
Before deployment, review the [validation defaults](docs/guides/validation-presets.md)
and your peers' metadata.

- Pin the metadata signer's certificate independently of the XML. If the IdP
  sets `WantAuthnRequestsSigned`, configure SP signing credentials.
  On `main`, `Credentials::has_signing_key_for` checks for the required
  kind of credential, including an external signer. The signer still
  checks the key when you use it.
- On `main`, use [`signing_for_role`](docs/conformance/metadata-and-replay.md#signature-and-digest-preferences)
  on a trusted peer to select login signing algorithms for one SSO role.
- On `main`, use `MdqResolver` for signed per-entity metadata from a
  configured federation. For several peers, configure `MdqFederation` once
  and keep one `federation.resolver(entity)?` per peer.
  Your application sends the HTTP request and limits
  how many peers it retains. See the [HTTPS example](examples/mdq-client/README.md) and
  [MDQ trust rules](docs/conformance/metadata-and-replay.md#metadata-query-protocol).
- On `main`, pass the original fetch time to `peer.deadlines(retrieved_at)?`.
  Schedule the next fetch at `refresh_at`. If the fetch fails, stop using
  the old copy at `effective_valid_until`. Either field can be `None`.
- Share a replay cache across the handlers and replicas of one peer
  connection. Give each peer its own, because a full cache refuses logins.
  `InMemoryReplayCache` loses its state on restart. For multiple processes or persistent protection,
  [implement and test a shared cache](docs/test-replay-cache.md).
- Enable [schema validation](docs/conformance/xml-schema-validation.md)
  explicitly if you need it. Configure metadata imports separately.

[Report a vulnerability](SECURITY.md) privately.

## Features

The default `crypto-bergshamra` feature uses
[bergshamra](https://crates.io/crates/bergshamra) with RustCrypto and legacy
algorithms. It requires no libxml2, xmlsec1, or OpenSSL. To use AWS-LC or
FIPS, disable default features and [select a provider](docs/guides/crypto-provider.md).
Check [algorithm support](docs/conformance/xml-security-algorithms.md) against
your peers' requirements. Without a provider, signing, verification, and
encryption return `SamlError::Unsupported`.

Enable [`serde`](docs/guides/features.md#serialize-pending-snapshots-with-serde)
to store pending request snapshots in a session store.

## Versioning

Patch upgrades require no code changes. After the [API overhaul](docs/migrations/0.8.x-to-0.9.0/README.md),
minor releases follow a [compatibility policy](CONTRIBUTING.md#compatibility-policy)
until 1.0. Each breaking change has a migration guide.

[Supported versions](SECURITY.md#supported-versions) · [Contributing](CONTRIBUTING.md) · [Benchmarks](benchmarks/README.md)
