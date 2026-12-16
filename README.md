# saml-rs

[![crates.io](https://img.shields.io/crates/v/saml-rs.svg)](https://crates.io/crates/saml-rs)
[![docs.rs](https://img.shields.io/docsrs/saml-rs)](https://docs.rs/saml-rs)
[![codecov](https://codecov.io/gh/salasebas/saml-rs/branch/main/graph/badge.svg)](https://codecov.io/gh/salasebas/saml-rs)
[![MIT licensed](https://img.shields.io/crates/l/saml-rs)](https://github.com/salasebas/saml-rs/blob/main/LICENSE)
[![unsafe forbidden](https://img.shields.io/badge/unsafe-forbidden-success)](#security)

Pure-Rust SAML 2.0 for service providers and identity providers: browser Web
SSO, metadata, and Single Logout. No `libxml2`, `xmlsec1`, or OpenSSL build
chain. XML signatures and encryption go through
[`bergshamra`](https://crates.io/crates/bergshamra).

> **Pre-1.0.** A minor release can change the API or runtime behaviour, as
> [Versioning](#versioning) describes. The crate has had no external security
> audit. Review it, your configuration, and your peers' metadata trust before
> production use.

## Project goals

- Follow the applicable SAML 2.0 requirements for each supported exchange.
  The [conformance index](docs/conformance/README.md) records the scope by
  role and binding, the choices the crate makes, and known gaps.
- Provide a typed Rust API for starting, receiving, and completing SAML
  exchanges. Expose deployment choices through named options.
- Fit into the application's web stack. The crate builds and validates SAML
  messages. Your application owns HTTP transport, user authentication,
  sessions, and storage.

## Install the published crate

```sh
cargo add saml-rs
```

Use Rust 1.88 or newer. To prefer dependencies compatible with your package's
`rust-version` during Cargo resolution, use resolver `"3"` or set
`CARGO_RESOLVER_INCOMPATIBLE_RUST_VERSIONS=fallback`. An existing lockfile
keeps its selections until you update them. The import path is `saml_rs`.

Follow the [Stable service provider guide](https://samlrs.vercel.app/guides/service-provider-sso/)
for the published API.

## Try the service provider API on main

Install from `main` to use the example below.

```sh
cargo add saml-rs --git https://github.com/salasebas/saml-rs.git --branch main
```

Configure the service provider once. Pin the metadata signer's certificate
independently of the XML. The IdP must advertise an HTTP-Redirect sign-in URL.

```rust
use saml_rs::{CertificatePem, IdpDescriptor, SamlError, ServiceProvider};

fn configure(
    xml: &str,
    pins: &[CertificatePem],
) -> Result<(ServiceProvider, IdpDescriptor), SamlError> {
    let sp = ServiceProvider::builder("https://sp.example.com/metadata")
        .acs_post("https://sp.example.com/acs")
        .build()?;

    let idp = IdpDescriptor::from_signed_metadata(
        "https://idp.example.com/metadata", xml, pins,
    )?;
    Ok((sp, idp))
}
```

This configuration sends unsigned requests. If the IdP advertises
`WantAuthnRequestsSigned`, add `.credentials(Credentials::signing(cert, key))`
before `.build()?`. Pass the SP's `CertificatePem` and unencrypted `PrivateKeyPem`.
To require a signature on every request, use `SpConfig::builder` with
`AuthnRequestSigningPolicy::Sign`.

### Start a login

Select the configured IdP with `sp.identity_provider(&idp)`. Save `started.pending`
in the browser's server-side session. Redirect the browser to
`started.outbound.redirect_url()?` with `started.outbound.headers()`.

```rust
use saml_rs::{AuthnRequest, IdentityProviderPeer, SamlError, Started};

fn login(okta: IdentityProviderPeer<'_>) -> Result<Started<AuthnRequest>, SamlError> {
    okta.login().redirect()
}
```

To refuse an HTTP sign-in URL, use `okta.login().require_https().redirect()?`.
To ask the IdP for fresh authentication, call
`okta.login().force_authentication().redirect()?`. For HTTP-POST, end
the call with `.post()?` and send the generated form to the browser.
If your application enforces a maximum authentication age, check the
authentication instant in the accepted session.

### Finish the login

At the assertion consumer service (ACS), take the pending request from
the same session. Pass every POST field, including duplicates, and the
application's shared replay cache.

```rust
use saml_rs::{FormField, IdentityProviderPeer, PendingAuthnRequest, ReplayCache, SamlError, SsoSession};

fn acs(
    okta: IdentityProviderPeer<'_>,
    pending: PendingAuthnRequest,
    form: Vec<FormField>,
    cache: &mut dyn ReplayCache,
) -> Result<SsoSession, SamlError> {
    okta.finish_login(&pending).post(form, cache)
}
```

Read the verified identity from `session.name_id()` or `session.attributes()`.
For a single text field, use `session.attributes().single_text(name, format)?`
to reject ambiguous values. For multiple text values such as group names,
use `session.attributes().text_values(name, format)?`.
For [Single Logout](https://samlrs.vercel.app/next/guides/single-logout/),
configure signing credentials and a logout endpoint, then call
`okta.logout(&session).redirect()?`.

### Answer a login as an identity provider

Build the IdP with `IdentityProvider::builder(entity_id)`, publish a login
URL with `.sso_redirect(url)` or `.sso_post(url)`, and set signing credentials.
Import the SP with `SpDescriptor::from_signed_metadata` using its expected
entity ID and the metadata publisher's certificates.

```rust
use saml_rs::{AuthnRequest, Outbound, Received, SamlError, ServiceProviderPeer,
              SsoAssertion, SsoResponse};

fn answer(
    app: ServiceProviderPeer<'_>,
    request: &Received<AuthnRequest>,
    assertion: SsoAssertion,
) -> Result<Outbound<SsoResponse>, SamlError> {
    app.respond_login(request, assertion).post()
}
```

Select the SP with `let app = idp.service_provider(&sp);`. Receive the
original query with `app.receive_login(max_age).redirect(query, cache)?`.
The cache must implement `ReplayCache::check_and_store_live`. Authenticate
the user according to the request before issuing the assertion. See the
[IdP guide](https://samlrs.vercel.app/next/guides/identity-provider-sso/)
for signature checks and refusals.

### Use an existing integration

The same pending request works with `start_sso` and `finish_login`, or
`login` and `finish_sso`. Use `finish_sso` for a custom validation context.
To check outstanding logouts, call
`okta.finish_login(&pending).outstanding_logouts(&records).post(form, cache)?`.
The [runnable example](examples/sso.rs)
also shows how an IdP receives the request and answers it.

For [direct sign-in links](docs/conformance/request-initiation.md), publish the
GET endpoint with `SpConfigBuilder::request_initiator`. Parse the raw query
with `RequestInitiation::from_query` and call
`okta.login().request_initiation(&request).redirect()?` with a configured IdP. Validate any return location
before use.

### Production settings

- **Validation preset.** `ServiceProvider::builder` starts on Recommended.
  Call `.into_config_builder()?` before `.build()?` to customize individual checks. See
  [validation presets](https://samlrs.vercel.app/next/explanation/validation-presets/).
- **Metadata trust.** `from_signed_metadata` uses `RequireSignature` to pin the certificate that signs the
  IdP metadata. See
  [metadata trust](https://samlrs.vercel.app/next/reference/conformance/metadata-and-replay/#metadata-trust).
- **Replay cache.** HTTP-POST bearer assertions must not be replayed
  ([Profiles §4.1.4.5](https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf)).
  Use
  `InMemoryReplayCache`
  for a single process, shared across request handlers with a `Mutex`.
  It expires entries and supports a limit that refuses new keys when full.
  Its state is lost on restart. For multiple processes or protection across
  restarts, implement
  `ReplayCache`
  on storage that every ACS process shares.
  [Test your replay cache](docs/test-replay-cache.md) against a shared store. See
  [replay](docs/conformance/metadata-and-replay.md#replay).

If you index pending requests by RelayState, use `Inbound::unverified_relay_state`
as in the [Axum handlers](examples/axum-sp/src/handlers.rs). Check the browser
session and pass the same input to the finish operation. Treat the value only
as a lookup key.

To run both sides of a login from a checkout, follow the
[Next checkout tutorial](https://samlrs.vercel.app/next/tutorial/run-the-sso-example/).

## What main covers

| Area | Typed `ServiceProvider` and `IdentityProvider` API |
| --- | --- |
| Web SSO | The SP sends `AuthnRequest` over HTTP-POST, HTTP-Redirect, or HTTP-POST-SimpleSign. The IdP sends `Response` over HTTP-POST, HTTP-POST-SimpleSign, or HTTP-Artifact |
| Single Logout | HTTP-POST, HTTP-Redirect, HTTP-POST-SimpleSign, and SOAP |
| Metadata | Parse peer metadata, generate SP and IdP metadata, verify signed metadata, [compare imports](examples/compare_metadata.rs) |
| Artifact resolution | SOAP `ArtifactResolve` and `ArtifactResponse` |
| Name identifier management | HTTP-Redirect for both roles, SOAP for the identity provider |
| Identity Provider Discovery | The `_saml_idp` cookie |
| Crypto | XML-DSig, XML-Enc, detached signatures, and metadata key pinning through `bergshamra`. The [build](#features) decides which algorithms are available |

The deployment sends SOAP HTTP requests itself. What each flow checks, and what
is out of scope, is in the [conformance records](docs/conformance/).

## Security

- `#![forbid(unsafe_code)]`.
- DOCTYPE and XXE rejection, with bounded XML parsing before authentication.
- Signature-wrapping checks on signed references, and signed metadata that
  must cover its root.
- Issuer, audience, destination, recipient, bearer confirmation, time window,
  and `InResponseTo` checks on responses.
- Bounded HTTP-Redirect DEFLATE output.
- Optional schema validation through `XmlPolicy::schema_validator`, scoped to
  each local role. It covers received protocol XML, SOAP envelopes,
  and decrypted protocol documents. Import peer metadata with
  `IdpDescriptor::from_metadata_xml_with_xml_policy` or
  `SpDescriptor::from_metadata_xml_with_xml_policy` to apply it there too. The
  callback runs after baseline parsing and can run multiple times per operation.
  No schema validator is installed by default. See
  [schema validation scope](docs/conformance/xml-schema-validation.md) and the
  [migration guide](docs/migrations/0.8.x-to-0.9.0/xml-policy.md).

To report a vulnerability, follow [SECURITY.md](SECURITY.md).

## Features

The default `crypto-bergshamra` feature uses RustCrypto. AWS-LC and FIPS are
available with the default features off. Without a provider
(`--no-default-features`), the crate builds and parses messages, and signing,
verification, and encryption return `SamlError::Unsupported`. Details are in
[crypto providers on Next](https://samlrs.vercel.app/next/guides/crypto-provider/).

RustCrypto with `crypto-legacy-algorithms`, which the default build enables,
implements every algorithm that Conformance §4.1 and §4.2 require, and both
SHA-1 `SigAlg` methods that HTTP-Redirect and HTTP-POST-SimpleSign require.
`crypto-rustcrypto` without `crypto-legacy-algorithms`, `crypto-aws-lc`, and
`crypto-fips` lack some of them. Each build is in
[signature algorithms by build](docs/conformance/xml-security-algorithms.md#signature-algorithms-by-build) and
[encryption algorithms by provider](docs/conformance/xml-security-algorithms.md#encryption-algorithms-by-provider).

On `main`, the `serde` feature is off by default. It implements `Serialize` and
`Deserialize` for the pending snapshot types, so you can keep pending state in
a session store:

```rust,ignore
store.set(key, serde_json::to_string(&started.pending.snapshot())?)?;
```

The stored format is in
[Cargo features on Next](https://samlrs.vercel.app/next/reference/features/#serialize-pending-snapshots-with-serde).

## Versioning

The release after 0.8 reshaped the API, as its
[migration guide](docs/migrations/0.8.x-to-0.9.0/README.md) describes. After
it, until 1.0:

- A patch release never requires you to change code.
- A minor release breaks only to fix a bug, a security issue, or a gap in SAML
  conformance or interoperability, or to raise the minimum Rust version. It
  does not rename or reshape an API that works.
- A renamed type, function, or method keeps its old name as a `#[deprecated]`
  alias for one minor release.
- Each break has a [migration guide](docs/migrations/README.md).

[SECURITY.md](SECURITY.md#supported-versions) says which releases receive
security fixes.

## Documentation

| Need | Read |
| --- | --- |
| Guides | [Stable](https://samlrs.vercel.app), [Next](https://samlrs.vercel.app/next/) |
| Published API reference | [docs.rs](https://docs.rs/saml-rs/latest/saml_rs/) |
| Identity provider and logout examples | [`examples/sso.rs`](examples/sso.rs), [`examples/slo.rs`](examples/slo.rs) |
| A web service provider that signs in through Keycloak | [`examples/axum-sp`](examples/axum-sp/README.md) |
| Upgrade an existing integration | [Migration guides](docs/migrations/README.md) |
| See the rules each flow claims | [Conformance records](docs/conformance/README.md) |
| Contribute | [Contributing](CONTRIBUTING.md) |

## Compatibility crates

Use `saml-rs` for new projects. If you already use
[`opensaml`](https://crates.io/crates/opensaml), you can keep it. We maintain
it alongside `saml-rs`.

Version 0.8.3 is the final release of [`samlet`](https://crates.io/crates/samlet/0.8.3)
and [`samlify`](https://crates.io/crates/samlify/0.8.3).
To switch to `saml-rs` without changing Rust imports, keep
your dependency name in `Cargo.toml` and add `package = "saml-rs"`. Keep
your version requirement and feature flags.

## License

[MIT](LICENSE).
