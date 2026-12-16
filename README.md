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

## Proposal for a shorter sign-in flow

**Design preview.** These methods are not available yet. For working code,
see [the current service provider API](#try-the-service-provider-api-on-main).

If you already have a `ServiceProvider` and an `IdpDescriptor`, you can
keep both. The proposed `sp.sso(&idp)` borrows them for one operation.

### Start sign-in at /login

```rust,ignore
let started = sp.sso(&idp).redirect()?;
let url = started.outbound.redirect_url()?;
let headers = started.outbound.headers();
```

Save `started.pending` in the browser's server-side session. Redirect the
browser to `url` with the returned headers.

### Finish sign-in at /acs

On the next request, take `pending` from the session. Pass the posted form
fields and a mutable reference to the application's shared replay cache.

```rust,ignore
let session = sp.sso(&idp).finish_post(&pending, posted_form, replay_cache)?;

if let Some(name_id) = session.name_id() {
    println!("Signed in as {}", name_id.value());
}
```

`finish_post` would read the provider's clock when the response arrives
and require the cache for replay checks. The application would still own
HTTP, session storage, and the cache.

### Configure a new integration

At startup, set the service provider's entity ID and HTTP-POST assertion
consumer service (ACS) URL. Pin the certificate that signs the IdP metadata.

```rust,ignore
use saml_rs::{IdpDescriptor, ServiceProvider};

let sp = ServiceProvider::builder("https://sp.example.com/metadata")
    .post_acs("https://sp.example.com/acs")
    .build()?;

let idp = IdpDescriptor::from_signed_metadata(
    "https://idp.example.com/metadata",
    idp_metadata_xml,
    &[idp_metadata_signer],
)?;
```

These constructors would use the same input checks, Recommended validation
preset, and `RequireSignature` policy as the example below.

### Adopt one call at a time

Both APIs would use the same pending request and return the same
`SsoSession`. For example, keep `start_sso` to request fresh authentication
and use the shorter call at the ACS.

```rust,ignore
let options = StartSso::redirect().force_authn(ForceAuthn::Required);
let started = sp.start_sso(&idp, options)?;
```

Conversely, you could start with `sp.sso(&idp).redirect()` and keep
`finish_sso` if you set a custom clock skew.

## Try the service provider API on main

Install from `main` to use the example below.

```sh
cargo add saml-rs --git https://github.com/salasebas/saml-rs.git --branch main
```

Use IdP metadata that advertises an HTTP-Redirect single sign-on endpoint.

```rust
use std::time::SystemTime;

use saml_rs::{
    AcsEndpoint, CertificatePem, EntityId, FormField, IdpDescriptor, Inbound, MetadataTrustPolicy,
    ReplayCache, ReplayPolicy, SamlError, SamlValidationContext, ServiceProvider, SpConfig,
    StartSso,
};

fn sign_in(
    idp_metadata_xml: &str,
    idp_metadata_signer: CertificatePem,
    replay_cache: &mut dyn ReplayCache,
    posted_form: Vec<FormField>,
) -> Result<(), SamlError> {
    let sp = ServiceProvider::new(
        SpConfig::builder(
            EntityId::try_new("https://sp.example.com/metadata")?,
            AcsEndpoint::post("https://sp.example.com/acs")?,
        )
        .build()?,
    );

    let idp = IdpDescriptor::from_metadata_xml(
        EntityId::try_new("https://idp.example.com/metadata")?,
        idp_metadata_xml,
        MetadataTrustPolicy::RequireSignature {
            trusted_certificates: &[idp_metadata_signer],
        },
    )?;

    // Send the browser to `redirect_url` with `started.outbound.headers()`, and keep
    // `started.pending` in its session.
    let started = sp.start_sso(&idp, StartSso::redirect())?;
    let redirect_url = started.outbound.redirect_url()?;

    // Later, at the ACS: finish with the posted form and the stored pending value.
    let session = sp.finish_sso(
        &idp,
        &started.pending,
        Inbound::post(posted_form),
        SamlValidationContext::new(SystemTime::now(), ReplayPolicy::RequireCache(replay_cache)),
    )?;
    if let Some(name_id) = session.name_id() {
        println!("{redirect_url} signed in {}", name_id.value());
    }
    Ok(())
}
```

For [direct sign-in links](docs/conformance/request-initiation.md), publish the
GET endpoint with `SpConfigBuilder::request_initiator`. Parse the raw query
with `RequestInitiation::from_query` and call `request.start_sso(&sp, &idp,
StartSso::redirect())` with a configured IdP. Validate any return location
before use.

Three choices in this example matter in production:

- **Validation preset.** `SpConfig::builder` starts on Recommended. Add a
  hardening or relax a rule by assigning the field that names it. See
  [validation presets](https://samlrs.vercel.app/next/explanation/validation-presets/).
- **Metadata trust.** `RequireSignature` pins the certificate that signs the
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
