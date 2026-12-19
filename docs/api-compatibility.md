# API compatibility checklist

This comparison covers the published `v0.9.0` tag and `main` at `5379a1a40`.

## Check callers

- Compare public items with cargo-semver-checks 0.51.0. Both builds below
  passed with `serde`. Both also passed without `--features serde` after the
  endpoint diagnostic change. The feature names, default provider bundle, and minimum
  Rust version stayed the same. Local builds also passed with no features,
  RustCrypto alone, and AWS-LC alone. Linux FIPS remains untested here.
- Inspect exports in [lib.rs](../src/lib.rs). The new query and discovery
  modules stay private. Callers use named exports such as `AttributeQuery`
  and `DiscoveryService`. The review found no accidental module export.
- Keep both builder forms. The SP requires an ACS and the IdP requires an
  SSO endpoint. Both accept strings or typed endpoints. The short builders
  defer URL errors until build time. Use typed constructors to isolate a bad
  setting. Removing either form would break callers for little benefit.
- Follow the [migration guide](migrations/0.9.x-to-0.10.0/README.md) for
  stricter entity NameID checks, redistribution terms and deprecated attribute
  lookups. Replace `attrs.get(name)` with `attrs.by_name(name).next()` to
  preserve first-match behavior. Only new operations return
  `SamlError::MissingAttribute` and `SamlError::AttributeScopeViolation`.
  Keep a fallback arm for this non-exhaustive enum.

```sh
git diff v0.9.0 5379a1a40 -- Cargo.toml src/lib.rs src/error.rs
cargo semver-checks check-release -p saml-rs --baseline-rev v0.9.0 --release-type minor --default-features --features serde
cargo semver-checks check-release -p saml-rs --baseline-rev v0.9.0 --release-type minor --only-explicit-features --features serde
```

Run the Cargo commands at the revision under review. CI uses the base commit
and checks defaults without `serde`, then `serde` alone. To reproduce the gap
in a scratch checkout, make `EndpointUrl::as_str` public only under
`#[cfg(crypto)]`. Keep a `pub(crate)` copy under `#[cfg(not(crypto))]`.
The default check passes. The second reports `inherent_method_missing`.
Neither check detects changes in which inputs a method accepts.

## Check integrations

These local checks passed. The [peer captures](../interop/README.md) cover
Shibboleth and SimpleSAMLphp login, Keycloak certificate rollover and a
python3-saml logout signature. The [Axum SP](../examples/axum-sp) consumes
the public API. Its tests cover a protected page, rejection without a session,
one-time login across instances and correlated logout. The SQLite test
exercises concurrent replay claims separately.

```sh
cargo test -p saml-rs --features serde --test builder_policy --test pending_snapshot_serde --test external_sso_post --test keycloak_broker --test conformance_algorithms --test python_slo
cargo test -p axum-sp --test flow
cargo test -p saml-rs --test external_replay_cache -- --ignored
```

The separate [Kellnr browser trial](../interop/kellnr/README.md) used
`5379a1a40`. Denial created no session. Login granted access to a protected
operation and local logout revoked it. The adapter kept one pending request
in a private cookie and used an in-memory replay cache. This review used
the recorded results. It did not repeat the trial or verify live external
peers, tenant isolation or certificate refresh with durable shared state.

The independent model review covers the endpoint and compatibility changes.
The [external security review](security-review.md) remains a proposal.
