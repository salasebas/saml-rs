# Contributing

`saml-rs` is an independent, unofficial Rust SAML 2.0 Service Provider and
Identity Provider toolkit.

## How to set up

```bash
cargo install --locked cargo-nextest
```

To run the checks before each push, install
[lefthook](https://lefthook.dev/installation/) and run `lefthook install`. The
hooks in `lefthook.yml` format the Rust files before a commit and run
`scripts/check quick` before a push. A push that changes only Markdown files
skips the check.

All published workspace packages require Rust 1.88. The default
`crypto-bergshamra` feature uses `bergshamra` 0.12 with `kryptering` 0.7 and
preserves the RustCrypto-backed defaults.

## Raise the MSRV only when needed

CI tests the `rust-version` in `Cargo.toml` and the latest stable Rust.
Raise it only when a needed language or standard library feature, or a
dependency with no compatible version, requires it. Keep it at least six
stable releases behind the latest. Make the change a breaking Conventional
Commit (`!`) with a note in the current [migration guide](docs/migrations/README.md).

## How to run the checks

```bash
scripts/check
```

`scripts/check` runs the commands of the required jobs in
`.github/workflows/ci.yml` and stops at the first command that fails. It
lints, builds, documents, and tests each feature set that CI builds, one
crypto provider at a time. Never build with `--all-features`, because the
providers are mutually exclusive.

`scripts/check quick` runs only the format check, Clippy for each feature set,
and the tests on the default features. Use it while you iterate, and run
`scripts/check` before you open a pull request.

The script leaves out three required jobs:

- `provider-matrix` with `crypto-fips`. `kryptering` builds `crypto-fips` only
  on Linux. On Linux, install Go and the native build dependencies that the
  job lists, set `CRYPTO_PROVIDER_FEATURES=crypto-fips`, and run the four
  commands of the job. On macOS, leave the job to CI and say so in the pull
  request.
- `msrv`. The job needs `cargo-hack` and the toolchain that `rust-version`
  names. Its first command rewrites `Cargo.lock` with dependency versions that
  the toolchain can build, and the last command discards every unstaged change
  to `Cargo.lock`. Run the job when a change updates a dependency or uses a
  newer language or standard library feature. Commit or stage your own
  `Cargo.lock` change first.

  ```bash
  CARGO_RESOLVER_INCOMPATIBLE_RUST_VERSIONS=fallback cargo +1.88 update
  cargo +1.88 nextest run -p saml-rs --locked
  cargo +1.88 test -p saml-rs --doc --locked
  cargo +1.88 hack check --rust-version --workspace --all-targets --ignore-private --locked
  git restore Cargo.lock
  ```

- `semver`. The job compares the public API with the latest release on
  crates.io. Leave it to CI, or install `cargo-semver-checks` and pass the
  options that the job sets.

`scripts/check-repo-rules` checks the rules that need no compiler, such as a
test that accepts any error, and CI runs it. Each failure names the rule and
the document that states it. When any error is what a test must show, add its
line to the allowed list in the script, with the reason.

`codecov/patch` is a signal, not a merge gate. When it is red, the pull
request names the changed lines that no test runs and says why.

## How to change SAML behaviour

1. Ground the change in the SAML specifications or targeted interoperability
   evidence, and answer the review checklist in
   [standards conformance](docs/standards-conformance.md#review-checklist).
2. Write a focused Rust test.
3. Implement an idiomatic Rust equivalent with explicit errors.

A security-sensitive fix includes a regression test and fails closed with an
explicit `SamlError` variant where practical. The sensitive surface is listed
in [Security](SECURITY.md#scope).

Propose new dependencies before adding them, and keep optional integrations
behind feature flags. Generated or vendor trees and fetched upstream clones
stay out of the repository.

Historical fixture provenance is recorded in
[`tests/fixtures/PROVENANCE.md`](tests/fixtures/PROVENANCE.md).

## How to add a migration guide

Add a guide in the same change that forces consumers to change code, runtime
behaviour, feature flags, or the minimum supported Rust version. Cover the
upgrade from the latest patch of the source minor release.

Put the guide in the directory of the upgrade that the change belongs to. The
directory is named `<current>.x-to-<next>.0`, where `<current>` is the latest
published minor release and `<next>` is the release that ships the change. For
example, the guides for 0.8.0 are in `docs/migrations/0.7.x-to-0.8.0/`. Name the
guide's file for what it covers, such as `metadata-api.md`, without an
`unreleased-` prefix. Link the file from the directory's `README.md`.

If the directory does not exist yet, create it with an overview in `README.md`.
Link that `README.md` from [How to upgrade saml-rs](docs/migrations/README.md),
with the title `How to upgrade from X to Y`. If the upgrade has only one short
topic, keep it in that `README.md`.

In the guide, state what breaks, who must change, and the steps to upgrade.
The changelog records compatible features.

## How to open a pull request

Use a conventional commit-style title where possible: `fix: ...`, `feat: ...`,
or `feat!: ...`.

The `Semver` job in CI runs cargo-semver-checks on `saml-rs` with default
features. The job compares the public API with the base commit of the pull
request. When an API change breaks callers, the job fails. To pass, give the
title its `!`, and add or edit a guide for the upgrade that is not released
yet. A title edit does not start CI, so run the job again after the edit.

The job sees only the API changes that cargo-semver-checks has a lint for.
Mark any other breaking change yourself, such as a change in runtime
behaviour.

The job compares with the base commit, not with the last release. So the job
also fails when a pull request changes an API that no release contains. That
change breaks no caller of a release, and it needs no `!` and no guide. Say so
in the pull request. The job stays red, and the maintainer decides whether to
merge.

After a push to `main`, or in a merge queue, no pull request is left to
correct. There the job prints the breaking API changes of the commit and
passes. A release-plz pull request changes no API, so the job passes.
