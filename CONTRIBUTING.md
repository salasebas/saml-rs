# Contributing

Contributions to the workspace use [MPL-2.0](LICENSE). Preserve existing
copyright and license notices, including [LICENSE-MIT](LICENSE-MIT).

## How to set up

Install [cargo-nextest](https://nexte.st/) and
[lefthook](https://lefthook.dev/installation/), then install the hooks:

```bash
cargo install --locked cargo-nextest
lefthook install
```

The hooks format Rust files before each commit and run `scripts/check quick`
before each push. A push that changes only Markdown files skips the check.

## How to run the checks

Run `scripts/check quick` while you iterate, and `scripts/check` before you
open a pull request. `scripts/check` runs `scripts/check-repo-rules` and the
commands of the required CI jobs, one crypto provider at a time. Never build
with `--all-features`, because the providers are mutually exclusive.

The script leaves out three jobs:

- `crypto-fips` builds only on Linux. On macOS, leave it to CI and say so in
  the pull request.
- `msrv` rewrites `Cargo.lock`. Run it when you change a dependency or use a
  newer Rust feature. Commit your own `Cargo.lock` change first.

  ```bash
  CARGO_RESOLVER_INCOMPATIBLE_RUST_VERSIONS=fallback cargo +1.89 update
  cargo +1.89 update -p tokio --precise 1.54.2
  cargo +1.89 nextest run -p saml-rs --locked
  cargo +1.89 test -p saml-rs --doc --locked
  cargo +1.89 hack check --rust-version --workspace --all-targets --ignore-private --locked
  git restore Cargo.lock
  ```

- `semver` needs `cargo-semver-checks`. Leave it to CI, or run the command of
  the job. The next section says what the job checks.

When a test must accept any error, add its line to the allowed list in
`scripts/check-repo-rules`, with the reason.

`codecov/patch` is a signal, not a merge gate. When it is red, name the
changed lines that no test runs in the pull request, and say why.

Raise the MSRV only when a needed language feature, standard library feature,
or dependency requires it. Keep it at least six stable releases behind the
latest. A raise is a breaking change.

`rust-toolchain.toml` pins the Rust version for local work and for every CI job
except MSRV. Dependabot opens a pull request for each new release, so new
Clippy lints fail there and not on unrelated changes.

### Run one test

Name the target that holds the test. A name or an `-E` filter alone selects
which tests run, but Cargo still links every file in `tests/` first.

```bash
cargo nextest run -p saml-rs --lib <test name>
cargo nextest run -p saml-rs --test <file name without .rs> <test name>
```

Use `--lib` for a test under `src/`, and `--test` for a test under `tests/`.
Repeat `--test` to run several files.

## How to run mutation tests

[cargo-mutants](https://mutants.rs/) changes one expression at a time in the
security paths that `.cargo/mutants.toml` lists. To test the mutants in the
lines that your branch changes, run:

```bash
cargo install --locked cargo-mutants@27.1.0
git diff "$(git merge-base origin/main HEAD)" > "${TMPDIR:-/tmp}/branch.diff"
cargo mutants --in-diff "${TMPDIR:-/tmp}/branch.diff"
```

The `Mutation testing` workflow runs the same check on each pull request that
changes `src/`, as a signal and not a merge gate. It tests every mutant each
Monday. For a `MISSED` mutant, add a test that fails on it. When no input can
tell the mutant from the original, add it to `exclude_re` with the reason.

## How to open a pull request

Give the title a Conventional Commits prefix: `fix:`, `feat:`, or `feat!:` for
a breaking change.

The `Semver` job compares the public API of `saml-rs` with the base commit
under the default features and again with only `serde`. The second check
catches APIs that accidentally start requiring a crypto provider.
When a change breaks callers, the job fails until the title has its `!` and the
change adds or edits a migration guide. A title edit does not start CI, so run
the job again after the edit.

The job sees only the API changes that cargo-semver-checks has a lint for.
Mark any other breaking change yourself, such as a change in runtime
behaviour, or an existing call that starts to return a new error or refusal
without an opt-in. A new variant breaks callers of an exhaustive enum. On a
`#[non_exhaustive]` enum, the variant alone does not.

A change to an API that no release contains breaks no caller, and it needs no
`!` and no guide. Say so in the pull request, and the maintainer decides
whether to merge.

release-plz writes `CHANGELOG.md`; do not edit it by hand.

## How to keep the Rust code blocks compiling

```bash
cargo test -p markdown-doctests --features serde
```

The command tests which files the build script selects and compiles each
`rust` block in `README.md`, the guides under `docs/guides/`, and
the newest directory under `docs/migrations/`.

Each block must compile, or be marked `rust,ignore`. GitHub shows the lines
that rustdoc hides, so a block in `README.md` or `docs/` has no line that
starts with `# `.

## How to change SAML behaviour

1. Ground the change in the SAML specifications or interoperability evidence,
   and answer the
   [review checklist](docs/standards-conformance.md#review-checklist).
2. Write a focused Rust test.
3. Implement the change with explicit errors.

A security fix includes a regression test and fails closed with an explicit
`SamlError` variant. [Security](SECURITY.md#scope) lists the security-sensitive
behaviour.

Propose a new dependency before you add it, and put optional integrations
behind feature flags. Keep generated trees, vendored code, and upstream clones
out of the repository. Fixture provenance is in
[`tests/fixtures/PROVENANCE.md`](tests/fixtures/PROVENANCE.md).

See [interoperability checks](interop/README.md) to replay captures, run
external peers, or add a case.

## Compatibility policy

Patch releases never require code changes. After the API changes since 0.8
and until 1.0, minor releases may break compatibility only to fix a bug,
a security issue, or a SAML conformance or interoperability gap, or to
raise the minimum Rust version. Do not rename or reshape a working API.

If you must rename a published type, function, or method, keep the old name
as an alias for one minor release. For other replacements, prefer keeping
the old API and its behaviour for one minor release when safe and correct.
Use `#[deprecated(note = "...")]` to show callers how to migrate.
If you must break callers immediately, explain why in the pull request.

## How to add a migration guide

Add a guide in the same change that makes callers change code, runtime
behaviour, feature flags, or the minimum Rust version. State what breaks, who
must change, and the steps to upgrade.

Put the guide in `docs/migrations/<current>.x-to-<next>.0/`, where `<current>`
is the latest published minor release. For example, the guides for 0.8.0 are
in `docs/migrations/0.7.x-to-0.8.0/`. Name the file for its topic, such as
`metadata-api.md`, without an `unreleased-` prefix, and link it from the
directory's `README.md`.

A new directory gets a `README.md` with an overview. Link it from
[How to upgrade saml-rs](docs/migrations/README.md) with the title
`How to upgrade from X to Y`.
