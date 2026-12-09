# Contributing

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
  CARGO_RESOLVER_INCOMPATIBLE_RUST_VERSIONS=fallback cargo +1.88 update
  cargo +1.88 nextest run -p saml-rs --locked
  cargo +1.88 test -p saml-rs --doc --locked
  cargo +1.88 hack check --rust-version --workspace --all-targets --ignore-private --locked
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

## How to open a pull request

Give the title a Conventional Commits prefix: `fix:`, `feat:`, or `feat!:` for
a breaking change.

The `Semver` job compares the public API of `saml-rs` with the base commit.
When a change breaks callers, the job fails until the title has its `!` and the
change adds or edits a migration guide. A title edit does not start CI, so run
the job again after the edit.

The job sees only the API changes that cargo-semver-checks has a lint for.
Mark any other breaking change yourself, such as a change in runtime
behaviour. A change to an API that no release contains breaks no caller, and
it needs no `!` and no guide. Say so in the pull request, and the maintainer
decides whether to merge.

## How to keep the Rust code blocks compiling

```bash
cargo test --doc -p markdown-doctests --features serde
```

This command compiles each `rust` code block in `README.md`, in the guides
under `site/src/content/docs/`, and in the newest directory under
`docs/migrations/`. Run it when you rename or remove a public item, and when
you add or edit a block. It skips `site/src/content/docs/guides/upgrade/` and
the older migration directories, which describe past releases.

- Write code that compiles against `main`. Give a block the names it needs
  on lines that start with `# `: imports, and a function whose parameters are
  the values the reader already has. rustdoc compiles these lines and the
  site hides them. GitHub shows them, so keep the blocks in `README.md`
  complete without them.
- Mark a block `rust,ignore` only when it shows code for an earlier release,
  or a call into the caller's own HTTP or session framework. Put the earlier
  code and the current code in two blocks, so that the current block compiles.
- In a site guide, name the file of a block in a first line such as
  `// sp.rs`. rustdoc rejects the `title="sp.rs"` attribute.

## How to change SAML behaviour

1. Ground the change in the SAML specifications or interoperability evidence,
   and answer the
   [review checklist](docs/standards-conformance.md#review-checklist).
2. Write a focused Rust test.
3. Implement the change with explicit errors.

A security fix includes a regression test and fails closed with an explicit
`SamlError` variant. [Security](SECURITY.md#scope) lists the sensitive code.

Propose a new dependency before you add it, and put optional integrations
behind feature flags. Keep generated trees, vendored code, and upstream clones
out of the repository. Fixture provenance is in
[`tests/fixtures/PROVENANCE.md`](tests/fixtures/PROVENANCE.md).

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
