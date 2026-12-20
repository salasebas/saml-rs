# How to release saml-rs

The seven crates share a version and the root `CHANGELOG.md`. Only `saml-rs`
gets a Git tag (`vX.Y.Z`) and a GitHub release. Keep `saml-rs-test`,
`markdown-doctests`, and the example applications private.

## How to publish through release-plz

1. Merge changes to `main` using Conventional Commit titles such as `fix: ...`,
   `feat: ...`, or `feat!: ...`.
2. Wait for the Release-plz workflow to open or refresh the release PR.
   If the PR predates a new crate, check that the refreshed PR includes it.
3. Check all seven package versions against the publication order below.
   Check that each internal dependency names the new version alongside its path.
   Review `Cargo.lock` and the root `CHANGELOG.md`.
4. Run this check at the release PR head. Cargo builds the packages against
   each other before the registry has the new versions.

   ```bash
   cargo package --locked -p saml-rs -p opensaml -p saml-rs-web \
     -p saml-rs-axum -p saml-rs-actix-web -p saml-rs-rocket -p saml-rs-warp
   ```

   Cargo warns about excluded adapter examples and tests. Run those in the
   checkout because they use workspace fixtures or private test helpers.
5. Before merging, check the [first publication](#first-publication) requirements.
   Merge the release PR after CI passes. With `release_always = false`, the
   push of the merged release PR starts publication. Ordinary pushes to
   `main` update the release PR.

## Publication order

Wait for crates.io to index each dependency before publishing its dependents.

1. Publish `saml-rs`.
2. Publish `opensaml` and `saml-rs-web`. Both depend on `saml-rs`.
3. Publish `saml-rs-axum`, `saml-rs-actix-web`, `saml-rs-rocket`, and
   `saml-rs-warp`. Each depends on both `saml-rs` and `saml-rs-web`.

## First publication

[Trusted Publishing](https://crates.io/docs/trusted-publishing) requires an
existing crate. Before merging the first release PR for the web crates,
check all five names and arrange for a maintainer with a verified crates.io
email and a short-lived token with permission to publish new crates.

The workflow uses OIDC. It can publish the core and create its tag and
GitHub release before it reaches a new crate. Expect the release job to
stop at the first unregistered name. Check which versions reached crates.io.
Once the core is indexed, use the merged release commit to publish the
missing web crates locally in dependency order with `cargo publish --locked -p NAME`.
Revoke the token, verify ownership, and configure Trusted Publishing for
each new crate. Rerun the original push job to finish any remaining packages.
Release-plz skips versions already on crates.io. A manual workflow dispatch
only runs the release PR job.

## How to configure GitHub and crates.io

1. In GitHub, allow Actions to create pull requests.
2. Allow only squash merging. Choose **Pull request title and commit details**
   and keep the title as the commit subject. The Semver job checks the title
   and release-plz reads commits on `main`.
3. Create the `release` environment and allow deployments from `main`.
   The release job needs write access to contents and ID tokens, and read
   access to pull requests.
4. As a crate owner, configure Trusted Publishing on each of the seven crates.
   Use repository `salasebas/saml-rs`, workflow filename `release-plz.yml`,
   and environment `release`. Keep `CARGO_REGISTRY_TOKEN` out of the workflow.

## How to publish by hand

Coordinate with the release job to avoid concurrent uploads. Run `scripts/check`
and the package check above at the release commit. Review the changelog.
For each missing version, run `cargo publish --locked -p NAME` in publication
order if the crate permits token authentication. Check for the core tag and
GitHub release before creating either manually. Release-plz skips the tag
and GitHub release if it finds the core version already on crates.io.
