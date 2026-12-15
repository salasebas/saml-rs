# How to publish a maintenance patch

Publish `saml-rs` and `opensaml` at the same version from `release/0.8.x`.
Only `saml-rs` gets a Git tag and a GitHub release.

## Prepare the patch

1. Check out `release/0.8.x` and confirm that it contains the intended fixes.
2. Run `release-plz update` against the last release on this branch.
   Use the default crypto provider for semver checks, as the release action does.
3. Check the version in `Cargo.toml` and `crates/opensaml/Cargo.toml`.
   Check that `opensaml` depends on the new version of `saml-rs`.
4. Review `Cargo.lock` and `CHANGELOG.md`. Run the tests for the changed code.
5. Commit the release files and push the branch.

## Publish the patch

The release workflow uses trusted publishing in the `release` environment.
Check the remote branch tip before starting the workflow. The workflow
publishes directly from that commit.

```bash
gh workflow run release-plz.yml --repo salasebas/saml-rs --ref release/0.8.x
```

Verify both versions on crates.io. Check that the GitHub release points
to the tag for the commit you published.
