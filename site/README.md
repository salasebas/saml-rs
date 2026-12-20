# saml-rs docs site

The public guides at [samlrs.pages.dev](https://samlrs.pages.dev), built with [Starlight](https://starlight.astro.build).

```bash
pnpm install
pnpm dev      # Stable at http://localhost:4321/
pnpm dev:next # Next at http://localhost:4321/next/
pnpm build    # builds both versions and checks their routes and links
pnpm preview  # serves both versions from dist/
```

Keep integration steps and application decisions in the guides. Link to rustdoc for API details, the root README or runnable examples for complete handlers, and the generated conformance pages for support matrices. When a source changes, check the guide's links and update only the steps that changed.

In a `rust` code block of a guide, a line that starts with `# ` is setup that `cargo test --doc -p markdown-doctests` compiles and the site hides. Name the file of a block in a first line such as `// sp.rs`, because rustdoc rejects the `title="sp.rs"` attribute. [Contributing](../CONTRIBUTING.md#how-to-keep-the-rust-code-blocks-compiling) has the command.

Stable uses the existing public URLs. Edit `versions/stable/docs/` to correct a guide for the published crate. The first copy came from the `v0.8.0` tag. Edit `src/content/docs/` for API changes on `main`, which appear under `/next/`.

The site generates conformance pages from `versions/stable/conformance/` for Stable and `../docs/conformance/` for Next. Edit the records in those directories. A `README.md` in the records directory supplies that version's conformance index. Each version keeps its record titles in `conformance.mjs` and its navigation in `sidebar.mjs` under `versions/`. The Next build fails when a `Code:` line in a record lists anything other than existing files under the repository's `src/`, each in backticks.

## Deploy to Cloudflare Pages

The `samlrs` Pages project builds Stable and Next from `main` when files under
`site/`, `docs/conformance/`, or `src/` change. Each version has its own search
index, sitemap, and `llms.txt`. Pull requests run the same build in GitHub Actions.

Pages runs the following command from the repository root with `NODE_VERSION=24`
and `SKIP_DEPENDENCY_INSTALL=true`. It publishes `site/dist`.

```sh
npx --yes pnpm@11.6.0 --dir site install --frozen-lockfile && npx --yes pnpm@11.6.0 --dir site build
```

## Promote a crate release to Stable

1. Confirm that the release is available on [crates.io](https://crates.io/crates/saml-rs). Use the matching release tag as the source for the next steps.
2. Copy the tag's `site/src/content/docs/` into `site/versions/stable/docs/` and its `docs/conformance/` into `site/versions/stable/conformance/`. Use the tag's `site/versions/next/` for the sidebar and conformance page titles. If the promoted records contain a `README.md`, remove any tracked `site/versions/stable/docs/reference/conformance.md` so the build can generate the index. Remove files from the old release that the new release no longer documents. Carry forward Stable corrections that still apply.
3. Set `stableVersion` in `site/src/docs-version.mjs`. In the Stable home page, import `FeatureGrid` from `../../../src/components/FeatureGrid.astro`. Replace installs from `main` with crates.io commands throughout the Stable copy. Keep the feature flags supported by the published crate. Point repository links at the release tag and API links at versioned docs.rs. Check that linked README sections apply to the release. Update the migration links and retain redirects for any public routes the release moved.
4. Update `site/scripts/check-docs.mjs` to check the published API and the current Next migration link. Run `pnpm build` from `site/` and open a PR. Cloudflare Pages deploys the promoted docs when the PR merges.
