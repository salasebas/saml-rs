# Legacy documentation URLs

Cloudflare Pages serves `samlrs.pages.dev`. The existing project runs
`npx --yes pnpm@11.6.0 --dir site install --frozen-lockfile` and
`npx --yes pnpm@11.6.0 --dir site build` from the repository root.
The package has no dependencies. It copies [redirects](_redirects) and
the error page into `site/dist` for that deployment.

Stable links point to the final 0.9.0 documentation snapshot. Next links
point to the guides, migrations, and conformance records on `main`.
[Pages redirects](https://developers.cloudflare.com/pages/configuration/redirects/)
match paths only. Old fragments can land at the top of a file when headings
changed or GitHub uses a different ID. Search indexes and generated feeds
are retired.
