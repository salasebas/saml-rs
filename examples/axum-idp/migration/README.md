# Check account links when you replace PySAML2 with Axum

Run this check locally with synthetic data. The signing keys are public.
Anyone can select Alice without a password.

Install the repository's Rust toolchain, Bash, Node.js 24 with npm,
[uv](https://docs.astral.sh/uv/), and the `xmlsec1` executable.
Leave ports 35100 and 35101 free. From the repository root, run

```sh
examples/axum-idp/check-migration
```

On Linux, add `--with-deps` if Chromium needs system packages.

## Preserve the account link

1. Record the persistent subject NameID for Alice and this SP. Copy its
   exact value to [Axum](../src/main.rs). Preserve the format and both
   qualifiers. This fixture sets them explicitly. Follow the
   [identifier migration guide](../../../site/src/content/docs/guides/identity-provider-sso.md#keep-persistent-identifiers-when-you-replace-shibboleth-idp)
   for other mappings.
2. Keep the issuer and NameQualifier at `http://127.0.0.1:35101/metadata`.
   Keep the SP entity ID and SPNameQualifier at `http://127.0.0.1:35100/metadata`.
   Both IdPs use the same test signing key and trust Django's metadata.
   Django trusts the certificate in Axum's metadata for both runs.
   If you rotate keys, update the SP's trusted certificates before the switch.
3. Keep the same Django database and mapping. Django looks up the username
   by NameID within this single issuer and SP. It copies `mail` to the email
   field and replaces group memberships from `groups`. The `reports` group
   grants access to `/reports`. Never link accounts by email.

Playwright routes the first signed Redirect request to a
[one-shot PySAML2 issuer](issue.py). Chromium posts its signed response to
Django. Each subsequent login starts a fresh browser session and reaches
the Axum server at the same SSO URL. Only the implementation changes.
Django requires both signatures and checks the issuer, audience, time
window, RelayState, and request ID. The comparison ignores generated IDs,
timestamps, XML serialization, and signature bytes.

## Read the differences

The first login must create account 1 with email `alice@example.com`,
groups `reports` and `staff`, and HTTP 200 from `/reports`. The first
Axum login must reuse that row and leave the account count at one.
Expect an empty difference for that login.

A passing run prints two deliberate differences. Each compares a fresh
Axum login with the original PySAML2 result.

```text
Removed group {"groups":{"before":["reports","staff"],"after":["staff"]},"reports":{"before":200,"after":403}}
Changed identifier {"username":{"before":"b527e1347f2a4c349f17d9b189a541b8","after":"cf50e449adb247ff88ca153c54d58871"},"account":{"before":1,"after":2},"accounts":{"before":1,"after":2}}
```

- If only `groups` and `reports` change, check the group release policy.
  Alice still owns account 1 but can no longer open the report.
- If `account` and `accounts` change, stop the migration. Check the imported
  NameID and its scope. The second account has the same email and access.
- If Django rejects the POST, check metadata, keys, clocks, and request
  correlation first. A rejected login gives no account comparison.
  Suspect a library defect only after you reproduce a mismatch with the
  same settings and verify what the issuer sent and the SP accepted.

## Clean up and plan CI

Playwright stops the servers. The command removes the temporary SQLite
file on exit, including test failures. To reclaim the Python environment,
delete `examples/e2e/.venv-migration`.

The browser check took 2.7 seconds on macOS with warm caches. Keep it
opt-in until you measure a cold build and Chromium installation on CI.
Run it before changing identity mappings. Add another IdP when you have
a distinct account mapping to test against this same Django application.
