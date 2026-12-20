# Test a web adapter in Chromium

Run from the checkout root with Rust, Node 24 or newer, pnpm, uv and
`xmlsec1` on PATH. The [Playwright suite](adapters.spec.ts) runs the
[Axum host](../../crates/saml-rs-axum/examples/contract.rs) against
PySAML2 7.5.4 in both roles. The keys and account choices are public.
Keep every listener on loopback. Chromium accepts the local TLS certificate
for this suite. Both peers still check SAML signatures.

```sh
cd examples/e2e
pnpm install --frozen-lockfile
pnpm exec playwright install --only-shell chromium
pnpm exec playwright test -c adapters.config.ts
pnpm exec playwright test -c adapters.config.ts -g 'local logout'
```

## Run Actix Web alongside Axum

Run `pnpm test:actix` from `examples/e2e`. The [Actix host](../../crates/saml-rs-actix-web/examples/actix_contract.rs)
uses the same nine cases. Run `pnpm test:actix -g "other Actix worker"`
to race one signed callback on two workers distinct from the login worker.
The test expects one 303, one 400, and one session.

`SAML_CONTRACT_OFFSET=20000` shifts all six ports below for Actix. The
default offset is zero. Each run writes to `test-results/adapters-<offset>`.
Use a distinct offset and a host that applies it to run another adapter.

## Run all four hosts

Run these commands in `examples/e2e` after setup. Each invocation starts and
stops its own servers. Run them in order because Axum and Warp share ports.

```sh
pnpm exec playwright test -c adapters.config.ts
pnpm test:actix
SAML_CONTRACT_OFFSET=25000 SAML_CONTRACT_HOST="cargo run --locked -p saml-rs-rocket --example rocket_contract --" pnpm exec playwright test -c adapters.config.ts
SAML_CONTRACT_HOST="cargo run --locked -p saml-rs-warp --example warp_contract --" pnpm exec playwright test -c adapters.config.ts
```

Expect nine cases per framework and one extra Actix worker race.
The [Rocket host](../../crates/saml-rs-rocket/README.md),
[Actix host](../../crates/saml-rs-actix-web/README.md) and
[Warp host](../../crates/saml-rs-warp/README.md) print SP events.
A successful login reports `Login Started` then `Acs Verified`.
A denied SAML response reports `Acs PeerRefused`. The host's `/local`
route bypasses the adapter. See the [event tests](../../crates/saml-rs-web/README.md#observe-sp-routes)
for local-only logout through the adapter.

## What passed with all four hosts

The SP published a POST assertion consumer service (ACS) and a Redirect
logout service. Both login directions used a signed HTTP-Redirect request
and an HTTP-POST response. These HTTP statuses belong to the test hosts.

| Case | HTTP result | Session effect |
| --- | --- | --- |
| Alice | ACS 303 to `/account?tab=profile`, then 200 | One session for Alice |
| External return path | Login 400 before redirect | No login starts |
| IdP refusal or unlinked NameID with Alice's mail | ACS 403 or 401 respectively | Zero sessions, account 401 |
| Missing SP cookies | ACS 403 | Zero sessions, account 401 |
| Local logout | POST 303, saved cookie goes from 200 to 401 | Zero local sessions, PySAML2 still knows Alice |
| Replay with original POST and cookies | ACS 400 | Zero sessions, account 401 |
| Federated logout | POST starts Redirect logout, SP shows Signed out | Both sides lose access |
| Adapter IdP accepts | PySAML2 ACS 303, then 200 | NameID and mail identify Alice |
| Adapter IdP denies | PySAML2 ACS 403 with RequestDenied | Protected page 401 |

To reproduce the failed control, temporarily replace `.remove(&id)` with
`.get(&id).cloned()` in the Axum host's `revoke`. Run the focused command
above. The saved cookie still gets 200 where the test expects 401. Restore
`.remove(&id)` and repeat. Clearing the browser cookie alone cannot pass.

For in-process checks, run `cargo test --locked -p saml-rs-axum --example session`
from the root. The [session tests](../../crates/saml-rs-axum/examples/session/tests.rs)
use `saml_rs_test::TestIdp` to control signed subjects, refusals, replay and
expiry. They exercise the session example separately from the browser host.

## Register another framework

Set `SAML_CONTRACT_HOST` to a trusted local command in
[the Playwright configuration](adapters.config.ts). For example, if you
have built a custom host, run this from `examples/e2e`.

```sh
SAML_CONTRACT_HOST=/absolute/path/to/custom-host pnpm exec playwright test -c adapters.config.ts
```

Playwright appends one role argument and pipes the peer's XML metadata
to standard input. Each process reads to EOF and serves in the foreground.
Use your framework's router, cookie handling and session store. The suite
imports no Rust types.

- `sp` listens on 127.0.0.1:14980. Publish the entity ID
  `http://localhost:14980/saml/metadata`. Mount `/saml/login?return_to=...`,
  `/saml/acs`, `/saml/logout` and `/saml/slo`. Trust the supplied
  [IdP](../axum-sp/pysaml2_idp.py). Link only `alice@example.com` by NameID.
  Set an `account` cookie. GET `/account` returns 401 or shows Alice and a
  Sign out button that posts to `/saml/logout`. POST `/local` revokes only
  the local session. GET `/sessions` returns the live count as decimal text.
- `idp` listens on 127.0.0.1:3101. The [TLS proxy](nextcloud-tls.ts)
  exposes it at `https://127.0.0.1:13101` and the [SP](../axum-idp/pysaml2_sp.py)
  at port 13100. Publish `/metadata` and accept signed requests at `/sso`.
  The test cookie `decision=allow` selects Alice. Return her email as both
  NameID and mail. For `decision=deny`, return signed RequestDenied.

Use one worker because the count covers the whole store. Playwright closes
each browser context and stops the servers and proxy on exit. In-memory
state disappears with the processes. A host with persistent storage should
create a disposable store per run and delete it on shutdown.
