# Store received artifacts separately

Previously, received artifacts could fill the login replay cache and block
all logins with HTTP 503. In Axum, eight slow artifact exchanges could also
block other logins.

The adapters now record received artifacts in a cache of their own. It holds
65,536 entries in one process. When it is full, further artifact logins get
HTTP 503 until an entry expires. Other logins continue.

A client without an account can still stop logins by artifact. By default an
entry stays for one hour, so about 18 forged artifacts per second keep the
cache full. When an adapter limits concurrent artifact exchanges, each
exchange holds a slot while the adapter waits for the peer. An IdP accepts an
artifact from any client. An SP accepts one only from a browser that started
a login. Limit the request rate on the artifact paths by client.

## Share the artifact cache between replicas

You must act if several processes serve the same SP or IdP and you accept
HTTP-Artifact. The cache that you pass to `stores`, `with_stores`,
`with_replay_cache` or `Idp::new_with_request_artifacts` no longer covers
artifacts. Until you supply a shared artifact cache, each process only
refuses the artifacts that it received itself. The issuer still releases each
message once.

In Axum, add a shared cache to each role that receives artifacts.

```rust,ignore
// Before
let app = builder.artifact(resolver).stores(pending, logins)?;
let idp = Idp::new_with_request_artifacts(url, config, sp, idp_logins, resolver)?;

// After
let app = builder
	.artifact(resolver)
	.artifact_replay_cache(artifacts)
	.stores(pending, logins)?;
let idp = Idp::new_with_request_artifacts(url, config, sp, idp_logins, resolver)?
	.with_artifact_replay_cache(idp_artifacts);
```

In Actix Web, Rocket and Warp, add the cache to the artifact settings.

```rust,ignore
// Before
let sp = SpArtifacts::default().resolve_responses(ask_idp);
let idp = IdpArtifacts::default().resolve_requests(ask_sp);

// After
let sp = SpArtifacts::default().resolve_responses(ask_idp).replay_cache(artifacts);
let idp = IdpArtifacts::default().resolve_requests(ask_sp).replay_cache(idp_artifacts);
```

Give the artifact cache its own capacity. `RedisStore` sets no limit on
replay keys, so a second namespace in the same Redis instance still shares
its memory. Use an instance with its own memory limit.

For an SP, `diagnostics(Deployment::Replicated, ..)` reports
`DiagnosticField::ArtifactReplayStore` while the cache serves one process.

## Check the other limits

- `concurrency(n)` now admits `n` artifact callbacks in addition to `n` other
  operations. The Axum `Idp` admits eight of each. Size your blocking thread
  pool and SOAP connections for the sum.
- `SpArtifacts::issue_requests` now holds up to 16,384 outstanding requests.
  When it is full, starting a login by artifact returns HTTP 503. For another
  limit, pass `IssuedArtifacts::expire_after(lifetime).with_max_entries(n).into()`
  to `SpArtifacts::with_request_store`.
- Actix Web, Rocket and Warp now answer HTTP 503 instead of 400 or 500 when an
  SP cannot store a request artifact at the start of a login.
- The IdP keeps the ID of a request received by artifact for 901 seconds
  instead of one hour. This covers the five-minute age limit and five minutes
  of clock skew in each direction. The extra second keeps the ID through the
  last second in which the IdP can accept the request.

## Update direct use of the core or `saml-web`

If you call `resolve_artifact`, `resolve_artifact_with_signed_request` or
`resolve_request_artifact` yourself, pass a replay cache that shares no
capacity with the one for logins. These functions behave as before.

If you build an adapter with `saml-web`, pass a cache from
`MountedSp::artifact_replay` to `LoginInput::inbound`.

```rust,ignore
// Before
input.inbound(&sp, &idp, &artifacts, replay.cache().as_mut())?;

// After
input.inbound(&sp, &idp, &artifacts, artifact_replay.cache().as_mut())?;
```

Call `LoginInput::admit` instead of
`Execution::try_acquire` for a login callback. `idp_login` takes the artifact
cache from `IdpArtifacts`.
