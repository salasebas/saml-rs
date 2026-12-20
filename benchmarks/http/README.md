# HTTP adapter benchmarks

Run from the checkout root on macOS or Linux with Python 3.13+, Rust,
`ps`, and a free loopback port 14980. The Redis case also needs
`redis-server` 7+ and `redis-cli`. Stop other builds and profilers first.

```sh
python3 benchmarks/http/run.py
python3 benchmarks/http/run.py --adapter actix-web --scenario redis --concurrency 8
```

The runner builds both release binaries before starting Axum, Actix Web,
Rocket and Warp in order. Each combination of scenario, concurrency
and instrumentation gets a fresh server. The runner stops its children
and removes the private Redis socket and data directory before continuing.
Results go to `target/http.json`. Use `--output` to choose another path.

## Workload

The [browser contracts](../../examples/e2e/adapters.md) use the same test
keys and Alice account. A separate Rust IdP verifies signed Redirect
requests and signs fresh responses between batches. Python drives one
or eight HTTP/1.1 connections in a closed loop against three async workers.
The frameworks can also use blocking threads.

- `memory` and `redis` run login, POST ACS, account access, logout,
  Redirect SLO completion and a second account request with the saved
  cookie. Each batch must end with zero sessions. Redis replaces pending
  and replay storage on one SP via a Unix socket. Sessions stay local.
- `tenants` alternates login starts across two in-memory tenants. The IdP
  verifies each request against the expected SP. The 272 attempts stay
  pending until expiry or shutdown. This case omits ACS and logout.

Each phase has 16 warmups and two batches of 128 requests. The first
unexpected status, redirect, cookie, identity, logout result or transport
error aborts the run. Completed samples have zero errors. The host session
handlers and [storage defaults](../../crates/saml-rs-web/README.md#storage-coverage)
differ. All batches fit below capacity and finish before expiry.

## Read the samples

- Latency covers the client request through the complete response.
  p95 and p99 use nearest ranks in microseconds. p99 is the second slowest
  request per batch. Successful operations per second include client
  scheduling and response checks. Short requests can be client limited.
  CPU milliseconds cover the server process lifetime including startup
  and warmup, excluding Redis and the generator.
- The separate memory run counts Rust global allocator calls and requested
  bytes across server threads. Reallocations count the full new size.
  Each phase records bytes and calls per operation, peak live bytes,
  end live bytes and the change in live bytes. Native allocations outside
  the global allocator and allocator overhead are absent.
- RSS covers the whole server. The runner reads the lifetime peak with
  `wait4` and samples RSS with `ps` after warmup and 100 ms after closing
  clients. Replay records can outlive sessions. Allocators can retain pages.
  These samples cannot establish a leak. Redis reports its own memory
  separately. Phase connection counts subtract the diagnostic connection.
  The runner checks one Redis `EVAL` per login even when the server reuses a
  connection.

## Login starts with eight clients

[Samples and environment](baseline.json) cover all 24 combinations.
These rows use in-memory storage. Each value averages two batches except
peak heap, which shows the highest live heap across server threads during
login. The [core results](../README.md#repeat-the-measurements) give the
revision, lockfile and commands.

| Host | KiB/login | Peak KiB | p95 µs | Allocations/login | Logins/s |
| --- | ---: | ---: | ---: | ---: | ---: |
| Axum | 582.3 | 1,039.8 | 2,157 | 1,705 | 4,290 |
| Actix Web | 574.0 | 1,144.8 | 2,018 | 1,694 | 5,074 |
| Rocket | 603.6 | 1,161.2 | 2,063 | 1,762 | 4,832 |
| Warp | 582.1 | 956.3 | 2,170 | 1,700 | 4,288 |

All four adapters reused Redis connections after warmup. No measured
batch opened another application connection at either concurrency.
