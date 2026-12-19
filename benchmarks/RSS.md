# Resident memory under load

With 128 sessions held, the saml-rs benchmark process used **10–11 MiB**
for RSA logins and **38–42 MiB** with 500 group values per user. Immediately
after dropping every session, the same amount was still resident to the
precision shown. Allow room for the whole process, including prepared inputs.
These numbers cannot tell you how many bytes one session owns.

## Memory by workload

RSS is the amount of process memory resident in RAM. One MiB is 1,048,576
bytes. Lower peaks leave more headroom for the same work. Each row ran in
a fresh process. All memory columns use MiB.

| Workload | Workers | Requests | Failures | Idle | Warm | Held | Sampled peak | Released | Cache dropped |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| RSA | 1 | 128 | 0 | 2.16 | 9.58 | 10.33 | 10.33 | 10.33 | 10.34 |
| RSA, 500 groups | 1 | 128 | 0 | 2.16 | 26.88 | 38.11 | 38.11 | 38.11 | 38.12 |
| RSA | 4 | 128 | 0 | 2.16 | 10.27 | 11.00 | 11.00 | 11.00 | 11.02 |
| RSA, 500 groups | 4 | 128 | 0 | 2.16 | 30.39 | 41.59 | 41.59 | 41.59 | 41.61 |
| Encrypted assertion | 1 | 128 | 0 | 2.16 | 10.47 | 11.17 | 11.17 | 11.17 | 11.19 |
| Signed metadata refresh | 1 | 128 | 0 | 2.16 | 6.69 | 7.08 | 7.08 | 7.08 | 7.12 |
| Replay cache | 1 | 1024 | 0 | 2.16 | 15.56 | 16.39 | 16.39 | 16.39 | 16.41 |

Idle precedes setup. Warm includes the full input batch and four extra
operations per worker. Held captures all successful sessions together.
Released follows their destruction with the replay cache still live.
The last column follows destruction of the cache. Workers, input data and
result buffers remain in the process. The last two workloads hold no
sessions at either checkpoint.

- The service provider (SP) accepts independent signed POST responses.
  Each worker copies the prepared fields, finishes login and checks the
  shared in-memory replay cache. The encrypted case also decrypts the
  assertion. Request creation and response issuance run before warm-up.
- Metadata refresh verifies the same signed identity provider document
  against a pinned certificate and replaces one cached descriptor in the
  metadata query (MDQ) resolver each time. The last step drops the resolver.
- The replay workload drops each RSA session immediately. The cache spans
  1,028 logins including warm-up. The fixed clock prevents expiry. RSS grew
  0.83 MiB from warm to held. That includes other allocations and page
  activity, so it cannot price individual cache entries or predict steady
  state with expiry.

Dropping objects ends their lifetimes. The allocator can keep freed pages
for reuse. RSS also includes code, stacks and shared pages. It can rise
slightly while running destructors. These readings neither prove nor rule
out leaks. The historical [heap counts](MEMORY.md) and [timings](RESULTS.md)
for `622da310e` cover different measurements. Cumulative allocated bytes
count repeated uses of memory. Peak net heap growth on one thread cannot
measure process residency. This is a new baseline without a comparable
prior RSS run, so it establishes no regression or improvement.

## Throughput and latency

Higher successful operations per second means more work completed in the
same wall time. Lower latency means less time per call. The p95 column gives
the time at or below which 95% of attempts finished, rounded up to a whole
request. The same rule applies to p50 (median) and p99. With 128 attempts,
p99 is the second slowest call. Times exclude network and external storage.

| Workload | Workers | Successes/s | p50 ms | p95 ms | p99 ms |
|---|---:|---:|---:|---:|---:|
| RSA | 1 | 9509 | 0.088 | 0.190 | 0.273 |
| RSA, 500 groups | 1 | 1610 | 0.604 | 0.858 | 0.908 |
| RSA | 4 | 21994 | 0.122 | 0.274 | 0.586 |
| RSA, 500 groups | 4 | 7206 | 0.509 | 0.653 | 0.698 |
| Encrypted assertion | 1 | 783 | 1.237 | 1.583 | 1.739 |
| Signed metadata refresh | 1 | 19259 | 0.050 | 0.059 | 0.091 |
| Replay cache | 1 | 12484 | 0.068 | 0.112 | 0.216 |

Four RSA workers completed more requests per second while p99 rose from
0.273 to 0.586 ms. The apparent speedup above 4× with 500 groups prompted
one repeat of that four-worker case. With 128 successes and zero failures,
idle was 2.16 MiB, warm 30.33, held, peak and released 42.17, and cache
dropped 42.19. Throughput fell 4.8% to 6860/s and p50/p95/p99 were
0.547/0.789/0.846 ms. Peak varied by 0.58 MiB. These short runs are
sensitive to scheduling. Other rows ran once. There is no estimate of
run-to-run variation for them.

## Reproduce

Run from the repository root with the benchmark code in this change.
The measured library was `origin/main` at
`02ada40014aa440e9075483e16806c02b92ef949`. The host was an Apple M5 Pro
with 48 GiB RAM, arm64 macOS 26.7.3, Rust 1.99.1, the system allocator
and the optimized default benchmark build (Bergshamra and serde).

```sh
cd benchmarks
RUSTC_WRAPPER= SAML_BENCH_RSS=all cargo bench --locked --bench sso
RUSTC_WRAPPER= SAML_BENCH_RSS=groups-500-4 cargo bench --locked --bench sso
```

Use the first command for the seven rows and the second for the selective
repeat. Other selectors are `rsa-1`, `groups-500-1`, `rsa-4`, `encrypted-1`,
`mdq-1` and `replay-1`. Omit the variable to run Criterion as usual.

Workers start together and each processes an equal share sequentially.
Throughput runs from barrier release through the last worker's loop.
The coordinator samples RSS with a 1 ms sleep between reads and includes
warm and held in the maximum. Scheduling and read time can lengthen gaps.
Brief peaks and setup spikes can go unseen.

macOS reports `proc_taskinfo.pti_resident_size` in bytes. Linux reports
approximate `VmRSS` in KiB via `/proc/self/status` and was untested here.
Compare counts and failures across systems. For memory and speed comparisons,
match the OS, hardware, allocator, build, workload, worker count and sampling
interval. Page accounting and allocator policies differ across platforms.
