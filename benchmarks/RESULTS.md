# Encrypted login costs

With 500 groups the SP allocated 117,376 fewer bytes per encrypted
response. At 100 responses per second that saves 11.7 MB/s of allocation
traffic. Peak heap stayed at 1,245,647 B.

[Reproduce the measurements](README.md) · [Before](data/before.csv) · [All results and ranges](data/summary.csv)

## Changes in saml-rs

The bounded reader validates the whole decrypted wrapper but keeps only
the root and its children. Uppsala still checks the wrapper and counts
work inside the plaintext. Its 128-level depth check and error order
matter. The rebuilt response gets a separate validation pass.

These reductions compare default builds at `3b0b88ac9` and `d3720a44f`.
The table excludes controls and timing changes. Large means 500 groups.
Cumulative heap counts all allocations, including those freed during the
call. Peak is the maximum increase in live heap on the measured thread.

| Case | Metric | Reduction |
| --- | --- | ---: |
| Large receipt | Cumulative bytes | 3.07% |
| Large receipt | Allocations | 0.41% |
| Large prepared receipt | Cumulative bytes | 3.21% |
| Large prepared receipt | Allocations | 0.41% |
| Large login | Cumulative bytes | 1.36% |
| Large login | Allocations | 0.25% |
| Receipt | Cumulative bytes | 0.49% |
| Receipt | Allocations | 0.51% |
| Prepared receipt | Cumulative bytes | 0.58% |
| Prepared receipt | Allocations | 0.60% |
| Login | Cumulative bytes | 0.15% |
| Login | Allocations | 0.21% |

Large login saved 117,431 B. Receipt without groups saved 3,136 B.
Preparing the large POST shifts 173,160 B outside receipt. Do not add
these savings across stages. Random inputs and allocator variation move
small differences. Large plain login grew by 442 B and two allocations.
Peak grew by 1 B for both small logins in saml-rs.

Large encrypted login rose from 4.585 to 4.646 ms. The three pass
medians ranged from 4.158 to 6.188 ms before and 4.185 to 4.695 ms
after. Large receipt ranged from 2.244 to 2.758 ms before and 2.218 to
2.741 ms after. Plain controls also shifted on the shared host.
The measurements do not establish a speed change.

## Comparison with Gamlastan

The SP allocated 479,500 B more than Gamlastan for large encrypted
receipt but peaked 59,198 B lower. Across both roles saml-rs allocated
106,245 B less. Gamlastan [inserts a typed assertion](benches/sso/encryption.rs)
and borrows POST inputs. saml-rs copies fields and validates rebuilt XML.
Only saml-rs measures prepared receipt. Rates are reciprocals of median
times, not concurrent throughput.

| Encrypted case | Metric | Unit | saml-rs before | saml-rs optimized | Gamlastan |
| --- | --- | --- | ---: | ---: | ---: |
| Large receipt | Cumulative | B/op | 3,826,978 | 3,709,602 | 3,230,102 |
| Large receipt | Peak | B/op | 1,245,647 | 1,245,647 | 1,304,845 |
| Large receipt | Time | µs/op | 2,407 | 2,397 | 1,947 |
| Large receipt | Rate | ops/s | 415 | 417 | 514 |
| Large receipt | Allocations | calls/op | 4,896 | 4,876 | 4,017 |
| Large prepared receipt | Cumulative | B/op | 3,653,818 | 3,536,442 | N/A |
| Large prepared receipt | Peak | B/op | 1,072,487 | 1,072,487 | N/A |
| Large prepared receipt | Time | µs/op | 2,436 | 2,271 | N/A |
| Large prepared receipt | Rate | ops/s | 411 | 440 | N/A |
| Large prepared receipt | Allocations | calls/op | 4,893 | 4,873 | N/A |
| Large login | Cumulative | B/op | 8,663,049 | 8,545,618 | 8,651,863 |
| Large login | Peak | B/op | 1,419,160 | 1,419,160 | 1,548,120 |
| Large login | Time | µs/op | 4,585 | 4,646 | 4,139 |
| Large login | Rate | ops/s | 218 | 215 | 242 |
| Large login | Allocations | calls/op | 7,933 | 7,913 | 7,082 |
| Receipt | Cumulative | B/op | 639,410 | 636,274 | 568,824 |
| Receipt | Peak | B/op | 64,194 | 64,194 | 62,362 |
| Receipt | Time | µs/op | 1,257 | 1,132 | 1,098 |
| Receipt | Rate | ops/s | 796 | 884 | 911 |
| Receipt | Allocations | calls/op | 2,344 | 2,332 | 1,990 |
| Prepared receipt | Cumulative | B/op | 629,514 | 625,866 | N/A |
| Prepared receipt | Peak | B/op | 53,786 | 53,786 | N/A |
| Prepared receipt | Time | µs/op | 1,457 | 1,135 | N/A |
| Prepared receipt | Rate | ops/s | 686 | 881 | N/A |
| Prepared receipt | Allocations | calls/op | 2,343 | 2,329 | N/A |
| Login | Cumulative | B/op | 1,782,772 | 1,780,182 | 1,708,283 |
| Login | Peak | B/op | 353,283 | 353,284 | 355,803 |
| Login | Time | µs/op | 2,572 | 2,548 | 2,245 |
| Login | Rate | ops/s | 389 | 392 | 445 |
| Login | Allocations | calls/op | 4,858 | 4,848 | 4,051 |

## Other measurements

The [earlier run](README.md#earlier-full-run) supplies the remaining rows,
including all provider, process memory and build results below.

For signing-heavy deployments, compare providers first. With reduced
features, large encrypted login took 2.611 ms on AWS-LC and 3.948 ms on
RustCrypto. Their ranges did not overlap. We did not measure variant heap.


## Process memory and concurrency

All 5,376 attempts in [three runs](data/rss.csv) succeeded. With 128
sessions held, one worker used 9.72 to 9.81 MiB for RSA and 36.56 to
36.75 MiB for 500 groups. Four workers used 10.47 to 10.89 MiB and
40.44 to 41.38 MiB respectively. Four workers accepted 8,290 to 9,457
large responses per second against 2,485 to 2,511 with one. The sampled
peak matched held RSS for these workloads. Dropping the sessions left
RSS unchanged at the precision shown.

RSS counts resident process pages. Each workload starts a new process.
Warm includes prepared inputs and four warmups per worker. Held includes
the completed sessions. Released drops them. The last reading drops the
cache or resolver. Metadata refresh and replay hold no sessions. Replay
keeps the cache through 1,024 measured logins without expiry.

Workers, buffers and allocator pages can remain resident after release.
RSS cannot isolate session retention or prove a leak. Sampling at 1 ms
intervals under load can miss short peaks.

## Coverage and build cost

All 727 expected combinations returned timings. The default Rust data
covers 89 public and 80 private saml-rs cases plus 71 Gamlastan cases.
All 240 have heap data. RustCrypto and AWS-LC each cover 169 saml-rs
cases, mimalloc covers 89 public cases, Crewjam covers 40 and OpenSAML
covers 20. See [coverage checks and comparison limits](README.md#comparison-limits)
before comparing runtimes. Only saml-rs has process memory measurements.

Three [clean Axum SP release builds](data/build.csv) took 19.71 to
21.87 s. The median rose by 4.09 s to 21.87 s on the shared machine.
Each binary measured 10,661,504 B, down 31,344 B.
