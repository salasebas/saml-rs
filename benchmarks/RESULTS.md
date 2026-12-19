# Where login spends memory

For a user with 500 groups, saml-rs now allocates 1.54 MB less while
accepting an encrypted assertion. The service provider still allocates
597 kB more than Gamlastan. Across both roles the gap falls to 11 kB
because saml-rs spends less on issuance.

[Reproduce the run](README.md) · [All measurements and ranges](data/summary.csv)

## Changes since the previous saml-rs run

We compared the default build at `8ee222041` with the
[previous measurements](https://github.com/salasebas/saml-rs/blob/6d36ce54e0f0b8bb39a4eecc793607b5928ac6ca/benchmarks/data/summary.csv)
of `16c1e9db3` on the same shared Mac. Both runs used the same sampling
settings. Cumulative heap counts every byte allocated during a call,
including bytes freed before return. Peak measures the largest increase
in live heap on the counted thread. Neither measures retained sessions.

| Operation | Metric | Reduction |
| --- | --- | ---: |
| Accept encrypted assertion, 500 groups | Cumulative heap | 28.63% |
| Complete encrypted login, 500 groups | Cumulative heap | 15.05% |
| Accept encrypted assertion, no groups | Cumulative heap | 11.43% |
| Accept two signatures, 500 groups | Cumulative heap | 7.02% |
| SOAP logout | Cumulative heap | 1.75% |

Large encrypted acceptance saved 1,535,542 B and 1,183 allocations.
The complete login saved 1,535,060 B. Without groups the receiver saved
82,539 B. Large double signatures saved 95,722 B at the receiver with
no change in peak. SOAP logout saved 23,133 B and POST logout saved
22,461 B. These are separate operations. Do not add stages to a login.

### Regressions

Peak heap grew by 357 B when accepting either encrypted assertion and
by the same amount for a large encrypted login. Issuing encrypted
attributes added 2,598 B at peak. Issuing an encrypted NameID added
1,536 B at peak. Both issuance cases allocated fewer bytes overall.

Eight private RSA stages had higher default medians. For example,
qualified parsing rose by 1.19 µs, provider verification by 5.81 µs and
verification with keys by 9.88 µs. The last ranged from 67.61 to 88.09 µs.
Heap counts for those three stages were unchanged. The seven batches share one process, so
these timings alone cannot establish a code regression.

## Comparison with Gamlastan

Both Rust libraries ran on the current corpus. Each difference subtracts
Gamlastan from saml-rs before rounding. Positive values mean saml-rs
used more or took longer. Large cases have 500 groups.

| Operation and metric | saml-rs | Gamlastan | Difference |
| --- | ---: | ---: | ---: |
| RSA login, cumulative | 1,100,743 B | 1,079,711 B | +21,032 B |
| Large login, cumulative | 4,673,556 B | 5,063,795 B | -390,239 B |
| Large double signature login, cumulative | 7,898,712 B | 8,535,474 B | -636,762 B |
| Large encrypted login, cumulative | 8,663,506 B | 8,652,336 B | +11,170 B |
| Large encrypted receipt, cumulative | 3,826,978 B | 3,230,102 B | +596,876 B |
| RSA login, peak | 353,283 B | 355,803 B | -2,520 B |
| Large login, peak | 705,766 B | 961,753 B | -255,987 B |
| Large double signature login, peak | 840,252 B | 1,071,373 B | -231,121 B |
| Large encrypted login, peak | 1,419,160 B | 1,548,120 B | -128,960 B |
| Large encrypted receipt, peak | 1,245,647 B | 1,304,845 B | -59,198 B |
| Large encrypted login, time | 4,049 µs | 3,906 µs | +142 µs |
| Large encrypted receipt, time | 2,117 µs | 1,836 µs | +281 µs |
| Large encrypted login, allocations | 7,935 calls | 7,084 calls | +851 calls |
| Large encrypted receipt, allocations | 4,896 calls | 4,017 calls | +879 calls |

Large encrypted receipt ranged from 1.990 to 2.206 ms across three
passes, against 1.836 to 1.869 ms for Gamlastan. The previous saml-rs
range was 2.107 to 2.167 ms. The overlap gives little evidence of a
speedup. Each pass has 12 samples. Unrelated work on the host can move
the median.

## What to investigate first

1. **Encrypted receipt.** At 100 large responses per second, the extra
   596,876 B per call means about 60 MB/s of allocation traffic. Peak
   growth is 59,198 B lower. Profile the plaintext and wrapper buffers
   in [decryption](../src/crypto/enc/decrypt.rs). The
   [peer adapter](benches/sso/encryption.rs) inserts a typed assertion.
   saml-rs validates the resulting XML. The gap includes different work.
   Without groups it falls to 70,586 B.
2. **POST field ownership.** Preparing fields before the call shifts
   173,160 B out of large encrypted receipt and 131,324 B out of large
   double-signature receipt. The latter exceeds the 126,907 B gap with
   Gamlastan. Check whether the application already owns the fields.
   Moving the copy outside the timer saves nothing end to end.
   For ordinary RSA receipt the copy accounts for 6,200 B of a 20,619 B
   gap. At high login rates, profile the remaining parsing and session work.
3. **Logout and refusals.** SOAP logout allocates 131,715 B more and POST
   logout 73,955 B more. Prioritize these only for frequent logout.
   A bad signature costs 41,484 B more at the two SSO entry points.
   Malformed Base64 costs 267 B more. The old Gamlastan rows stopped
   earlier. The new comparison changes the adapter, not saml-rs performance.

For signing-heavy deployments, compare providers first. With reduced
features, large encrypted login took 2.611 ms on AWS-LC and 3.948 ms on
RustCrypto. Their ranges did not overlap. We did not measure variant heap.
The mimalloc and default timing ranges overlap for this login.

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

All 727 expected combinations returned timings. The default Rust run
covers 89 public and 80 private saml-rs cases plus 71 Gamlastan cases.
All 240 have heap data. RustCrypto and AWS-LC each cover 169 saml-rs
cases, mimalloc covers 89 public cases, Crewjam covers 40 and OpenSAML
covers 20. See [coverage checks and comparison limits](README.md#comparison-limits)
before comparing runtimes. Only saml-rs has process memory measurements.

Three [clean Axum SP release builds](data/build.csv) took 19.71 to
21.87 s. The median rose by 4.09 s to 21.87 s on the shared machine.
Each binary measured 10,661,504 B, down 31,344 B.
