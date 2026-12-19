# Where login spends memory

Start with encrypted assertions for users in many groups. At 100 logins
per second with 500 groups, saml-rs allocates about 155 MB more per second
than Gamlastan across both roles. Its peak heap growth per login is lower.
An application that only accepts responses sees a larger gap in allocation
traffic, about 213 MB/s at that rate. These are workload examples, not
measured throughput or RAM requirements.

[Reproduce the run](README.md) · [All measurements and ranges](data/summary.csv)

## Complete login

Each row compares the same operation at `16c1e9db3`. The last column
subtracts Gamlastan from saml-rs. Positive numbers mean saml-rs used more.
We round differences after subtraction. The comparison is between peers.
Earlier revisions are in Git history.

Cumulative bytes count everything allocated during the operation, including
memory freed and reused. Peak bytes measure the largest simultaneous
increase in live heap on the counted thread. One allocation can hold a
few bytes or a whole message.

| Scenario and metric per login | saml-rs | Gamlastan | Difference |
| --- | ---: | ---: | ---: |
| RSA, cumulative B | 1,101,552 | 1,079,714 | +21,838 |
| 500 groups, cumulative B | 4,675,033 | 5,063,310 | -388,277 |
| 500 groups, two signatures, cumulative B | 7,995,359 | 8,535,965 | -540,606 |
| 500 groups, encrypted, cumulative B | 10,198,566 | 8,652,336 | +1,546,230 |
| RSA, peak B | 353,283 | 355,803 | -2,520 |
| 500 groups, peak B | 705,766 | 961,753 | -255,987 |
| 500 groups, two signatures, peak B | 840,252 | 1,071,373 | -231,121 |
| 500 groups, encrypted, peak B | 1,418,803 | 1,548,120 | -129,317 |
| RSA, ms | 1.1467 | 1.1433 | +0.0034 |
| 500 groups, ms | 2.147 | 2.231 | -0.084 |
| 500 groups, two signatures, ms | 4.046 | 4.333 | -0.287 |
| 500 groups, encrypted, ms | 4.060 | 3.889 | +0.172 |
| 500 groups, encrypted, allocations | 9,116 | 7,084 | +2,032 |

The RSA timing ranges overlap across peers, as do the ranges for
large double signatures. Encrypted logins with 500 groups took 3.990 to
4.423 ms against 3.773 to 3.890 ms. Treat small gaps as leads. Each pass
has only 12 samples and the host also ran unrelated work.

## What to investigate first

1. **Encrypted responses.** At the service provider, `finish/encrypted-groups-500`
   costs 2,132,418 extra bytes and about 218 µs per call. Peak growth is
   59,555 bytes lower. Without groups the byte gap falls to 152,613.
   The complete encrypted login without groups costs 158,053 extra bytes
   with overlapping times. Issuing a large encrypted response already
   saves 487,083 bytes and 42,358 peak bytes. Focus on receipt.
   [saml-rs](../src/crypto/enc/decrypt.rs) checks the bounded document,
   reads it for the provider, canonicalizes the wrapper and splices in
   plaintext. It [validates the new document](../src/encrypted_elements.rs).
   The [Gamlastan adapter](benches/sso/encryption.rs) inserts a typed
   assertion into the verified response. Profile wrapper and plaintext
   buffers separately before changing ownership. Reuse across different
   XML would risk namespace, signature and resource checks. A second
   decryption path would carry high maintenance cost.
2. **Large double signatures at the service provider.**
   `finish/two-signatures-groups-500` uses 222,629 extra bytes and peaks
   51,533 bytes higher despite 308 fewer allocations. Timing ranges
   overlap. First isolate the [POST field copy](benches/sso/login.rs)
   with prepared owned inputs, then trace live verification buffers.
   This is a low-cost experiment. A separate verifier is hard to justify.
   Issuance already saves 664,778 bytes and the complete login uses less
   memory. For one signature, `finish/groups-500` spends 26,328 extra bytes
   but saves 69,317 peak bytes and about 38 µs.
3. **Frequent small responses.** RSA acceptance costs 21,483 extra bytes
   and 9,955 more at peak. At 1,000 accepts/s that is 21.5 MB/s of extra
   allocation traffic. P-256, captured POSTs and replay refusal show similar
   gaps. Two signatures cost 30,237 extra bytes on acceptance. Check field
   ownership and the lifetime of the bounded tree alongside provider data.
   Keep the session independent of the input. For small issuance, RSA,
   P-256 and double signatures cost about 22 to 61 kB extra with lower
   peaks. Measure the attribute clone and POST construction before adding
   a borrowed API. The encrypted case costs 31,909 extra bytes at issuance.
4. **Logout and invalid traffic.** SOAP and POST logout cost 154,848 and
   96,416 extra bytes, with peaks up by 7,730 and 3,066 bytes. Redirect
   uses less heap. Trace repeated envelope reads only for logout-heavy
   deployments. Corrupt signatures cost 46,320 extra bytes per refusal.
   saml-rs enters SSO while Gamlastan stops at verification. Match those
   boundaries before profiling high rejection rates. Preserve rejection
   order and replay checks. Separate fast paths would duplicate policy.

## Where to stop

- For 1,000 entities, saml-rs spends about 99 µs more on import but saves
  4.27 MB allocated and 4.35 MB at peak. It builds an index and uses
  15,668 fewer bytes per lookup. Keep the index. Small metadata imports
  and signature verification cost 5 to 11 kB extra. Reuse live MDQ entries
  where applicable. The cached lookup allocates nothing.
- Signed POST receipt and both Redirect receipt cases already save heap.
  Unsigned Redirect construction takes about 4 µs longer. Signed POST
  construction costs 14,536 extra bytes with a lower peak. Avoid another
  binding implementation for these gaps. Attribute query completion costs
  12,197 extra bytes and includes condition checks absent from the peer.
- Pair insertion costs 699 extra bytes. The comparison cannot isolate
  atomicity from other implementation differences. Duplicate and
  malformed Base64 differences are under 300 bytes. Keep those checks.
  Key loading and isolated RSA signing match in bytes. Detached verification
  spends 15,394 extra bytes with different credential and policy work.
  Isolated decryption spends 76,661 extra bytes on a different OAEP setup.
  Neither component prices a full login.
- If signing dominates, test the provider before rewriting XML paths.
  With reduced features, encrypted login with 500 groups took 2.661 ms
  on AWS-LC against 3.884 ms on RustCrypto. Their ranges did not overlap.
  Check deployment and algorithm requirements first. The suite measures
  no heap for these variants. The mimalloc and default time ranges overlap
  for this case.

## Process memory and concurrency

Across [three runs](data/rss.csv), the saml-rs process holding 128 RSA
sessions used 9.72 to 9.81 MiB with one worker and 10.36 to 10.56 MiB
with four. With 500 groups the ranges were 36.50 to 37.77 MiB and 40.47
to 41.91 MiB. Four workers accepted 7,952 to 8,846 large POST responses
per second at the service provider against 2,256 to 2,548 with one.
Request creation and response issuance finished before timing started.
All 5,376 measured attempts across the seven workloads succeeded.

RSS counts resident process pages. Each workload starts a new process.
Warm includes prepared inputs and four warmups per worker. Held includes
the completed sessions. Released drops them. The last reading drops the
cache or resolver. Metadata refresh and replay hold no sessions. Replay
keeps the cache through 1,024 measured logins without expiry.

RSS stayed level to the precision shown after session release. Workers,
buffers and allocator pages can remain resident. These readings cannot
price retained sessions or prove a leak. Samples include warm and held
with 1 ms sleeps between reads under load. Short spikes can escape detection.

## Coverage and build cost

All 689 expected operation, library and build combinations returned
timings. The default Rust run covers 80 public and 80 private saml-rs
cases plus 69 Gamlastan cases. All 229 have heap data. RustCrypto and
AWS-LC each cover 160 saml-rs cases, mimalloc covers 80 public cases,
Crewjam covers 40 and OpenSAML covers 20. The [coverage checks](README.md#check-coverage)
found no missing IDs. Maven was outside the runner's PATH. We ran just
the OpenSAML step with Maven on PATH against the same corpus after RSS.

Three [clean release builds](data/build.csv) of the default Axum service
provider took 17.75 to 17.79 seconds, with a median of 17.78 seconds.
Each executable was 10,692,848 bytes. These measurements include compiling
the application and its dependencies with local package sources.
