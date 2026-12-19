# XML signature verification

On the same 500-group RSA response, `verify/groups-500` went from
**398.74 to 337.29 µs** per call, including parsing. Throughput went
from 2,508 to 2,965 operations/s (+18.2%). Opt used **343 allocations**
instead of 1,468 (−76.6%), 687,558 cumulative bytes (−14.5%) and
475,424 peak bytes (−17.4%). Opt took less time in all four rounds.
The paired time changes ranged from −18.2% to −11.9%.

Gamlastan took 368.88 µs and made 1,798 allocations on those bytes.
Opt's time differed by −8.6%, throughput by +9.4% and peak heap
by −13.6%. The [adapters do different work](#comparison-limits).
The before/after comparison within saml-rs isolates this change.

The largest reduction in allocations comes from avoiding a second full
search for signatures when there is exactly one. Reusing a pinned public
key also helps with short messages. The first verification keeps about
4 KiB per RSA key while its certificate remains in use. Callers keep
using the same configuration and public APIs.

[Profile](#where-the-time-went) · [Alternatives](#which-work-can-the-caller-avoid) ·
[Regressions](#regressions-and-tradeoffs) · [All cases](#per-operation-results)

## Repeated operations

These preliminary results cover four complete rounds. Time differences
are in µs. The final two columns show the percentage change in throughput
for Opt relative to each comparison build.

| Operation | Base µs | Opt µs | Gamlastan µs | Δ µs vs. base | Δ µs vs. G | Op/s Δ vs. base | Op/s Δ vs. G |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `verify/rsa` | 79.93 | 57.45 | 51.29 | −22.47 | +6.16 | +39.1% | −10.7% |
| `verify/groups-100` | 145.50 | 113.91 | 112.80 | −31.59 | +1.11 | +27.7% | −1.0% |
| `verify/groups-500` | 398.74 | 337.29 | 368.88 | −61.45 | −31.59 | +18.2% | +9.4% |
| `verify/groups-500-block` | 397.94 | 338.41 | 354.47 | −59.53 | −16.05 | +17.6% | +4.7% |
| `verify/groups-500-gaps` | 634.65 | 576.08 | 381.31 | −58.56 | +194.77 | +10.2% | −33.8% |
| `verify/signatures-1` | 79.03 | 55.64 | 50.32 | −23.39 | +5.32 | +42.0% | −9.6% |
| `verify/signatures-2` | 127.35 | 103.38 | 98.03 | −23.97 | +5.35 | +23.2% | −5.2% |
| `verify/two-signatures` | 130.92 | 107.38 | 99.38 | −23.54 | +7.99 | +21.9% | −7.4% |
| `finish/groups-500` | 457.32 | 396.07 | 435.44 | −61.26 | −39.38 | +15.5% | +9.9% |
| `login/rsa` | 1,176.79 | 1,150.63 | 1,126.74 | −26.16 | +23.89 | +2.3% | −2.1% |

### First and repeated use

A cold call is the first use of a new peer's verification key.
Reusing the same metadata still checks policy and every new message.
The [full tables](#per-operation-results) include both states for
Gamlastan and the range for each measurement.

| Case | Base µs | Opt µs | Δ time | Change in allocations | Change in held bytes |
| --- | ---: | ---: | ---: | ---: | ---: |
| `verify/rsa` | 79.93 | 57.45 | −28.1% | −124 | 0 |
| `verify-cold/rsa` | 80.07 | 77.56 | −3.1% | −37 | +4,036 |
| `verify/groups-100` | 145.50 | 113.91 | −21.7% | −325 | 0 |
| `verify-cold/groups-100` | 144.89 | 133.11 | −8.1% | −238 | +4,036 |
| `verify/groups-500` | 398.74 | 337.29 | −15.4% | −1,125 | 0 |
| `verify-cold/groups-500` | 394.18 | 351.34 | −10.9% | −1,038 | +4,036 |
| `finish/rsa` | 91.18 | 68.42 | −25.0% | −128 | 0 |
| `finish-cold/rsa` | 91.11 | 88.40 | −3.0% | −40 | +4,036 |
| `finish/groups-100` | 167.37 | 134.67 | −19.5% | −328 | 0 |
| `finish-cold/groups-100` | 166.67 | 154.52 | −7.3% | −240 | +4,036 |
| `finish/groups-500` | 457.32 | 396.07 | −13.4% | −1,128 | 0 |
| `finish-cold/groups-500` | 458.11 | 414.87 | −9.4% | −1,040 | +4,036 |
| `login/rsa` | 1,176.79 | 1,150.63 | −2.2% | −126 | 0 |
| `login-cold/rsa` | 1,184.69 | 1,188.48 | +0.3% | −40 | +4,036 |

## Historical measurements

The [timing](RESULTS.md) and [heap](MEMORY.md) records for saml-rs at
`622da310e` predate the work on repeated attribute values. Their
`verify/groups-500` results motivated the investigation. The current
baseline already includes those reader improvements.

| Prior run | µs (range) | Ops/s | Allocs | Bytes | Peak B |
| --- | ---: | ---: | ---: | ---: | ---: |
| saml-rs | 758.69 (755.60–761.56) | 1,318 | 6,136 | 1,237,833 | 656,067 |
| Gamlastan 0.12.0 | 386 (353–420) | 2,591 | 1,798 | 816,604 | 550,313 |

Earlier [verification measurements](SSO.md#signature-verification)
found that the provider took 351.70 µs with a prepared context and
378.97 µs including key setup on a 500-group response. Both checked all
signatures. The direct measurements below repeat this comparison on the
new corpus. All deltas in this report use the new measurements.

## How to read the results

**Base** is saml-rs 0.9.0 at `6c3ed96d6`. **Opt** is the same version at
`a55305d09`. The intervening change on main through `33883a01b` only
affected documentation tests, the workflow and contributor guidance.
**Gamlastan** is 0.12.0. No historical measurement enters a delta.

The host was an Apple M5 Pro with 48 GiB of RAM on arm64 macOS 26.7.3.
We used rustc 1.99.1, release optimization, the system allocator and the
locked RustCrypto builds of Bergshamra 0.12.3, Uppsala 0.12.3 and
Kryptering 0.8.3. The private components used the default
`crypto-bergshamra` features. Public operations also enabled `serde`.
No allocation counter or stage timer ran in the timing builds.

The primary comparison used one operation at a time. Four of the six
planned orders finished. Using B for Base, O for Opt and G for Gamlastan,
the orders were BOG, BGO, OBG and OGB. Both saml-rs builds ran first
twice. Gamlastan never ran first. We stopped to release the shared host
and included only complete rounds. The timing comparisons are preliminary.
The direct provider series and cold controls finished all six rounds.

The harness warmed each case and doubled the batch size until a batch
lasted at least 13 ms, then timed five batches. Each table shows the median and range of the per-round
medians. The range spans the fastest and slowest of those medians.
Throughput is the reciprocal of median time. A common lock
serialized the local builds and benchmarks. We sampled competing CPU usage
before launch and roughly every 450 ms during the comparison. We repeated
a run if other builds or benchmarks exceeded 16% of one core, another
process exceeded 88% or total competing CPU exceeded 235%. We discarded
63 interrupted runs. The 20 accepted processes had 285 CPU samples.
A shared host can still introduce noise, especially for small changes.

We measured the heap separately with `allocation-counter` 0.8.1 and
report the median of three calls. Counts include reallocations.
**Bytes** sums allocations over a call. **Peak** is the largest net
increase in live heap bytes during that call. **Held** is the net
increase after dropping the result, while the peer still lives. These
counters exclude setup, pre-existing keys and memory outside the Rust
allocator. They do not measure resident process memory.

All three calls agreed on every heap counter in 151 of the 171
case/build combinations. The other 20 involved complete login, logout
or decryption. Within each combination the spread was at most six
allocations, 1,644 cumulative bytes and nine peak bytes. The number of
bytes held after the operation stayed constant across all three calls.

The cold rows use a fresh peer or fresh pins for each call. Certificate
text, peer configuration and fixed inputs are prepared outside the timer.
Both adapters create a fresh replay cache inside each timed `finish` and
`finish-cold` call. Key loading and the first provider conversion occur
inside the cold call. Gamlastan copies pinned DER and builds a
`SamlVerifier`. The saml-rs XML verifier starts from certificate text
and builds a new key manager for each verification. Repeated calls reuse
loaded keys.
No message verdict, digest or decrypted assertion carries across calls.

For the fixed cases, we exported a single corpus with the Rust preflight
in [the benchmark runner](run.py). The generated RSA response is 4,604
bytes, the 100-group response 22,951 bytes and the 500-group response
96,151 bytes. The two-signature response is 6,899 bytes. The encrypted
assertion case uses a 7,759-byte response. We used the same POST bodies,
request IDs and metadata across builds, and checked the accepted subject,
group counts and signature coverage. `signatures-1` and `signatures-2`
are the separate SimpleSAMLphp 2.5.2 captures. They differ in more than
the number of signatures.

The two 98,646-byte controls start from the same 500-group message.
We removed its outer signature, added 499 line feeds with four spaces
each and signed it again with the test key. `block` places all padding
before the first group value. `gaps` puts one run before each subsequent
value. Re-signing without the padding reproduced the compact input byte
for byte. We never altered whitespace between signing and verification.

For a routine reproduction, run `python3 benchmarks/run.py --quick --rounds 4`
from the repository root. It builds the separate benchmark workspace,
exports the fixtures, checks the results and runs the private components.
The maintained probes are `verify`, `verify-cold`, `verify-tree`,
`verify-provider`, `verify-provider-keys` and `verify-provider-first`.
The measurements here used a local driver for fixed inputs, the layout
controls, refusal probes, cold public operations and the common batch
schedule. The regular runner uses Criterion for public operations,
regenerates random IDs and uses seven batches for private components.

### Compatibility checks

A separate public caller ran six threads on clones of each new descriptor.
It used the one- and two-signature responses from SimpleSAMLphp 2.5.2 and
Shibboleth 5.3.0 under all three XML signature profiles, with four fresh
starts per issuer. Both revisions produced the same 48 results for signed
targets, policy errors, damaged content, missing and empty references and
replay. Each thread used its own replay cache. A rejected message left the
original acceptable. A second valid presentation failed the replay check.

All 39 private parsing and verification probes shared with the regular
runner matched its allocation counts, bytes and peak on all three calls.
The public benchmark also passed all 120 checks with and without the
counter. Its regenerated corpus gave identical heap readings on 32 of
46 shared public probes. Readings varied for encrypted response
acceptance, complete login and logout, and signed Redirect requests.

## Comparison limits

- `parse` builds a bounded XML tree in saml-rs. Gamlastan parses a typed
  response and materializes its fields. Its `verify` also materializes the
  typed response after XML signature verification. The saml-rs component
  returns verified coverage. See [the adapter](benches/sso/reference.rs)
  at lines 126–159 and [Gamlastan 0.12.0](https://docs.rs/crate/gamlastan/0.12.0/source/src/crypto/verifier.rs)
  at lines 632–675 and 846–867.
- `finish` includes the binding, pending request, validation, replay and
  session work of each adapter. Both decrypt the encrypted response.
  Complete logins and logouts issue fresh messages and include signing,
  random IDs and transport encoding. Byte counts can vary between calls.
  The cold login starts with fresh saml-rs peers. The Gamlastan adapter
  initializes a fresh verifier but keeps its issuer and signing material.
  The signed request receivers use each adapter's generated request.
- The metadata input is a single 3,973-byte signed descriptor. Gamlastan
  verifies the signature with a pinned key and reads the entity. The
  saml-rs import also checks metadata trust, identity and role selection.
  `metadata/idp` is a separate unsigned import control.
- `soap/rsa` verifies the same signed response inside the same SOAP body.
  The saml-rs adapter also checks the expected body element and ID.
  Gamlastan checks the envelope's XML signature. Neither timing covers a
  network round trip.
- `local-reject` modifies the fixed RSA input. Changing the subject yields
  `ReferenceDigest`, a missing target yields `XmlSignature`, and a bare
  `#` yields `UnsupportedReferenceUri` in both saml-rs builds. All three
  fail in Gamlastan. Its adapter stops at verification. `reject` measures
  the separate end-to-end refusal cases.

## Where the time went

These are new diagnostic measurements of the base in µs per call. We added
scoped timers to a separate build of saml-rs and Bergshamra DSig 0.12.3.
Each cell is the median of eight batch means, with 900 operations for RSA,
500 for 100 groups, 200 for the compact and block inputs, 120 for gaps and
450 for the generated double signature. The timers overlap and add overhead.
Use the separate uninstrumented measurements below for speedups.

| Timed region | RSA | 100 groups | 500 groups | Block | Gaps | Two signatures |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Whole verification | 78.69 | 144.10 | 395.86 | 395.41 | 639.71 | 128.55 |
| Bounded XML read in saml-rs | 10.07 | 14.19 | 25.97 | 25.71 | 242.12 | 12.93 |
| Root, wrapping, duplicate IDs and signature placement | 0.87 | 1.12 | 1.79 | 1.80 | 1.97 | 0.97 |
| Build the trusted key manager | 11.87 | 12.03 | 12.30 | 12.29 | 12.49 | 12.03 |
| Uppsala XML read for Bergshamra | 3.03 | 17.37 | 72.08 | 72.99 | 73.16 | 4.41 |
| Signature preflight in saml-rs | 1.02 | 1.57 | 3.84 | 3.82 | 5.45 | 1.84 |
| Bergshamra after the XML read | 49.24 | 91.54 | 260.68 | 259.09 | 279.25 | 92.51 |
| Coverage and result handling in saml-rs | 0.86 | 1.61 | 4.43 | 4.49 | 6.66 | 1.38 |

Within Bergshamra, the first two rows below cover the document. The
remaining rows cover all signatures in that document. The reference
interval includes selecting nodes, canonicalizing them and computing the
digest. The signature-value interval includes converting the key.

| Nested region | RSA | 100 groups | 500 groups | Block | Gaps | Two signatures |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| ID map and qualified names | 1.56 | 6.93 | 28.80 | 28.53 | 31.04 | 2.05 |
| Locate all signatures | 1.30 | 7.84 | 32.45 | 32.33 | 39.47 | 1.58 |
| Reference processing | 5.29 | 28.51 | 123.43 | 122.45 | 130.77 | 12.66 |
| Select the node set | 0.96 | 2.09 | 6.69 | 6.20 | 8.24 | 2.07 |
| Reference canonicalization and digest | 3.89 | 25.93 | 116.21 | 115.65 | 121.94 | 9.69 |
| Canonicalize SignedInfo | 2.39 | 9.04 | 36.34 | 36.19 | 38.39 | 5.65 |
| Rank pinned keys | 1.51 | 1.56 | 1.62 | 1.62 | 1.64 | 3.03 |
| Verify SignatureValue | 36.16 | 36.50 | 36.60 | 36.64 | 36.61 | 65.36 |
| Convert the provider key | 7.28 | 7.39 | 7.48 | 7.43 | 7.41 | 7.37 |

Moving 499 identical runs of whitespace from a block before the first
value to the spaces between values increased the bounded read by 216.41 µs.
The Uppsala read changed by 0.17 µs. The two layouts cost the same number
of allocations in the provider. Distributing whitespace still costs 1,010
extra allocations in saml-rs. Changing the signed bytes or folding that
cost into a cryptographic speedup would misrepresent the workload.

## What changed

A pinned certificate and its clones share the loaded public key and the
RSA size once known. The final clone releases them. The size check still
uses the current policy. Permissive use of a short key cannot authorize it
under a stricter policy. Invalid credentials keep their original errors
and retry on the next call. Concurrent initial loads can duplicate setup
work. Only one successful load remains.

For XML signatures, saml-rs builds a fresh key manager in metadata order
with the current HMAC secret, if any. Detached verification uses the
current HMAC secret or tries the certificates directly. Both paths reuse
the loaded public keys. The attribute authority selects signing
certificates only when a signed reply requires them.
Replacing a descriptor replaces its trusted keys. No issuer-name lookup or
process-wide key cache can add a withdrawn signer to a new descriptor.

The verifier scans for XML Signature elements by namespace URI and local
name up to one past the remaining budget. It keeps the ordered nodes for
coverage and errors and walks children without temporary lists. After the
full preflight finds exactly one signature, Bergshamra can stop looking
for more. Both entry points use the same ID checks and signature verifier
in [Bergshamra DSig 0.12.3](https://docs.rs/crate/bergshamra-dsig/0.12.3/source/src/verify.rs).
The single-signature call avoids materializing elements after the signature.
Multiple signatures still use the all-signatures API.

Bergshamra reports document and signature errors separately only through
its all-signatures API. On an error from the single-signature call,
saml-rs checks the provider's ID map and qualified names again to preserve
fatal document errors. It never retries the signature. A digest mismatch
keeps its own error. When upgrading Bergshamra, check the ID attribute
list, qualified-name validation and error mapping against the provider.

The verifier still checks reference digests, signature values, target
identity, algorithm policy, placement and resource budgets on each
message. See [XML Signature 1.1 §3.2](https://www.w3.org/TR/xmldsig-core1/#sec-CoreValidation)
and [SAML Core §5.4](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf).
The key lifetime follows a pattern also used by OpenSAML Java 5.3.0
(`MetadataCredentialResolver.java`, lines 340–427) and OpenSAML C++ 3.3.2
(`AbstractMetadataProvider.cpp`, lines 322–380).
Their metadata credential caches illustrate where reuse can end. The
saml-rs policy and coverage checks remain specific to this library.

## Which work can the caller avoid?

### Test one change at a time

These four experimental builds ran in alternating forward and reverse
order. We used four rounds of five batches each, calibrated to at least
16 ms per batch. Each column through **Also verify one** adds a change to
the previous column. **Opt** comes from the separate four-round comparison.
All times are in µs per verification, including the XML read.

| Input | Base | Reuse key | Also limit scans | Also verify one | Opt |
| --- | ---: | ---: | ---: | ---: | ---: |
| rsa | 81.84 (79.75–82.31) | 60.00 (58.74–61.11) | 59.29 (58.46–61.94) | 57.70 (57.66–58.54) | 57.45 (57.20–58.05) |
| groups-100 | 147.21 (145.06–149.18) | 124.06 (123.10–127.36) | 122.67 (121.33–131.57) | 114.20 (113.93–116.96) | 113.91 (113.19–119.83) |
| groups-500 | 403.17 (397.18–413.44) | 374.19 (368.97–382.81) | 371.07 (366.85–400.85) | 337.00 (332.89–345.68) | 337.29 (331.84–343.36) |
| signatures-2 | 129.57 (127.45–130.28) | 106.41 (104.86–108.33) | 104.95 (104.63–111.78) | 105.07 (104.17–110.56) | 103.38 (102.61–107.55) |

For the compact 500-group input, the allocation counts along those columns
were 1,468 → 1,383 → 1,364 → 346 → 343.

1. Reusing the loaded public key avoids parsing the certificate, checking
   the modulus from DER again and converting the key on every call.
   Cloning a Bergshamra `Key` shares its parsed material and the software
   key. It still copies the certificate chain used to rank keys.
2. Bounded namespace scans and child iterators avoid allocating temporary
   lists. They leave the provider's search for every signature intact.
3. Reusing the ordered nodes and calling the first-signature entry point
   for a proven singleton removes most of the allocations on the larger
   messages. With two signatures, the provider must still find both.
4. The final version counts elements in `SignedInfo` without collecting
   them, avoids redundant certificate copies and preallocates PEM text
   when conversion is necessary.

We also isolated the cost of PEM handling. In four alternating rounds of
five batches calibrated to 14 ms, preparing a manager for the bare
certificate in the one-signature capture went from 82 allocations and
24,282 bytes to 71 and 14,778 bytes. A PEM input saved one allocation and
1,111 bytes. This change benefits the first use of a key.

### How much would keeping the whole context save?

The first two operations below only build the key manager and context.
The third also reads XML, checks IDs and verifies all signatures.
`PEM` uses the generated RSA response. `Bare base64` uses the two-signature
capture. Base reloads the key even when the same pins are passed again.
The setup table uses six rounds from the direct series for Base and
four from the main series for Opt. The additional fresh-key table below
uses six paired rounds for both builds.

| Pin and operation | Build | µs (range) | Ops/s | Allocs | Bytes | Peak B | Held B |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| PEM · Reuse pins, build manager | Base | 11.61 (11.42–12.05) | 86,155 | 68 | 13,802 | 6,252 | 0 |
|  | Opt | 0.067 (0.066–0.069) | 14,875,599 | 3 | 1,092 | 1,092 | 0 |
| PEM · Fresh pins, build manager | Base | 11.75 (11.47–12.28) | 85,142 | 68 | 13,802 | 6,252 | 0 |
|  | Opt | 11.36 (11.08–11.58) | 88,004 | 70 | 13,591 | 5,141 | 2,484 |
| PEM · Fresh pins, read and verify all | Base | 66.41 (65.71–67.08) | 15,057 | 272 | 78,534 | 33,545 | 0 |
|  | Opt | 64.69 (64.64–64.73) | 15,459 | 274 | 78,323 | 34,445 | 4,036 |
| Bare base64 · Reuse pins, build manager | Base | 13.05 (12.69–13.33) | 76,633 | 79 | 23,368 | 7,393 | 0 |
|  | Opt | 0.070 (0.068–0.071) | 14,281,091 | 3 | 1,106 | 1,106 | 0 |
| Bare base64 · Fresh pins, build manager | Base | 12.99 (12.65–13.22) | 76,970 | 79 | 23,368 | 7,393 | 0 |
|  | Opt | 12.09 (11.79–12.30) | 82,734 | 71 | 14,778 | 6,314 | 2,498 |
| Bare base64 · Fresh pins, read and verify all | Base | 111.36 (110.41–113.83) | 8,980 | 421 | 138,149 | 42,220 | 0 |
|  | Opt | 109.14 (107.59–111.91) | 9,163 | 413 | 129,559 | 43,134 | 4,050 |

The repeated RSA path builds a manager in 0.067 µs with three
allocations totaling 1,092 bytes. Keeping the whole context would also
tie its lifetime to the active profile, the exact set and order of pins
and the HMAC secret. The provider context can hold callbacks that change
the public types' unwind-safety traits. Rebuilding this small object
keeps those decisions local to each message and preserves which error
wins when several keys fail.

The remaining fresh-key cases use the same all-signatures operation.
They include initial conversion to the provider's verification key.

| Input | Fresh pins + read + all | µs (range) | Ops/s | Allocs | Bytes | Peak B | Held B |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `groups-100` | Base | 124.70 (123.19–125.36) | 8,019 | 485 | 195,065 | 135,820 | 0 |
|  | Opt | 124.67 (122.49–129.84) | 8,021 | 487 | 194,854 | 136,720 | 4,036 |
| `groups-500` | Base | 360.24 (355.69–364.58) | 2,776 | 1,296 | 661,042 | 504,117 | 0 |
|  | Opt | 365.30 (357.65–367.72) | 2,737 | 1,298 | 660,831 | 505,017 | 4,036 |
| `groups-500-block` | Base | 358.60 (356.17–362.57) | 2,789 | 1,296 | 665,778 | 508,853 | 0 |
|  | Opt | 369.98 (364.04–373.36) | 2,703 | 1,298 | 665,567 | 509,753 | 4,036 |
| `groups-500-gaps` | Base | 378.01 (373.26–385.24) | 2,645 | 1,296 | 729,522 | 572,597 | 0 |
|  | Opt | 385.59 (381.77–399.83) | 2,593 | 1,298 | 729,311 | 573,497 | 4,036 |
| `signatures-1` | Base | 68.13 (67.05–70.77) | 14,679 | 279 | 87,409 | 32,401 | 0 |
|  | Opt | 65.86 (65.04–71.67) | 15,185 | 271 | 78,819 | 33,315 | 4,050 |
| `two-signatures` | Base | 111.64 (111.10–114.46) | 8,957 | 413 | 129,023 | 43,208 | 0 |
|  | Opt | 111.14 (110.79–122.25) | 8,997 | 415 | 128,812 | 44,108 | 4,036 |

### Control for the cold regression

With fresh pins and the provider's all-signatures API, Opt took **1.4%**
more time on the compact 500-group input, **3.2%** more on the block
and **2.0%** more with gaps. All three medians rose in six out of six
paired runs. Each cold peak rose by 900 bytes on the generated inputs
and 914 on the capture. This probe deliberately bypasses the singleton
optimization.

We repeated the cold experiment in six alternating pairs with both
executables. The two prepared probes run unchanged provider code on
identical XML. `provider-setup` isolates the fresh key manager.
`verify` and `verify-cold` include the full saml-rs checks in these
additional runs. We kept these results separate from the main series.

| Probe | Base µs (range) | Opt µs (range) | Δ time | Slower rounds |
| --- | ---: | ---: | ---: | ---: |
| `provider-cold/groups-500` | 355.02 (352.24–358.66) | 359.07 (357.08–367.34) | +1.1% | 6/6 |
| `provider-cold/groups-500-block` | 356.15 (351.79–358.51) | 357.74 (354.32–361.35) | +0.4% | 3/6 |
| `provider-cold/groups-500-gaps` | 379.93 (368.87–443.14) | 377.67 (371.42–379.29) | −0.6% | 2/6 |
| `verify-provider/groups-500` | 336.12 (332.91–338.32) | 334.05 (330.69–337.21) | −0.6% | 2/6 |
| `verify-provider/groups-500-block` | 337.93 (335.83–345.43) | 338.51 (336.18–344.34) | +0.2% | 4/6 |
| `verify-provider/groups-500-gaps` | 356.50 (351.74–360.93) | 357.82 (354.25–360.43) | +0.4% | 4/6 |
| `provider-first/groups-500` | 295.68 (294.52–298.96) | 299.16 (295.75–302.01) | +1.2% | 5/6 |
| `provider-first/groups-500-block` | 299.84 (296.18–310.15) | 300.06 (297.63–303.16) | +0.1% | 3/6 |
| `provider-first/groups-500-gaps` | 317.27 (308.32–323.67) | 316.30 (311.98–320.83) | −0.3% | 2/6 |
| `verify/groups-500` | 420.86 (399.01–430.45) | 372.05 (359.09–379.46) | −11.6% | 0/6 |
| `verify-cold/groups-500` | 394.97 (390.78–399.68) | 355.60 (354.22–368.82) | −10.0% | 0/6 |
| `provider-setup/groups-500` | 11.59 (11.33–11.84) | 11.47 (11.30–12.16) | −1.0% | 4/6 |

The cold increase repeated on the compact input (+1.1%, six of six pairs).
It shrank on the block (+0.4%, three pairs) and reversed for gaps (−0.6%).
Manager setup alone changed by −0.12 µs. Prepared provider controls also
varied by up to 1.2% between executables. The data do not isolate the
small timing differences to key loading. The extra allocations and
retained bytes on the cold path are repeatable.

Full saml-rs verification of the compact input took less time in every
pair, both cold and warm. The magnitude depends on the measurement
schedule. In this shorter run the warm test ran first in each process
and took longer than the cold test in both builds, even in Base, which
loads the key on every call. Compare the same row across builds.

### Direct provider measurements

**Read + all** uses `verify_all` with a prepared context. **Read + first**
uses Uppsala and `verify_document_with_source` on that same kind of context.
Both start with the original XML. The refusal rows report the cost of
returning one invalid result. Neither operation enforces saml-rs placement,
coverage or resource limits. **All on reused tree** repeatedly checks an
already materialized document. It excludes reading the XML and benefits
from allocations performed on earlier calls. Each row measures a separate
experiment. Subtracting them would mix different tree states.

| Input | Bergshamra operation | µs (range) | Ops/s | Allocs | Bytes | Peak B |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| `rsa` | XML read | 2.91 (2.89–3.03) | 343,747 | 5 | 9,016 | 9,016 |
|  | Read + all | 46.60 (45.94–47.15) | 21,457 | 184 | 60,032 | 30,869 |
|  | Read + first | 45.06 (44.69–45.24) | 22,194 | 165 | 57,736 | 28,573 |
|  | All on reused tree | 41.51 (41.42–42.48) | 24,091 | 150 | 41,112 | 11,949 |
| `groups-100` | XML read | 17.27 (16.94–17.47) | 57,909 | 11 | 52,960 | 50,032 |
|  | Read + all | 104.35 (103.14–108.27) | 9,583 | 397 | 176,563 | 133,144 |
|  | Read + first | 96.26 (95.00–96.88) | 10,389 | 177 | 154,971 | 111,552 |
|  | All on reused tree | 78.73 (77.74–80.24) | 12,702 | 156 | 68,675 | 30,296 |
| `groups-500` | XML read | 72.10 (71.02–79.89) | 13,869 | 13 | 211,136 | 200,576 |
|  | Read + all | 338.60 (335.02–378.04) | 2,953 | 1,208 | 642,540 | 501,441 |
|  | Read + first | 303.23 (293.45–313.71) | 3,298 | 188 | 544,148 | 403,049 |
|  | All on reused tree | 226.77 (221.36–232.88) | 4,410 | 165 | 197,276 | 72,881 |
| `groups-500-block` | XML read | 74.12 (72.50–76.23) | 13,492 | 13 | 215,744 | 205,184 |
|  | Read + all | 344.64 (330.77–350.46) | 2,902 | 1,208 | 647,276 | 506,177 |
|  | Read + first | 300.39 (296.40–305.53) | 3,329 | 188 | 548,884 | 407,785 |
| `groups-500-gaps` | XML read | 74.41 (72.22–77.02) | 13,439 | 13 | 215,744 | 205,184 |
|  | Read + all | 361.16 (353.34–373.01) | 2,769 | 1,208 | 711,020 | 569,921 |
|  | Read + first | 315.48 (307.89–320.75) | 3,170 | 188 | 612,628 | 471,529 |
|  | All on reused tree | 239.82 (236.45–243.75) | 4,170 | 165 | 197,276 | 72,881 |
| `signatures-1` | XML read | 2.63 (2.59–2.73) | 379,925 | 5 | 8,560 | 8,560 |
|  | Read + all | 45.45 (45.23–47.95) | 22,001 | 180 | 59,341 | 29,711 |
|  | Read + first | 44.42 (44.08–46.48) | 22,511 | 166 | 57,189 | 27,559 |
| `signatures-2` | XML read | 3.87 (3.82–3.99) | 258,707 | 5 | 12,640 | 12,640 |
|  | Read + all | 89.67 (89.19–92.98) | 11,152 | 322 | 110,081 | 39,430 |
|  | All on reused tree | 83.42 (83.27–85.49) | 11,988 | 288 | 84,609 | 13,958 |
| `two-signatures` | XML read | 4.26 (4.12–4.38) | 234,488 | 5 | 13,208 | 13,208 |
|  | Read + all | 92.13 (90.41–94.71) | 10,854 | 325 | 110,521 | 40,532 |
| `tampered` | Read + all | 11.79 (11.69–11.93) | 84,846 | 103 | 35,260 | 30,869 |
| `missing-id` | Read + all | 7.02 (6.97–7.23) | 142,353 | 68 | 22,023 | 19,630 |
| `empty-id` | Read + all | 6.94 (6.83–7.12) | 144,147 | 68 | 21,983 | 19,590 |

The string API `bergshamra::verify` first tries a streaming path and can
fall back to the document verifier. Both rows below include the XML read.
The string API has no way to take the document used for the bounded
preflight and the later signed-node checks. Passing that document to
`verify_document_with_source` keeps node identity and avoids another read.

| Input | Read + first | µs (range) | Ops/s | Allocs | Bytes | Peak B |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| `rsa` | From string | 45.76 (45.48–46.07) | 21,852 | 174 | 58,275 | 28,573 |
|  | From document | 45.06 (44.69–45.24) | 22,194 | 165 | 57,736 | 28,573 |
| `groups-100` | From string | 96.55 (95.09–98.88) | 10,357 | 186 | 155,510 | 111,552 |
|  | From document | 96.26 (95.00–96.88) | 10,389 | 177 | 154,971 | 111,552 |
| `groups-500` | From string | 300.39 (299.42–301.47) | 3,329 | 197 | 544,687 | 403,049 |
|  | From document | 303.23 (293.45–313.71) | 3,298 | 188 | 544,148 | 403,049 |

The [Bergshamra DSig source](https://docs.rs/crate/bergshamra-dsig/0.12.3/source/src/verify.rs)
shows the streaming attempt at lines 164–171, the shared document checks
and error mapping at 1004–1102, and both signature searches at 4450–4483.
[Uppsala 0.12.3](https://docs.rs/crate/uppsala/0.12.3/source/src/dom.rs)
defines its inclusive scan and count at lines 2203 and 2304.
[Bergshamra Keys 0.12.3](https://docs.rs/crate/bergshamra-keys/0.12.3/source/src/key.rs)
defines shared key data at lines 389–408 and the owned chain at 653–662.

The largest remaining cost on a compact 500-group input is processing
the signed reference. Even the measured XML read inside the provider
alone takes much longer than the entire 3.95 µs budget for a
101-fold increase in throughput on this host. Reusing a previously
verified document, normalizing signed whitespace or skipping a digest
would change the work or the security contract. Improving canonicalization
or the provider's ID map belongs in the provider.

## Regressions and tradeoffs

In the four-round comparison, Opt had a higher median time than Base
in the cases below. The last column counts the rounds
in which Opt took longer. A change of sign across rounds is weak
evidence for a lasting regression.

| Case | Base µs (range) | Opt µs (range) | Δ time | Slower rounds |
| --- | ---: | ---: | ---: | ---: |
| `finish-cold/encrypted-assertion` | 1,156.57 (1,152.30–1,161.82) | 1,161.95 (1,150.46–1,176.24) | +0.5% | 2/4 |
| `login-cold/rsa` | 1,184.69 (1,179.17–1,199.98) | 1,188.48 (1,165.52–1,218.30) | +0.3% | 2/4 |
| `logout/redirect` | 2,183.64 (2,182.18–2,221.51) | 2,200.33 (2,119.00–2,522.53) | +0.8% | 2/4 |
| `metadata/verify-cold` | 86.55 (86.09–88.64) | 86.66 (85.26–87.55) | +0.1% | 2/4 |
| `parse/rsa` | 10.36 (10.25–10.65) | 10.47 (10.22–10.54) | +1.1% | 1/4 |
| `parse/groups-500` | 29.68 (29.29–30.71) | 30.00 (29.61–30.73) | +1.1% | 3/4 |
| `parse/groups-500-block` | 29.60 (28.91–30.65) | 30.54 (29.75–30.86) | +3.2% | 3/4 |
| `parse/groups-500-gaps` | 245.83 (244.32–246.96) | 248.23 (242.21–254.78) | +1.0% | 2/4 |
| `parse/signatures-2` | 11.91 (11.81–12.15) | 12.20 (12.02–12.80) | +2.4% | 4/4 |

- First verification retains 18 allocations, totaling 4,036 bytes per
  RSA key for the generated responses or 4,050 bytes for the captures.
  A repeated verification retains no additional bytes. The first manager
  build with a PEM key costs two more allocations, including a box for
  the loaded key. It allocates 211 fewer cumulative bytes.
- The cold peak rises by 946 bytes on `verify-cold/signatures-2` and
  932 on both `verify-cold/two-signatures` and
  `finish-cold/two-signatures`. The cold encrypted login finish adds
  4,036 peak bytes. Keeping the verification key alive overlaps the
  decryption work. The repeated encrypted call avoids that initial load.
- Unsigned IdP metadata import adds one allocation for the shared
  certificate, with eight fewer cumulative bytes and unchanged peak.
  The Redirect logout peak rose by ten bytes. This flow uses fresh
  IDs and the encoded lengths vary.
- The two-signature path still asks the provider to find all signatures.
  A single signature that produces a provider error can require a second
  ID and qualified-name check to preserve the original error category.
  Refusals remain in the measurements.

## Per-operation results

For each operation, **Δ Base** and **Δ Gamlastan** compare Opt with the
named build. Each percentage is `100 × (Opt / reference − 1)`. Higher
throughput is better. Lower time, allocations and bytes are better.
The last column uses absolute byte differences because the baseline
often holds zero additional bytes. All deltas use unrounded values.

### Verification including XML parsing

| Case | Build | µs (range) | Ops/s | Allocs | Bytes | Peak B | Held B |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `verify/rsa` | Base | 79.93 (78.64–81.56) | 12,512 | 431 | 102,756 | 47,308 | 0 |
|  | Opt | 57.45 (57.20–58.05) | 17,406 | 307 | 82,634 | 43,460 | 0 |
|  | Gamlastan | 51.29 (50.39–51.63) | 19,498 | 263 | 73,574 | 30,869 | 0 |
|  | Δ Base | −28.1% | +39.1% | −28.8% | −19.6% | −8.1% | 0 |
|  | Δ Gamlastan | +12.0% | −10.7% | +16.7% | +12.3% | +40.8% | 0 |
| `verify/groups-100` | Base | 145.50 (143.72–148.03) | 6,873 | 655 | 248,583 | 164,063 | 0 |
|  | Opt | 113.91 (113.19–119.83) | 8,779 | 330 | 209,165 | 140,919 | 0 |
|  | Gamlastan | 112.80 (110.22–115.80) | 8,865 | 585 | 226,643 | 134,409 | 0 |
|  | Δ Base | −21.7% | +27.7% | −49.6% | −15.9% | −14.1% | 0 |
|  | Δ Gamlastan | +1.0% | −1.0% | −43.6% | −7.7% | +4.8% | 0 |
| `verify/groups-500` | Base | 398.74 (389.84–408.44) | 2,508 | 1,468 | 803,776 | 575,368 | 0 |
|  | Opt | 337.29 (331.84–343.36) | 2,965 | 343 | 687,558 | 475,424 | 0 |
|  | Gamlastan | 368.88 (352.84–377.42) | 2,711 | 1,798 | 816,604 | 550,313 | 0 |
|  | Δ Base | −15.4% | +18.2% | −76.6% | −14.5% | −17.4% | 0 |
|  | Δ Gamlastan | −8.6% | +9.4% | −80.9% | −15.8% | −13.6% | 0 |
| `verify/groups-500-block` | Base | 397.94 (394.11–411.59) | 2,513 | 1,469 | 811,007 | 582,599 | 0 |
|  | Opt | 338.41 (333.74–347.24) | 2,955 | 344 | 694,789 | 482,655 | 0 |
|  | Gamlastan | 354.47 (351.14–383.37) | 2,821 | 1,798 | 821,340 | 555,049 | 0 |
|  | Δ Base | −15.0% | +17.6% | −76.6% | −14.3% | −17.2% | 0 |
|  | Δ Gamlastan | −4.5% | +4.7% | −80.9% | −15.4% | −13.0% | 0 |
| `verify/groups-500-gaps` | Base | 634.65 (626.35–642.91) | 1,576 | 2,479 | 950,769 | 683,331 | 0 |
|  | Opt | 576.08 (558.74–585.87) | 1,736 | 1,354 | 834,551 | 583,387 | 0 |
|  | Gamlastan | 381.31 (375.67–390.24) | 2,623 | 1,798 | 885,084 | 618,793 | 0 |
|  | Δ Base | −9.2% | +10.2% | −45.4% | −12.2% | −14.6% | 0 |
|  | Δ Gamlastan | +51.1% | −33.8% | −24.7% | −5.7% | −5.7% | 0 |
| `verify/signatures-1` | Base | 79.03 (78.31–79.90) | 12,654 | 432 | 109,350 | 45,369 | 0 |
|  | Opt | 55.64 (55.35–56.88) | 17,974 | 302 | 79,868 | 41,665 | 0 |
|  | Gamlastan | 50.32 (49.44–50.48) | 19,875 | 256 | 72,710 | 29,711 | 0 |
|  | Δ Base | −29.6% | +42.0% | −30.1% | −27.0% | −8.2% | 0 |
|  | Δ Gamlastan | +10.6% | −9.6% | +18.0% | +9.8% | +40.2% | 0 |
| `verify/signatures-2` | Base | 127.35 (127.09–129.34) | 7,852 | 629 | 168,165 | 60,019 | 0 |
|  | Opt | 103.38 (102.61–107.55) | 9,673 | 491 | 139,795 | 58,367 | 0 |
|  | Gamlastan | 98.03 (96.30–100.42) | 10,201 | 433 | 131,951 | 39,430 | 0 |
|  | Δ Base | −18.8% | +23.2% | −21.9% | −16.9% | −2.8% | 0 |
|  | Δ Gamlastan | +5.5% | −5.2% | +13.4% | +5.9% | +48.0% | 0 |
| `verify/two-signatures` | Base | 130.92 (128.10–136.30) | 7,638 | 629 | 161,432 | 62,300 | 0 |
|  | Opt | 107.38 (105.55–108.78) | 9,313 | 502 | 142,614 | 60,748 | 0 |
|  | Gamlastan | 99.38 (98.13–103.09) | 10,062 | 439 | 132,487 | 40,532 | 0 |
|  | Δ Base | −18.0% | +21.9% | −20.2% | −11.7% | −2.5% | 0 |
|  | Δ Gamlastan | +8.0% | −7.4% | +14.4% | +7.6% | +49.9% | 0 |

### First verification with a new peer

| Case | Build | µs (range) | Ops/s | Allocs | Bytes | Peak B | Held B |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `verify-cold/rsa` | Base | 80.07 (79.06–81.50) | 12,489 | 431 | 102,756 | 47,308 | 0 |
|  | Opt | 77.56 (76.09–78.66) | 12,893 | 394 | 99,833 | 45,944 | 4,036 |
|  | Gamlastan | 68.91 (65.76–70.82) | 14,512 | 334 | 86,993 | 35,275 | 5,958 |
|  | Δ Base | −3.1% | +3.2% | −8.6% | −2.8% | −2.9% | +4,036 |
|  | Δ Gamlastan | +12.6% | −11.2% | +18.0% | +14.8% | +30.2% | −1,922 |
| `verify-cold/groups-100` | Base | 144.89 (142.54–149.18) | 6,902 | 655 | 248,583 | 164,063 | 0 |
|  | Opt | 133.11 (131.42–137.99) | 7,513 | 417 | 226,364 | 143,403 | 4,036 |
|  | Gamlastan | 130.53 (127.24–134.62) | 7,661 | 656 | 240,062 | 140,367 | 5,958 |
|  | Δ Base | −8.1% | +8.9% | −36.3% | −8.9% | −12.6% | +4,036 |
|  | Δ Gamlastan | +2.0% | −1.9% | −36.4% | −5.7% | +2.2% | −1,922 |
| `verify-cold/groups-500` | Base | 394.18 (389.85–400.81) | 2,537 | 1,468 | 803,776 | 575,368 | 0 |
|  | Opt | 351.34 (348.20–361.69) | 2,846 | 430 | 704,757 | 477,908 | 4,036 |
|  | Gamlastan | 379.70 (369.47–393.04) | 2,634 | 1,869 | 830,023 | 556,271 | 5,958 |
|  | Δ Base | −10.9% | +12.2% | −70.7% | −12.3% | −16.9% | +4,036 |
|  | Δ Gamlastan | −7.5% | +8.1% | −77.0% | −15.1% | −14.1% | −1,922 |
| `verify-cold/groups-500-block` | Base | 396.66 (391.98–417.91) | 2,521 | 1,469 | 811,007 | 582,599 | 0 |
|  | Opt | 359.98 (349.27–379.28) | 2,778 | 431 | 711,988 | 485,139 | 4,036 |
|  | Gamlastan | 380.24 (366.81–392.15) | 2,630 | 1,869 | 834,759 | 561,007 | 5,958 |
|  | Δ Base | −9.2% | +10.2% | −70.7% | −12.2% | −16.7% | +4,036 |
|  | Δ Gamlastan | −5.3% | +5.6% | −76.9% | −14.7% | −13.5% | −1,922 |
| `verify-cold/groups-500-gaps` | Base | 640.79 (625.23–659.53) | 1,561 | 2,479 | 950,769 | 683,331 | 0 |
|  | Opt | 585.20 (576.45–599.11) | 1,709 | 1,441 | 851,750 | 585,871 | 4,036 |
|  | Gamlastan | 400.69 (391.78–415.27) | 2,496 | 1,869 | 898,503 | 624,751 | 5,958 |
|  | Δ Base | −8.7% | +9.5% | −41.9% | −10.4% | −14.3% | +4,036 |
|  | Δ Gamlastan | +46.0% | −31.5% | −22.9% | −5.2% | −6.2% | −1,922 |
| `verify-cold/signatures-1` | Base | 79.07 (77.81–80.77) | 12,647 | 432 | 109,350 | 45,369 | 0 |
|  | Opt | 75.53 (75.20–80.06) | 13,240 | 390 | 98,240 | 44,163 | 4,050 |
|  | Gamlastan | 66.97 (66.43–68.16) | 14,931 | 327 | 86,171 | 34,145 | 5,986 |
|  | Δ Base | −4.5% | +4.7% | −9.7% | −10.2% | −2.7% | +4,050 |
|  | Δ Gamlastan | +12.8% | −11.3% | +19.3% | +14.0% | +29.3% | −1,936 |
| `verify-cold/signatures-2` | Base | 127.89 (126.48–131.57) | 7,819 | 629 | 168,165 | 60,019 | 0 |
|  | Opt | 124.26 (123.17–126.90) | 8,048 | 579 | 158,167 | 60,965 | 4,050 |
|  | Gamlastan | 114.73 (113.89–118.51) | 8,716 | 504 | 145,412 | 43,964 | 5,986 |
|  | Δ Base | −2.8% | +2.9% | −7.9% | −5.9% | +1.6% | +4,050 |
|  | Δ Gamlastan | +8.3% | −7.7% | +14.9% | +8.8% | +38.7% | −1,936 |
| `verify-cold/two-signatures` | Base | 131.98 (126.74–133.43) | 7,577 | 629 | 161,432 | 62,300 | 0 |
|  | Opt | 125.55 (124.73–136.67) | 7,965 | 589 | 159,813 | 63,232 | 4,036 |
|  | Gamlastan | 115.64 (114.26–121.02) | 8,647 | 510 | 145,906 | 44,938 | 5,958 |
|  | Δ Base | −4.9% | +5.1% | −6.4% | −1.0% | +1.5% | +4,036 |
|  | Δ Gamlastan | +8.6% | −7.9% | +15.5% | +9.5% | +40.7% | −1,922 |

### Finish a login

| Case | Build | µs (range) | Ops/s | Allocs | Bytes | Peak B | Held B |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `finish/rsa` | Base | 91.18 (89.97–93.94) | 10,967 | 701 | 143,079 | 53,912 | 0 |
|  | Opt | 68.42 (67.98–68.92) | 14,615 | 573 | 114,417 | 50,064 | 0 |
|  | Gamlastan | 55.81 (54.74–56.52) | 17,917 | 290 | 82,842 | 35,474 | 0 |
|  | Δ Base | −25.0% | +33.3% | −18.3% | −20.0% | −7.1% | 0 |
|  | Δ Gamlastan | +22.6% | −18.4% | +97.6% | +38.1% | +41.1% | 0 |
| `finish/groups-100` | Base | 167.37 (164.26–171.55) | 5,975 | 1,030 | 351,127 | 191,079 | 0 |
|  | Opt | 134.67 (133.00–136.81) | 7,426 | 702 | 303,265 | 167,935 | 0 |
|  | Gamlastan | 133.91 (131.30–141.99) | 7,467 | 714 | 268,365 | 157,362 | 0 |
|  | Δ Base | −19.5% | +24.3% | −31.8% | −13.6% | −12.1% | 0 |
|  | Δ Gamlastan | +0.6% | −0.6% | −1.7% | +13.0% | +6.7% | 0 |
| `finish/groups-500` | Base | 457.32 (452.49–465.17) | 2,187 | 2,243 | 1,149,008 | 681,728 | 0 |
|  | Opt | 396.07 (388.32–411.02) | 2,525 | 1,115 | 1,024,346 | 581,784 | 0 |
|  | Gamlastan | 435.44 (415.50–460.34) | 2,297 | 2,327 | 987,926 | 646,466 | 0 |
|  | Δ Base | −13.4% | +15.5% | −50.3% | −10.8% | −14.7% | 0 |
|  | Δ Gamlastan | −9.0% | +9.9% | −52.1% | +3.7% | −10.0% | 0 |
| `finish/groups-500-block` | Base | 459.16 (457.24–463.57) | 2,178 | 2,244 | 1,162,056 | 691,452 | 0 |
|  | Opt | 396.40 (393.67–407.35) | 2,523 | 1,116 | 1,037,394 | 591,508 | 0 |
|  | Gamlastan | 447.82 (418.96–467.48) | 2,233 | 2,327 | 995,155 | 653,695 | 0 |
|  | Δ Base | −13.7% | +15.8% | −50.3% | −10.7% | −14.5% | 0 |
|  | Δ Gamlastan | −11.5% | +13.0% | −52.0% | +4.2% | −9.5% | 0 |
| `finish/groups-500-gaps` | Base | 705.75 (689.12–730.86) | 1,417 | 3,254 | 1,305,810 | 796,176 | 0 |
|  | Opt | 622.22 (614.88–624.45) | 1,607 | 2,126 | 1,181,148 | 696,232 | 0 |
|  | Gamlastan | 466.72 (443.14–479.72) | 2,143 | 2,327 | 1,058,899 | 717,439 | 0 |
|  | Δ Base | −11.8% | +13.4% | −34.7% | −9.5% | −12.6% | 0 |
|  | Δ Gamlastan | +33.3% | −25.0% | −8.6% | +11.5% | −3.0% | 0 |
| `finish/two-signatures` | Base | 144.26 (142.97–149.98) | 6,932 | 946 | 222,509 | 71,703 | 0 |
|  | Opt | 124.10 (121.41–126.17) | 8,058 | 808 | 194,287 | 70,151 | 0 |
|  | Gamlastan | 108.94 (104.37–110.72) | 9,179 | 466 | 144,050 | 47,432 | 0 |
|  | Δ Base | −14.0% | +16.2% | −14.6% | −12.7% | −2.2% | 0 |
|  | Δ Gamlastan | +13.9% | −12.2% | +73.4% | +34.9% | +47.9% | 0 |
| `finish/encrypted-assertion` | Base | 1,161.24 (1,153.67–1,174.54) | 861 | 2,797 | 764,434 | 81,275 | 0 |
|  | Opt | 1,138.53 (1,133.39–1,168.32) | 878 | 2,668 | 736,108 | 81,275 | 0 |
|  | Gamlastan | 1,082.02 (1,076.70–1,137.95) | 924 | 1,992 | 569,336 | 62,362 | 0 |
|  | Δ Base | −2.0% | +2.0% | −4.6% | −3.7% | 0% | 0 |
|  | Δ Gamlastan | +5.2% | −5.0% | +33.9% | +29.3% | +30.3% | 0 |

### First login accepted from a new peer

| Case | Build | µs (range) | Ops/s | Allocs | Bytes | Peak B | Held B |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `finish-cold/rsa` | Base | 91.11 (90.97–94.53) | 10,976 | 701 | 143,079 | 53,912 | 0 |
|  | Opt | 88.40 (87.17–89.12) | 11,312 | 661 | 132,727 | 52,548 | 4,036 |
|  | Gamlastan | 71.40 (70.57–71.85) | 14,005 | 361 | 96,261 | 39,880 | 5,958 |
|  | Δ Base | −3.0% | +3.1% | −5.7% | −7.2% | −2.5% | +4,036 |
|  | Δ Gamlastan | +23.8% | −19.2% | +83.1% | +37.9% | +31.8% | −1,922 |
| `finish-cold/groups-100` | Base | 166.67 (164.44–170.85) | 6,000 | 1,030 | 351,127 | 191,079 | 0 |
|  | Opt | 154.52 (153.33–161.37) | 6,472 | 790 | 321,575 | 170,419 | 4,036 |
|  | Gamlastan | 148.24 (144.93–157.94) | 6,746 | 785 | 281,784 | 163,320 | 5,958 |
|  | Δ Base | −7.3% | +7.9% | −23.3% | −8.4% | −10.8% | +4,036 |
|  | Δ Gamlastan | +4.2% | −4.1% | +0.6% | +14.1% | +4.3% | −1,922 |
| `finish-cold/groups-500` | Base | 458.11 (453.29–461.76) | 2,183 | 2,243 | 1,149,008 | 681,728 | 0 |
|  | Opt | 414.87 (410.23–439.72) | 2,410 | 1,203 | 1,042,656 | 584,268 | 4,036 |
|  | Gamlastan | 450.74 (433.70–479.48) | 2,219 | 2,398 | 1,001,345 | 652,424 | 5,958 |
|  | Δ Base | −9.4% | +10.4% | −46.4% | −9.3% | −14.3% | +4,036 |
|  | Δ Gamlastan | −8.0% | +8.6% | −49.8% | +4.1% | −10.4% | −1,922 |
| `finish-cold/groups-500-block` | Base | 458.75 (456.69–461.98) | 2,180 | 2,244 | 1,162,056 | 691,452 | 0 |
|  | Opt | 426.21 (410.90–433.10) | 2,346 | 1,204 | 1,055,704 | 593,992 | 4,036 |
|  | Gamlastan | 454.60 (443.90–467.45) | 2,200 | 2,398 | 1,008,574 | 659,653 | 5,958 |
|  | Δ Base | −7.1% | +7.6% | −46.3% | −9.2% | −14.1% | +4,036 |
|  | Δ Gamlastan | −6.2% | +6.7% | −49.8% | +4.7% | −10.0% | −1,922 |
| `finish-cold/groups-500-gaps` | Base | 711.34 (690.85–731.99) | 1,406 | 3,254 | 1,305,810 | 796,176 | 0 |
|  | Opt | 645.97 (634.15–662.32) | 1,548 | 2,214 | 1,199,458 | 698,716 | 4,036 |
|  | Gamlastan | 476.09 (472.43–527.16) | 2,100 | 2,398 | 1,072,318 | 723,397 | 5,958 |
|  | Δ Base | −9.2% | +10.1% | −32.0% | −8.1% | −12.2% | +4,036 |
|  | Δ Gamlastan | +35.7% | −26.3% | −7.7% | +11.9% | −3.4% | −1,922 |
| `finish-cold/two-signatures` | Base | 144.73 (144.04–150.33) | 6,909 | 946 | 222,509 | 71,703 | 0 |
|  | Opt | 143.36 (141.31–147.18) | 6,975 | 896 | 212,597 | 72,635 | 4,036 |
|  | Gamlastan | 124.27 (122.04–126.20) | 8,047 | 537 | 157,469 | 51,838 | 5,958 |
|  | Δ Base | −0.9% | +1.0% | −5.3% | −4.5% | +1.3% | +4,036 |
|  | Δ Gamlastan | +15.4% | −13.3% | +66.9% | +35.0% | +40.1% | −1,922 |
| `finish-cold/encrypted-assertion` | Base | 1,156.57 (1,152.30–1,161.82) | 865 | 2,797 | 764,434 | 81,275 | 0 |
|  | Opt | 1,161.95 (1,150.46–1,176.24) | 861 | 2,756 | 754,418 | 85,311 | 4,036 |
|  | Gamlastan | 1,096.32 (1,085.90–1,151.75) | 912 | 2,061 | 582,243 | 68,320 | 5,958 |
|  | Δ Base | +0.5% | −0.5% | −1.5% | −1.3% | +5.0% | +4,036 |
|  | Δ Gamlastan | +6.0% | −5.6% | +33.7% | +29.6% | +24.9% | −1,922 |

### Complete login and logout

| Case | Build | µs (range) | Ops/s | Allocs | Bytes | Peak B | Held B |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `login/rsa` | Base | 1,176.79 (1,172.04–1,182.90) | 850 | 3,070 | 1,199,128 | 353,378 | 0 |
|  | Opt | 1,150.63 (1,140.29–1,157.17) | 869 | 2,944 | 1,170,940 | 353,378 | 0 |
|  | Gamlastan | 1,126.74 (1,101.61–1,162.34) | 888 | 2,242 | 1,080,202 | 355,803 | 0 |
|  | Δ Base | −2.2% | +2.3% | −4.1% | −2.4% | 0% | 0 |
|  | Δ Gamlastan | +2.1% | −2.1% | +31.3% | +8.4% | −0.7% | 0 |
| `login-cold/rsa` | Base | 1,184.69 (1,179.17–1,199.98) | 844 | 3,070 | 1,199,167 | 353,378 | 0 |
|  | Opt | 1,188.48 (1,165.52–1,218.30) | 841 | 3,030 | 1,188,828 | 353,377 | 4,036 |
|  | Gamlastan | 1,152.46 (1,117.34–1,176.69) | 868 | 2,311 | 1,093,082 | 355,803 | 5,958 |
|  | Δ Base | +0.3% | −0.3% | −1.3% | −0.9% | −0.000% | +4,036 |
|  | Δ Gamlastan | +3.1% | −3.0% | +31.1% | +8.8% | −0.7% | −1,922 |
| `login/two-signatures` | Base | 2,298.06 (2,276.06–2,308.47) | 435 | 5,326 | 1,922,116 | 353,379 | 0 |
|  | Opt | 2,273.95 (2,256.50–2,352.18) | 440 | 5,190 | 1,894,318 | 353,378 | 0 |
|  | Gamlastan | 2,215.21 (2,196.28–2,251.14) | 451 | 4,257 | 1,742,041 | 355,803 | 0 |
|  | Δ Base | −1.0% | +1.1% | −2.6% | −1.4% | −0.000% | 0 |
|  | Δ Gamlastan | +2.7% | −2.6% | +21.9% | +8.7% | −0.7% | 0 |
| `login/encrypted-assertion` | Base | 2,343.60 (2,309.01–2,374.81) | 427 | 5,477 | 2,029,791 | 353,378 | 0 |
|  | Opt | 2,313.57 (2,298.54–2,360.47) | 432 | 5,337 | 1,991,408 | 353,378 | 0 |
|  | Gamlastan | 2,205.38 (2,184.90–2,313.41) | 453 | 4,051 | 1,708,232 | 355,803 | 0 |
|  | Δ Base | −1.3% | +1.3% | −2.6% | −1.9% | 0% | 0 |
|  | Δ Gamlastan | +4.9% | −4.7% | +31.7% | +16.6% | −0.7% | 0 |
| `logout/post` | Base | 2,247.73 (2,226.28–2,295.05) | 445 | 5,139 | 1,349,371 | 45,999 | 0 |
|  | Opt | 2,221.56 (2,179.68–2,251.24) | 450 | 4,897 | 1,292,550 | 43,922 | 0 |
|  | Gamlastan | 2,158.11 (2,132.65–2,195.99) | 463 | 4,042 | 1,158,452 | 37,157 | 0 |
|  | Δ Base | −1.2% | +1.2% | −4.7% | −4.2% | −4.5% | 0 |
|  | Δ Gamlastan | +2.9% | −2.9% | +21.2% | +11.6% | +18.2% | 0 |
| `logout/redirect` | Base | 2,183.64 (2,182.18–2,221.51) | 458 | 4,109 | 1,812,402 | 355,686 | 0 |
|  | Opt | 2,200.33 (2,119.00–2,522.53) | 454 | 3,912 | 1,756,154 | 355,696 | 0 |
|  | Gamlastan | 2,117.53 (2,099.85–2,177.65) | 472 | 3,444 | 1,713,941 | 357,261 | 0 |
|  | Δ Base | +0.8% | −0.8% | −4.8% | −3.1% | +0.003% | 0 |
|  | Δ Gamlastan | +3.9% | −3.8% | +13.6% | +2.5% | −0.4% | 0 |

### Signed metadata, SOAP and incoming messages

| Case | Build | µs (range) | Ops/s | Allocs | Bytes | Peak B | Held B |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `metadata/verify` | Base | 86.26 (85.84–88.04) | 11,593 | 637 | 149,026 | 52,516 | 0 |
|  | Opt | 66.49 (66.06–68.50) | 15,040 | 530 | 129,673 | 49,829 | 0 |
|  | Gamlastan | 44.41 (44.12–46.70) | 22,519 | 204 | 63,629 | 23,251 | 0 |
|  | Δ Base | −22.9% | +29.7% | −16.8% | −13.0% | −5.1% | 0 |
|  | Δ Gamlastan | +49.7% | −33.2% | +159.8% | +103.8% | +114.3% | 0 |
| `metadata/verify-cold` | Base | 86.55 (86.09–88.64) | 11,555 | 637 | 149,026 | 52,516 | 0 |
|  | Opt | 86.66 (85.26–87.55) | 11,539 | 617 | 146,872 | 52,313 | 4,036 |
|  | Gamlastan | 60.44 (60.06–62.28) | 16,545 | 275 | 77,048 | 27,657 | 5,958 |
|  | Δ Base | +0.1% | −0.1% | −3.1% | −1.4% | −0.4% | +4,036 |
|  | Δ Gamlastan | +43.4% | −30.3% | +124.4% | +90.6% | +89.1% | −1,922 |
| `metadata/idp` | Base | 12.69 (12.54–12.89) | 78,816 | 193 | 40,733 | 20,848 | 0 |
|  | Opt | 12.68 (12.50–13.47) | 78,855 | 194 | 40,725 | 20,848 | 0 |
|  | Gamlastan | 3.19 (3.13–3.28) | 313,296 | 32 | 14,404 | 14,092 | 0 |
|  | Δ Base | −0.050% | +0.050% | +0.5% | −0.020% | 0% | 0 |
|  | Δ Gamlastan | +297.3% | −74.8% | +506.2% | +182.7% | +47.9% | 0 |
| `soap/rsa` | Base | 68.36 (67.30–69.26) | 14,628 | 305 | 80,770 | 34,193 | 0 |
|  | Opt | 46.82 (46.67–49.58) | 21,356 | 191 | 62,304 | 32,609 | 0 |
|  | Gamlastan | 50.39 (48.82–52.29) | 19,846 | 217 | 68,576 | 31,653 | 0 |
|  | Δ Base | −31.5% | +46.0% | −37.4% | −22.9% | −4.6% | 0 |
|  | Δ Gamlastan | −7.1% | +7.6% | −12.0% | −9.1% | +3.0% | 0 |
| `post/signatures-1` | Base | 88.52 (87.29–90.36) | 11,297 | 709 | 140,040 | 51,565 | 0 |
|  | Opt | 65.76 (65.58–66.48) | 15,207 | 579 | 110,558 | 47,861 | 0 |
|  | Gamlastan | 54.26 (53.68–54.94) | 18,429 | 283 | 81,807 | 34,076 | 0 |
|  | Δ Base | −25.7% | +34.6% | −18.3% | −21.1% | −7.2% | 0 |
|  | Δ Gamlastan | +21.2% | −17.5% | +104.6% | +35.1% | +40.5% | 0 |
| `post/signatures-2` | Base | 141.69 (140.43–142.27) | 7,058 | 954 | 218,932 | 68,870 | 0 |
|  | Opt | 119.10 (117.83–125.10) | 8,397 | 816 | 190,562 | 67,218 | 0 |
|  | Gamlastan | 104.72 (102.58–108.92) | 9,549 | 460 | 143,271 | 46,018 | 0 |
|  | Δ Base | −15.9% | +19.0% | −14.5% | −13.0% | −2.4% | 0 |
|  | Δ Gamlastan | +13.7% | −12.1% | +77.4% | +33.0% | +46.1% | 0 |
| `receive/post-signed` | Base | 72.35 (71.92–72.82) | 13,822 | 492 | 107,703 | 32,398 | 0 |
|  | Opt | 50.69 (50.17–51.19) | 19,727 | 367 | 78,488 | 30,437 | 0 |
|  | Gamlastan | 49.78 (49.14–50.58) | 20,090 | 227 | 72,264 | 30,674 | 0 |
|  | Δ Base | −29.9% | +42.7% | −25.4% | −27.1% | −6.1% | 0 |
|  | Δ Gamlastan | +1.8% | −1.8% | +61.7% | +8.6% | −0.8% | 0 |
| `receive/redirect-signed` | Base | 64.25 (63.11–64.42) | 15,564 | 339 | 132,887 | 79,149 | 0 |
|  | Opt | 42.67 (42.29–43.26) | 23,438 | 236 | 103,703 | 79,136 | 0 |
|  | Gamlastan | 36.86 (36.43–37.08) | 27,128 | 100 | 91,251 | 77,474 | 0 |
|  | Δ Base | −33.6% | +50.6% | −30.4% | −22.0% | −0.016% | 0 |
|  | Δ Gamlastan | +15.7% | −13.6% | +136.0% | +13.6% | +2.1% | 0 |

### Refusals

| Case | Build | µs (range) | Ops/s | Allocs | Bytes | Peak B | Held B |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `local-reject/tampered` | Base | 37.10 (36.26–38.00) | 26,952 | 317 | 72,650 | 47,308 | 0 |
|  | Opt | 22.91 (22.73–23.63) | 43,656 | 219 | 57,148 | 43,460 | 0 |
|  | Gamlastan | 11.89 (11.53–12.02) | 84,084 | 105 | 35,324 | 30,869 | 0 |
|  | Δ Base | −38.3% | +62.0% | −30.9% | −21.3% | −8.1% | 0 |
|  | Δ Gamlastan | +92.6% | −48.1% | +108.6% | +61.8% | +40.8% | 0 |
| `local-reject/missing-id` | Base | 38.11 (37.44–39.06) | 26,237 | 347 | 89,935 | 44,749 | 0 |
|  | Opt | 25.63 (25.39–26.42) | 39,022 | 256 | 75,647 | 40,981 | 0 |
|  | Gamlastan | 7.26 (7.00–7.43) | 137,750 | 70 | 22,087 | 19,630 | 0 |
|  | Δ Base | −32.8% | +48.7% | −26.2% | −15.9% | −8.4% | 0 |
|  | Δ Gamlastan | +253.0% | −71.7% | +265.7% | +242.5% | +108.8% | 0 |
| `local-reject/empty-id` | Base | 27.72 (26.98–28.22) | 36,075 | 222 | 53,164 | 32,597 | 0 |
|  | Opt | 14.76 (14.55–15.22) | 67,761 | 139 | 39,350 | 30,261 | 0 |
|  | Gamlastan | 3.25 (3.15–3.36) | 307,702 | 10 | 9,172 | 9,164 | 0 |
|  | Δ Base | −46.8% | +87.8% | −37.4% | −26.0% | −7.2% | 0 |
|  | Δ Gamlastan | +354.1% | −78.0% | +1290.0% | +329.0% | +230.2% | 0 |
| `reject/signature` | Base | 86.31 (85.49–87.49) | 11,587 | 504 | 151,450 | 51,565 | 0 |
|  | Opt | 63.10 (62.98–63.43) | 15,847 | 378 | 121,776 | 47,861 | 0 |
|  | Gamlastan | 51.43 (50.84–52.22) | 19,445 | 215 | 71,453 | 34,076 | 0 |
|  | Δ Base | −26.9% | +36.8% | −25.0% | −19.6% | −7.2% | 0 |
|  | Δ Gamlastan | +22.7% | −18.5% | +75.8% | +70.4% | +40.5% | 0 |
| `reject/replay` | Base | 88.11 (87.02–89.13) | 11,349 | 702 | 139,015 | 51,565 | 0 |
|  | Opt | 65.75 (65.15–66.34) | 15,210 | 572 | 109,533 | 47,861 | 0 |
|  | Gamlastan | 53.62 (53.26–54.47) | 18,649 | 270 | 80,570 | 34,076 | 0 |
|  | Δ Base | −25.4% | +34.0% | −18.5% | −21.2% | −7.2% | 0 |
|  | Δ Gamlastan | +22.6% | −18.4% | +111.9% | +35.9% | +40.5% | 0 |

### XML parsing alone

| Case | Build | µs (range) | Ops/s | Allocs | Bytes | Peak B | Held B |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `parse/rsa` | Base | 10.36 (10.25–10.65) | 96,499 | 115 | 22,017 | 17,283 | 0 |
|  | Opt | 10.47 (10.22–10.54) | 95,492 | 115 | 22,017 | 17,283 | 0 |
|  | Gamlastan | 4.40 (4.26–4.55) | 227,524 | 48 | 14,102 | 14,038 | 0 |
|  | Δ Base | +1.1% | −1.0% | 0% | 0% | 0% | 0 |
|  | Δ Gamlastan | +138.3% | −58.0% | +139.6% | +56.1% | +23.1% | 0 |
| `parse/groups-100` | Base | 15.31 (15.00–15.51) | 65,315 | 125 | 50,513 | 38,035 | 0 |
|  | Opt | 14.87 (14.84–15.94) | 67,237 | 125 | 50,513 | 38,035 | 0 |
|  | Gamlastan | 22.65 (21.89–23.52) | 44,145 | 163 | 94,584 | 78,480 | 0 |
|  | Δ Base | −2.9% | +2.9% | 0% | 0% | 0% | 0 |
|  | Δ Gamlastan | −34.3% | +52.3% | −23.3% | −46.6% | −51.5% | 0 |
| `parse/groups-500` | Base | 29.68 (29.29–30.71) | 33,690 | 127 | 136,529 | 102,547 | 0 |
|  | Opt | 30.00 (29.61–30.73) | 33,338 | 127 | 136,529 | 102,547 | 0 |
|  | Gamlastan | 94.52 (91.27–102.49) | 10,580 | 567 | 376,744 | 315,184 | 0 |
|  | Δ Base | +1.1% | −1.0% | 0% | 0% | 0% | 0 |
|  | Δ Gamlastan | −68.3% | +215.1% | −77.6% | −63.8% | −67.5% | 0 |
| `parse/groups-500-block` | Base | 29.60 (28.91–30.65) | 33,788 | 128 | 139,024 | 105,042 | 0 |
|  | Opt | 30.54 (29.75–30.86) | 32,740 | 128 | 139,024 | 105,042 | 0 |
|  | Gamlastan | 93.72 (91.93–98.45) | 10,670 | 567 | 381,352 | 319,792 | 0 |
|  | Δ Base | +3.2% | −3.1% | 0% | 0% | 0% | 0 |
|  | Δ Gamlastan | −67.4% | +206.8% | −77.4% | −63.5% | −67.2% | 0 |
| `parse/groups-500-gaps` | Base | 245.83 (244.32–246.96) | 4,068 | 1,138 | 215,042 | 122,561 | 0 |
|  | Opt | 248.23 (242.21–254.78) | 4,029 | 1,138 | 215,042 | 122,561 | 0 |
|  | Gamlastan | 96.06 (92.58–97.32) | 10,410 | 567 | 381,352 | 319,792 | 0 |
|  | Δ Base | +1.0% | −1.0% | 0% | 0% | 0% | 0 |
|  | Δ Gamlastan | +158.4% | −61.3% | +100.7% | −43.6% | −61.7% | 0 |
| `parse/signatures-1` | Base | 10.32 (9.11–10.39) | 96,889 | 109 | 19,734 | 15,752 | 0 |
|  | Opt | 9.65 (9.32–10.40) | 103,589 | 109 | 19,734 | 15,752 | 0 |
|  | Gamlastan | 4.10 (4.00–4.24) | 243,868 | 45 | 13,396 | 13,332 | 0 |
|  | Δ Base | −6.5% | +6.9% | 0% | 0% | 0% | 0 |
|  | Δ Gamlastan | +135.4% | −57.5% | +142.2% | +47.3% | +18.2% | 0 |
| `parse/signatures-2` | Base | 11.91 (11.81–12.15) | 83,933 | 139 | 26,693 | 20,359 | 0 |
|  | Opt | 12.20 (12.02–12.80) | 81,947 | 139 | 26,693 | 20,359 | 0 |
|  | Gamlastan | 5.33 (5.31–5.34) | 187,730 | 45 | 17,476 | 17,412 | 0 |
|  | Δ Base | +2.4% | −2.4% | 0% | 0% | 0% | 0 |
|  | Δ Gamlastan | +129.1% | −56.3% | +208.9% | +52.7% | +16.9% | 0 |
| `parse/two-signatures` | Base | 13.71 (13.39–13.87) | 72,941 | 147 | 29,090 | 22,164 | 0 |
|  | Opt | 13.54 (13.36–13.86) | 73,849 | 147 | 29,090 | 22,164 | 0 |
|  | Gamlastan | 5.64 (5.62–5.94) | 177,402 | 48 | 18,294 | 18,230 | 0 |
|  | Δ Base | −1.2% | +1.2% | 0% | 0% | 0% | 0 |
|  | Δ Gamlastan | +140.2% | −58.4% | +206.2% | +59.0% | +21.6% | 0 |

### Starting with the bounded saml-rs tree

The provider still parses the original bytes. Gamlastan has no corresponding stage in this adapter.

| Case | Build | µs (range) | Ops/s | Allocs | Bytes | Peak B | Held B |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `verify-tree/rsa` | Base | 68.79 (67.56–69.68) | 14,537 | 316 | 80,739 | 33,545 | 0 |
|  | Opt | 46.37 (46.13–46.72) | 21,564 | 192 | 60,617 | 29,697 | 0 |
|  | Δ Base | −32.6% | +48.3% | −39.2% | −24.9% | −11.5% | 0 |
| `verify-tree/groups-100` | Base | 128.97 (127.78–130.79) | 7,754 | 530 | 198,070 | 135,820 | 0 |
|  | Opt | 96.94 (96.74–101.34) | 10,316 | 205 | 158,652 | 112,676 | 0 |
|  | Δ Base | −24.8% | +33.0% | −61.3% | −19.9% | −17.0% | 0 |
| `verify-tree/groups-500` | Base | 375.92 (362.28–383.79) | 2,660 | 1,341 | 667,247 | 504,117 | 0 |
|  | Opt | 301.63 (294.48–310.49) | 3,315 | 216 | 551,029 | 404,173 | 0 |
|  | Δ Base | −19.8% | +24.6% | −83.9% | −17.4% | −19.8% | 0 |
| `verify-tree/groups-500-block` | Base | 366.94 (357.10–373.98) | 2,725 | 1,341 | 671,983 | 508,853 | 0 |
|  | Opt | 307.39 (297.59–319.84) | 3,253 | 216 | 555,765 | 408,909 | 0 |
|  | Δ Base | −16.2% | +19.4% | −83.9% | −17.3% | −19.6% | 0 |
| `verify-tree/groups-500-gaps` | Base | 391.08 (383.86–402.11) | 2,557 | 1,341 | 735,727 | 572,597 | 0 |
|  | Opt | 316.39 (313.28–326.64) | 3,161 | 216 | 619,509 | 472,653 | 0 |
|  | Δ Base | −19.1% | +23.6% | −83.9% | −15.8% | −17.5% | 0 |
| `verify-tree/signatures-1` | Base | 69.25 (67.81–70.40) | 14,441 | 323 | 89,616 | 32,401 | 0 |
|  | Opt | 45.72 (45.45–45.91) | 21,874 | 193 | 60,134 | 28,697 | 0 |
|  | Δ Base | −34.0% | +51.5% | −40.2% | −32.9% | −11.4% | 0 |
| `verify-tree/signatures-2` | Base | 115.63 (114.29–118.38) | 8,648 | 490 | 141,472 | 42,220 | 0 |
|  | Opt | 91.96 (90.35–93.03) | 10,874 | 352 | 113,102 | 40,568 | 0 |
|  | Δ Base | −20.5% | +25.7% | −28.2% | −20.1% | −3.9% | 0 |
| `verify-tree/two-signatures` | Base | 115.39 (114.06–119.19) | 8,666 | 482 | 132,342 | 43,208 | 0 |
|  | Opt | 92.40 (92.18–92.70) | 10,823 | 355 | 113,524 | 41,656 | 0 |
|  | Δ Base | −19.9% | +24.9% | −26.3% | −14.2% | −3.6% | 0 |
