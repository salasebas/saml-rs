# Peak heap during signed response issuance

For a signed response with 500 groups, saml-rs reduced peak live heap by
**40.1%**, from **1,141,687 to 684,068 bytes**. That is
23.2% below the 890,324 B measured for Gamlastan 0.12.0 in the same run.
The peak came while the signature provider was preparing key information.
The public API and wire format are unchanged. Timings are preliminary.

[Issuance](#issuance) · [Login](#complete-login) · [Acceptance](#response-acceptance) ·
[Requests](#request-construction) · [Logout](#complete-logout) · [Other writers](#other-writers)

## Main results

Before and Opt are saml-rs. The last three columns compare Opt with Before.
The [full tables](#how-to-read-the-new-results) include timing ranges,
operations per second, allocation counts, total bytes, bytes at return
for issuance and both sets of differences.

| Case | Before peak (B) | Opt peak (B) | Gamlastan peak (B) | Peak change | Total byte change | Time change |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `issue/groups-500` | 1,141,687 | 684,068 | 890,324 | −40.1% | −15.7% | −0.8% |
| `issue/groups-100` | 275,303 | 166,884 | 211,812 | −39.4% | −11.3% | −2.3% |
| `issue/rsa` | 48,780 | 35,041 | 39,307 | −28.2% | −2.2% | −1.0% |
| `issue/two-signatures` | 67,193 | 53,160 | 57,396 | −20.9% | −1.5% | +0.1% |
| `issue/two-signatures-groups-500` | 1,160,442 | 728,249 | 1,000,016 | −37.2% | −11.5% | −2.3% |
| `issue/encrypted-assertion` | 80,438 | 65,661 | 74,636 | −18.4% | −7.8% | −1.3% |
| `issue/encrypted-groups-500` | 1,684,228 | 1,203,011 | 1,245,369 | −28.6% | −25.0% | −0.8% |
| `login/groups-500` | 1,141,913 | 810,322 | 961,753 | −29.0% | −11.1% | −0.1% |
| `login/two-signatures-groups-500` | 1,160,668 | 849,487 | 1,071,373 | −26.8% | −11.1% | −0.3% |
| `login/encrypted-groups-500` | 1,684,454 | 1,418,807 | 1,548,120 | −15.8% | −11.6% | −0.5% |

The nine peak readings for each implementation agreed on the 500-group
case. Opt allocated 607,769 B less in total than Before and made eight
fewer allocations. Compared with Gamlastan it allocated 311,901 B less
but made 249 more allocations.

Across the 34 cases, the median peak fell in 21 and stayed the same in 11.
The two increases were 3 B for Redirect logout and 11 B for Redirect NameID
management. Both ranges overlapped. Neither path embeds an XML signature.
With small responses and 100 groups the full login still peaks around
353 kB, before issuance, during the Redirect request exchange.

The SP allocated more total bytes for encrypted assertions, NameIDs and
attributes. In `finish/encrypted-groups-500` it traded 127,165 B more
allocated for 265,429 B less at peak. The complete encrypted login still
saved 1,355,989 B in total. Accepting encrypted attributes costs 8,551 B
more with no change to the peak. Redirect logout also recorded 476 B more
in total, within the variation of these runs.

Opt had a lower peak than Gamlastan in 20 of 24 shared cases. The exceptions
were POST and SOAP logout, accepting the small encrypted assertion and
accepting the signed response with 500 groups. Opt allocated more total
bytes in 18 shared cases and made more allocations in 22.

### Preliminary timing and regressions

The 500-group median was 1,672.82 µs before and 1,659.83 µs with Opt
(598 and 602 operations/s). Gamlastan took 1,730.82 µs (578 operations/s).
The ranges overlap. A single timing round cannot establish a repeatable
speedup. The separate instrumented run below even reversed the order.

Four medians rose against Before. Rendering an existing HTML form went
from 7.33 to 8.00 µs (+9.1%). The renderer was unchanged, both builds
allocated the same amount, and the ranges overlapped. The smaller increases
were 0.3% when accepting encrypted attributes, 0.1% when issuing the small
two-signature response and 0.1% when building a signed POST request.
Against Gamlastan the large encrypted login took 6.4% longer even though
Opt issued the encrypted response 3.6% faster.

## Which buffers overlapped

For a signed POST with 500 groups, the IdP receives 71,405 B of freshly
cloned input in 513 allocations. Before, the writer finished with 93,856 B
of XML in a 157,696 B buffer. Finalization copied those 93,856 B. The
signature template took 95,763 B. Bergshamra copied it again. After the
digest, its 4 KiB reserve grew the last buffer to 191,526 B. The original
writer buffer, the finalizer's copy, the borrowed template, the attributes
and the provider's working XML all survived into key information processing.

These are net bytes above the start of one `issue/groups-500` call.
Live bytes refer to the end of each stage. Peak bytes are the maximum live
bytes during that stage, including the starting value.

| Stage | Before live | Before peak | Opt live | Opt peak |
| --- | ---: | ---: | ---: | ---: |
| Input received | 71,405 | 71,405 | 71,405 | 71,405 |
| Response written | 229,267 | 309,163 | 157,879 | 309,163 |
| Target checked and signature template ready | 403,955 | 433,933 | 238,711 | 268,689 |
| Template in the provider | 520,087 | 520,087 | 158,231 | 238,711 |
| Reference digest | 849,905 | 922,223 | 488,049 | 560,367 |
| SignedInfo canonicalized | 946,248 | 961,456 | 488,629 | 503,837 |
| Signature computed | 946,033 | 953,430 | 488,414 | 495,811 |
| KeyValue processed | 521,601 | 1,141,687 | 97,812 | 684,068 |
| Provider returned | 521,601 | 1,046,312 | 97,812 | 622,523 |
| POST field encoded | 453,622 | 521,601 | 224,538 | 224,538 |
| Public result returned | 128,368 | 453,622 | 128,368 | 224,538 |
| Result dropped | 0 | 128,368 | 0 | 128,368 |

On entry to key information processing, live bytes fell from 616,976 to
159,357. The provider added **524,711 B** at peak in both runs. Five changes
account for the entire 457,619 B difference.

| Storage no longer live at the peak | Bytes |
| --- | ---: |
| Rendered attributes | 71,388 |
| Copy made by the finalizer | 93,856 |
| Separate XML with the signature template | 95,763 |
| Provider buffer after growth, now replaced by the original writer buffer | 191,526 |
| Temporary strings and collections used to build the template | 5,086 |
| **Total** | **457,619** |

The original writer buffer counts once on each side. Before, the provider
had its own additional buffer. Opt gives it the writer buffer directly.

The [signer](../src/crypto/sign.rs) now takes ownership of the XML. It
still parses it under the same limits, resolves the target ID, checks the
prefix and includes the namespaces needed by QName-valued `xsi:type`
attributes. It releases the tree, inserts the template in the existing
string and passes that string to `sign_owned`. Both signatures use the same
path. Signed requests, logout, SOAP and metadata use it too.

The [IdP](../src/idp.rs) releases the attribute collection when rendering
finishes. The [POST builder](../src/browser/outbound.rs) moves Base64 into
the form after checking the binding and signature fields. This saves a
128,204 B copy after signing, so it reduces total allocation without moving
the peak. In that case, the signed saml-rs XML is 96,151 B. The API
returns 128,368 B of live allocations, of which 128,204 B are Base64.
Gamlastan returns 128,092 B of Base64 for 96,067 B of signed XML.
The resulting difference is 276 B at return. Both libraries peak during
`KeyValue` processing.

In Bergshamra 0.12.3, `bergshamra-dsig/src/sign.rs:34–57` implements
`sign` by cloning and calling `sign_owned`. Lines 256–260 reserve space for
replacements. Lines 580–604 and 2456–2550 show why the peak still falls in
the key information stage. To fill a possible `KeyValue`, the provider
parses the signed XML and returns another owned string even when that
placeholder is absent. The current template supplies the certificate.
The provider does the same search for `DEREncodedKeyValue` in a later pass.

### Encryption and acceptance

With 500 groups, the original encryption call starts with two copies of the
response, the bounded tree, the input attributes and 93,427 B of standalone
assertion XML occupying 186,752 B. The [fragment writer](../src/xml/fragment.rs)
sizes the element and its inherited namespace declarations together, using
the already escaped URI lengths. Reserving only when appending the rest
of the element lowered the peak just as much but allocated 93,376 B more
in total for this case. Building the namespace text first and inserting the
tag name later cost four more calls and 174 B extra.

The [encryptor](../src/crypto/enc/encrypt.rs) saves the two enclosing slices
with the `EncryptedAssertion` tags and releases the input XML before calling
the same recipient selection and encryption code. It drops the standalone
assertion as soon as the ciphertext is available and wraps that ciphertext
in place. When all three steps apply, the IdP signs the assertion,
encrypts it and then signs the response.

The encryption call started with **575,861 B** live before and **94,644 B**
in Opt. The same 1,108,367 B rise inside the provider set the peak in
both runs. This accounts for the entire 481,217 B saving.

The ciphertext, its Base64 encoding and the serialized template coexist
while Bergshamra wraps the session key. In Opt the peak came when
`replacen` inserted that wrapped key. See
`bergshamra-enc-0.12.3/src/encrypt.rs:19–80,170–179,310–341`.
Gamlastan reached its peak later, while processing `KeyValue` for the
signature on the encrypted response.

| Opt, 500 groups | String or bytes (B) | Capacity (B) | Live (B) | Stage peak (B) |
| --- | ---: | ---: | ---: | ---: |
| Standalone assertion ready for encryption | 93,427 | 93,427 | 94,644 | 252,759 |
| AES-GCM output | 93,455 | 93,455 | 205,281 | 298,724 |
| Base64 ciphertext | 124,608 | 124,608 | 329,889 | 329,889 |
| Serialized `CipherValue` | 124,645 | 249,252 | 579,157 | 703,783 |
| Template with ciphertext | 126,708 | 126,708 | 705,865 | 705,865 |
| Template copy for key wrapping | 126,708 | 126,708 | 1,066,205 | 1,066,205 |
| Session key wrapped | 126,708 | 126,708 | 1,071,381 | 1,076,973 |
| Wrapped key inserted | 127,052 | 127,052 | 1,072,465 | 1,203,011 |

In a complete encrypted login the original peaks were only 218 B apart.
Issuance reached 1,684,454 B and the SP reached 1,684,236 B during
decryption. Improving only issuance left the second peak intact. The
[receiver](../src/flow/embedded.rs) can release the outer tree once it
knows whether the response also contains a plaintext assertion. It still
checks the required signature on that assertion after decrypting. The
decrypted XML goes through the same parser limits and profile checks. The
[optional schema validator](../src/schema.rs) still runs if configured.

The canonical XML wrapper includes any sibling `EncryptedKey` and still
excludes processing instructions. It is read-only during decryption.
Converting it to `Box<str>` releases the spare capacity before the
provider allocates plaintext. In an isolated 500-group acceptance trial,
dropping the outer tree reduced the peak from 1,510,746 to 1,372,314 B.
The 127,165 B wrapper occupied 254,162 B. Compacting it took one extra
127,165 B allocation and reduced the peak to 1,245,317 B. Both here and
in the complete encrypted login, the provider hit the new peak while
splicing the plaintext into the wrapper
(`bergshamra-enc-0.12.3/src/decrypt.rs:83`). With a small encrypted assertion, the
same change cost 5,101 B in total and saved 938 B at peak after releasing
the tree.

Reserving the source span before canonicalizing was less reliable. The
inherited namespaces made the result larger than the input. Rounding
the hint up to a power of two cut cumulative allocation but used 1,249,224 B
at peak in the large trial and 66,955 B in the small one, versus 63,969 B
after compaction. A source span can also include comments and instructions
that will be absent from the result.

### Alternative layouts

These trials keep the attributes and the old POST builder to isolate XML
ownership. Their figures are separate from the full comparison.

| Signed POST, 500 groups | Peak net bytes | Total bytes |
| --- | ---: | ---: |
| Before | 1,141,687 | 3,862,360 |
| Move only the template | 1,045,924 | 3,767,109 |
| Drop the input and build a new template | 792,084 | 3,673,253 |
| Insert into the existing XML | 758,254 | 3,382,817 |
| Reserve just the template before inserting | 758,254 | 3,382,817 |
| Build a new template with 4 KiB spare | 700,417 | 3,482,676 |
| Resize the input for the template plus 4 KiB | 700,417 | 3,482,676 |
| Shrink to length first, then reserve the template plus 4 KiB | 700,417 | 3,576,532 |

- Giving only the template to `sign_owned` saves one copy. Freeing the
  original XML before signing saves more. In-place insertion also avoids
  allocating a second full template.
- Matching the provider's internal 4 KiB reserve reduced peak bytes again.
  It increased cumulative allocation and left the peak of the full login
  unchanged. The provider does not promise that reserve in its API.
- Signing a mutable provider document and serializing it again reordered
  namespace and attribute declarations in signed metadata. With 500 groups
  the trial also made 9,206 allocations instead of 4,706 for the same
  path with in-place insertion. The root-only enveloped helper inserts
  before the issuer and cannot express the same transforms and inclusive
  prefix lists.
- Building a separate final XML string around the encrypted data gave the
  same peak as reusing the returned ciphertext. It cost about 128 kB extra
  in cumulative allocation for 500 groups.

### Sensitivity to the number of groups

We ran the signed issuance benchmark with 45 group counts from zero to
1,024, including counts near buffer growth boundaries. Each point is the
median of three heap measurements per layout. The selected ownership changes
cut peak bytes by 22.6% to 42.0% across those inputs and reduced cumulative
bytes in every case.

Starting the writer with 2 KiB reduced peak bytes further at 31 sizes but
raised them at 14. It shifted the points where the buffer grows. A 4 KiB
start gave the same peaks as 2 KiB for RSA with 0, 100 and 500 groups.
Reserving exactly the signature length as well improved the small
case but increased cumulative bytes for two signatures at 500 groups by
about 47 kB compared with Opt.

| Group values | Before peak (B) | Opt peak (B) | Opt with 2 KiB start (B) |
| ---: | ---: | ---: | ---: |
| 0 | 48,780 | 35,041 | 41,569 |
| 100 | 275,303 | 166,884 | 160,228 |
| 350 | 787,063 | 460,394 | 512,618 |
| 500 | 1,141,687 | 684,068 | 657,444 |
| 800 | 1,711,727 | 992,208 | 1,096,656 |
| 1,024 | 2,318,143 | 1,403,072 | 1,349,824 |

### Time spent signing

A separate build placed monotonic timers around the same phases, without
counting allocations. Each value is the median of 101 calls for 500 groups.
Rendering in Opt includes releasing the attributes. These diagnostics were
run separately, so the [uninstrumented measurements](#issuance) below are the basis
for comparing latency. Phase medians need not add up to the whole call.

| Interval | Before (µs) | Opt (µs) |
| --- | ---: | ---: |
| Render | 23.00 | 26.58 |
| Bounded parse and template preparation | 36.58 | 36.71 |
| Provider XML parse | 72.83 | 75.12 |
| Reference digest stage | 160.25 | 158.67 |
| Updated XML and SignedInfo | 115.96 | 118.08 |
| RSA signing stage | 1,019.17 | 1,043.58 |
| Key information | 237.29 | 243.25 |
| Base64 | 24.04 | 22.38 |
| Whole call | 1,724.12 | 1,750.12 |

The RSA interval starts with the canonicalized `SignedInfo` and includes
key conversion, signing and preparation of the signature replacement.
There are two such intervals for two signatures. A 101-fold increase in
throughput would allow about 17 µs for the **entire** single-signature
call. Reusing buffers cannot remove the required signing work.
[Inserting the template](https://doc.rust-lang.org/std/string/struct.String.html#method.insert_str)
still moves the suffix of the XML. The provider still parses and
canonicalizes the signed input.

### Compatibility checks

In separate local copies, a deterministic ID sequence and the fixture
clock made the output reproducible. The before and after builds emitted
the same bytes for all 17 samples (346,148 B). They included signed and
unsigned requests, signed responses with both group counts, two signatures,
SimpleSign, logout via POST, Redirect and SOAP, and signed metadata. Normal
runs used fresh IDs. Encrypted and ECDSA messages were validated by their
signatures, recovered contents and correlation instead of byte comparison.
The tests also exercise escaping, namespace bindings, required signatures,
mixed assertions, rejected algorithms and tampered ciphertext.

As a separate interoperability check, xmlsec1 1.3.13 with OpenSSL verified
18 signatures on 14 responses across both builds. Changing one group
invalidated both signatures on a two-signature response. The tool recovered
the expected NameID and every attribute in four encrypted responses and
rejected changed ciphertext in both builds. The check verified the signature
and matched the recipient certificate exactly before passing the one
fixture private key to xmlsec1. Its default lookup could not select that key,
so only this local decryption check used `--lax-key-search`.

The existing interoperability tests also passed with Crewjam 0.6.3 for
SimpleSign, python3-saml 1.16.0 for Redirect logout during certificate
rotation and PySAML2 7.5.5 for signed SOAP logout.

## Run conditions

We measured local operations on an Apple M5 Pro (18 cores, 48 GiB)
on December 18, 2026, with macOS 26.7.3, aarch64 and Rust and Cargo 1.99.1. The [benchmark
workspace](Cargo.toml) used the locked release build, the system allocator,
saml-rs 0.9.0 with `crypto-bergshamra` and `serde`, and Gamlastan 0.12.0.
Both libraries used
Bergshamra 0.12.3, Uppsala 0.12.3, Kryptering 0.8.3 and RustCrypto.
`crypto-bergshamra` includes the legacy, post-quantum and PKCS#11 features.
The measured RSA signatures use SHA-256 and the same local test keys.

- **Before** uses the library at `6c3ed96d6`. The library and lockfiles
  are identical at `33883a01b`. Before and Opt use the same [benchmark
  sources](benches/sso) at `6aa22958d`, including the SOAP logout
  endpoints. The extra metadata can affect setup. The original harness
  on the same revision also measured a 1,141,687 B peak for
  `issue/groups-500`.
- **Opt** uses the library at `d6a07dba1`. **Gamlastan** runs in the
  Before binary. Its code, dependencies and fixtures stay fixed.
- Timing is preliminary. Criterion 0.7.0 used a 300 ms warm-up, a 1 s
  measurement target, 30 samples and 5,000 resamples. We completed one
  round, testing Before, Opt and Gamlastan in that order within each of
  four groups of cases. The last group had no Gamlastan adapter. Each
  sample divides elapsed time by its iteration count. We report the median
  and minimum–maximum of the 30 per-operation times. Operations/s is the
  reciprocal of the median time before rounding. We did not measure
  variation between rounds or control for order effects.
- Separate binaries with `allocation-counter` 0.8.1 measured nine operations
  per case in three processes. Each heap cell gives the median and, when it
  varied, the minimum and maximum. The [counter][allocation] tracks calls
  and bytes requested on the calling thread. Peak net bytes measure the
  largest rise in live bytes above the start of the call. They exclude
  previously allocated inputs, the stack, allocator overhead and other
  threads. They do not measure process RSS. Reallocation can count both
  the old and new buffers.
- A separate instrumented run sampled live bytes after the operation returned
  and immediately after dropping the result. Every issuance case returned to
  zero. In the 500-group case, the maximum across sampling intervals
  reproduced the peak in the allocation runs. The form and its Base64 value
  are built **after** the issuance peak. Subtracting the returned size from
  the peak would understate temporary memory.
- Builds and measurements ran sequentially. Each batch reserved the host
  against other participating jobs and waited for three low-load samples.
  A CPU sampler checked for other compiler, test and benchmark activity
  every 400 ms for timings and 150 ms for heap runs. We discarded and
  retried interrupted processes. Frequency changes, OS scheduling, fresh
  IDs and randomized cryptography still add variation. Ranges describe
  the observed variation within a run.

[allocation]: https://docs.rs/allocation-counter/0.8.1/allocation_counter/struct.AllocationInfo.html

### What the peers do

The [saml-rs adapter](benches/sso/login.rs) creates an accepted request and
a user with three attributes. Group cases add a fourth attribute with 100
or 500 ordered values. Both implementations use the same user, keys, time
for response creation, 300 s lifetime and correlated request ID for issuance.
An untimed exchange checks the returned user, ordered values and signature
coverage. Encrypted cases use AES-256-GCM and RSA-OAEP with SHA-256 and
MGF1-SHA256. The encrypted assertion is inside a signed response. The
two-signature cases sign the assertion first, then the enclosing response.

- `issue` includes the clone of the assertion consumed by saml-rs. It returns
  an owned POST form and message state. Rendering the HTML is separate.
  The [Gamlastan adapter](benches/sso/reference.rs) borrows prepared
  `ResponseOptions` and returns Base64. Gamlastan 0.12.0 clones the attributes
  in `src/profiles/sso/idp.rs:331–401`. Its signing path inserts a template
  after the issuer and calls `sign_enveloped_owned` (lines 773–855).
  `src/crypto/signer.rs:312–318` tries streaming first. The large signed
  fixtures reached Bergshamra's owned signer in the trace.
- The [encrypted adapter](benches/sso/encryption.rs) prepares Gamlastan's
  recipient and explicit OAEP template outside the measurement. It builds
  the standalone assertion, encrypted wrapper and signed response inside
  the call. saml-rs selects the recipient and builds its template inside
  issuance. The two adapters keep different intermediate strings alive.
- `login` includes the Redirect request, IdP receipt, response and SP
  acceptance. Gamlastan clones its options to set the new request ID.
  saml-rs copies form fields for the receiving API. `finish` starts from
  a prepared saml-rs POST and a pending request. Both check the same signed
  fixture within a process. The generated XML varies between processes.
  Replay state is fresh. The clock adjustment and validation differences
  described in the [comparison limits](README.md#comparison-limits) apply.
- `request` includes pending state and POST fields in saml-rs. The
  [Gamlastan request and logout adapter](benches/sso/requests.rs) also
  checks the returned messages. SOAP logout signs each message and passes
  it through the envelope. These rows exclude network and TLS. An em dash
  marks a missing matching adapter. It says nothing about library support.

## Reproduce

Use an idle machine. Copy this revision’s benchmark harness onto the
baseline and run each case separately. This example selects the largest
single-signature group case. Change the filter to a case name below to
repeat another comparison.

```sh
base=$(mktemp -d)
git archive 6c3ed96d6 | tar -x -C "$base"
git archive HEAD benchmarks/benches | tar -x -C "$base"
case_name=issue/groups-500
for manifest in "$base/benchmarks/Cargo.toml" benchmarks/Cargo.toml
do
    cargo bench --locked --manifest-path "$manifest" --bench sso --no-run
    cargo bench --locked --manifest-path "$manifest" --bench sso --features allocations --no-run
done

run_case() {
    cargo bench --locked --manifest-path "$1" --bench sso -- \
        --noplot --warm-up-time 0.3 --measurement-time 1 --sample-size 30 \
        --nresamples 5000 "^$case_name/$2$"
}

run_case "$base/benchmarks/Cargo.toml" saml-rs
run_case benchmarks/Cargo.toml saml-rs
run_case "$base/benchmarks/Cargo.toml" gamlastan

for manifest in "$base/benchmarks/Cargo.toml" benchmarks/Cargo.toml
do
    cargo bench --locked --manifest-path "$manifest" --bench sso \
        --features allocations -- --test "^$case_name/"
done
```

Save Criterion’s `new/estimates.json` after each run and use
`median.point_estimate` in nanoseconds. The range comes from dividing
`times` by `iters` in `new/sample.json`. Repeat the heap commands three
times. Each `heap` line lists the case, allocation count, total bytes and
peak net bytes. The extra probes for phase boundaries and returned bytes
were confined to diagnostic builds.

## Historical results

The earlier [timings](RESULTS.md) and [heap data](MEMORY.md) recorded
saml-rs at `622da310e` and Gamlastan 0.12.0 from a previous campaign.
They motivated the comparison. None of the deltas below uses those runs.

| Issuance | Library | Time (µs) | Allocations | Total bytes | Peak net bytes |
| --- | --- | ---: | ---: | ---: | ---: |
| 100 groups | saml-rs | 1,264.35 | 3,680 | 1,333,657 | 275,303 |
| 100 groups | Gamlastan | 1,286 | 2,425 | 1,167,300 | 211,812 |
| 500 groups | saml-rs | 2,083.23 | 9,310 | 4,116,798 | 1,141,687 |
| 500 groups | Gamlastan | 1,921 | 4,457 | 3,566,492 | 890,324 |

The 500-group peak reproduced exactly at the new baseline. The [parser
changes](XML.md) already reduced the allocation count before this work.
The old gap in calls is therefore a poor estimate of what this change saved.

## How to read the new results

All measurements below are new. Timings cover one round. Deltas are
`100 × (Opt / comparison − 1)` on unrounded medians. Negative means less time,
fewer calls or fewer bytes. Positive means more operations per second for
throughput. A range gives the minimum and maximum. The bytes at return come
from a single diagnostic call. They can vary with the signature length.

## Issuance

### `issue/rsa`

| Metric | Before | Opt | Gamlastan | Opt vs before | Opt vs Gamlastan |
| --- | ---: | ---: | ---: | ---: | ---: |
| Time (µs) | 1,048.37 [1,034.36–1,137.01] | 1,037.46 [1,022.21–1,054.67] | 1,023.38 [1,014.10–1,041.00] | −1.0% | +1.4% |
| Operations/s | 954 | 964 | 977 | +1.1% | −1.4% |
| Allocations | 2,126 [2,126–2,128] | 2,120 [2,120–2,128] | 1,872 | −0.3% | +13.2% |
| Total bytes | 605,058 [605,058–605,570] | 591,546 [591,546–593,594] | 558,331 | −2.2% | +5.9% |
| Peak net bytes | 48,780 | 35,041 | 39,307 | −28.2% | −10.9% |
| Bytes at return | 6,304 | 6,304 | 6,028 | 0% | +4.6% |

### `issue/groups-100`

| Metric | Before | Opt | Gamlastan | Opt vs before | Opt vs Gamlastan |
| --- | ---: | ---: | ---: | ---: | ---: |
| Time (µs) | 1,188.11 [1,167.05–1,564.79] | 1,160.93 [1,151.12–1,186.60] | 1,167.07 [1,150.92–1,188.75] | −2.3% | −0.5% |
| Operations/s | 842 | 861 | 857 | +2.3% | +0.5% |
| Allocations | 2,684 [2,684–2,686] | 2,678 [2,676–2,680] | 2,425 [2,425–2,429] | −0.2% | +10.4% |
| Total bytes | 1,276,163 [1,276,163–1,276,675] | 1,132,506 [1,131,994–1,133,018] | 1,167,300 [1,167,300–1,168,324] | −11.3% | −3.0% |
| Peak net bytes | 275,303 | 166,884 | 211,812 | −39.4% | −21.2% |
| Bytes at return | 30,768 | 30,768 | 30,492 | 0% | +0.9% |

### `issue/groups-500`

| Metric | Before | Opt | Gamlastan | Opt vs before | Opt vs Gamlastan |
| --- | ---: | ---: | ---: | ---: | ---: |
| Time (µs) | 1,672.82 [1,645.67–1,719.95] | 1,659.83 [1,626.06–2,042.31] | 1,730.82 [1,705.75–1,759.17] | −0.8% | −4.1% |
| Operations/s | 598 | 602 | 578 | +0.8% | +4.3% |
| Allocations | 4,714 [4,714–4,720] | 4,706 [4,706–4,708] | 4,457 [4,455–4,459] | −0.2% | +5.6% |
| Total bytes | 3,862,360 [3,862,360–3,863,896] | 3,254,591 [3,254,591–3,255,103] | 3,566,492 [3,565,980–3,567,004] | −15.7% | −8.7% |
| Peak net bytes | 1,141,687 | 684,068 | 890,324 | −40.1% | −23.2% |
| Bytes at return | 128,368 | 128,368 | 128,092 | 0% | +0.2% |

### `issue/two-signatures`

| Metric | Before | Opt | Gamlastan | Opt vs before | Opt vs Gamlastan |
| --- | ---: | ---: | ---: | ---: | ---: |
| Time (µs) | 2,093.01 [2,064.29–2,174.30] | 2,095.59 [2,053.89–2,205.18] | 2,060.38 [2,047.55–2,113.73] | +0.1% | +1.7% |
| Operations/s | 478 | 477 | 485 | −0.1% | −1.7% |
| Allocations | 4,137 [4,137–4,139] | 4,128 [4,128–4,134] | 3,717 [3,715–3,721] | −0.2% | +11.1% |
| Total bytes | 1,248,510 [1,248,510–1,249,022] | 1,229,611 [1,229,611–1,231,147] | 1,159,930 [1,159,418–1,160,954] | −1.5% | +6.0% |
| Peak net bytes | 67,193 | 53,160 | 57,396 | −20.9% | −7.4% |
| Bytes at return | 9,364 | 9,364 | 8,996 | 0% | +4.1% |

### `issue/encrypted-assertion`

| Metric | Before | Opt | Gamlastan | Opt vs before | Opt vs Gamlastan |
| --- | ---: | ---: | ---: | ---: | ---: |
| Time (µs) | 1,129.32 [1,116.31–1,204.98] | 1,114.89 [1,105.02–1,129.50] | 1,079.81 [1,071.70–1,101.47] | −1.3% | +3.2% |
| Operations/s | 885 | 897 | 926 | +1.3% | −3.1% |
| Allocations | 2,435 | 2,425 [2,425–2,429] | 1,978 [1,978–1,980] | −0.4% | +22.6% |
| Total bytes | 813,871 | 749,999 [749,999–751,023] | 701,985 [701,985–702,497] | −7.8% | +6.8% |
| Peak net bytes | 80,438 | 65,661 | 74,636 | −18.4% | −12.0% |
| Bytes at return | 10,512 | 10,512 | 10,224 | 0% | +2.8% |

### `issue/two-signatures-groups-500`

| Metric | Before | Opt | Gamlastan | Opt vs before | Opt vs Gamlastan |
| --- | ---: | ---: | ---: | ---: | ---: |
| Time (µs) | 3,328.71 [3,285.16–3,680.04] | 3,252.30 [3,173.62–3,312.29] | 3,445.90 [3,376.38–3,641.94] | −2.3% | −5.6% |
| Operations/s | 300 | 307 | 290 | +2.3% | +6.0% |
| Allocations | 8,797 [8,797–8,801] | 8,787 [8,785–8,789] | 8,376 [8,376–8,386] | −0.1% | +4.9% |
| Total bytes | 7,044,086 [7,044,086–7,045,110] | 6,230,568 [6,230,056–6,231,080] | 6,886,089 [6,886,089–6,888,649] | −11.5% | −9.5% |
| Peak net bytes | 1,160,442 | 728,249 | 1,000,016 | −37.2% | −27.2% |
| Bytes at return | 131,428 | 131,428 | 131,060 | 0% | +0.3% |

### `issue/encrypted-groups-500`

| Metric | Before | Opt | Gamlastan | Opt vs before | Opt vs Gamlastan |
| --- | ---: | ---: | ---: | ---: | ---: |
| Time (µs) | 1,760.99 [1,742.40–1,862.73] | 1,747.76 [1,733.95–1,804.68] | 1,812.49 [1,768.08–1,900.10] | −0.8% | −3.6% |
| Operations/s | 568 | 572 | 552 | +0.8% | +3.7% |
| Allocations | 2,960 [2,958–2,960] | 2,948 [2,948–2,950] | 2,480 [2,480–2,488] | −0.4% | +18.9% |
| Total bytes | 5,926,378 [5,925,866–5,926,378] | 4,442,713 [4,442,713–4,443,225] | 4,913,691 [4,913,691–4,915,739] | −25.0% | −9.6% |
| Peak net bytes | 1,684,228 | 1,203,011 | 1,245,369 | −28.6% | −3.4% |
| Bytes at return | 173,264 | 173,264 | 172,972 | 0% | +0.2% |

### `issue/ecdsa-p256`

| Metric | Before | Opt | Gamlastan | Opt vs before | Opt vs Gamlastan |
| --- | ---: | ---: | ---: | ---: | ---: |
| Time (µs) | 204.69 [202.02–212.99] | 203.41 [201.24–208.61] | 62.93 [61.79–66.38] | −0.6% | +223.2% |
| Operations/s | 4,886 | 4,916 | 15,891 | +0.6% | −69.1% |
| Allocations | 558 | 552 | 286 | −1.1% | +93.0% |
| Total bytes | 179,849 | 169,931 | 141,275 | −5.5% | +20.3% |
| Peak net bytes | 44,834 | 33,647 | 37,038 | −25.0% | −9.2% |
| Bytes at return | 5,260 | 5,260 | 4,984 | 0% | +5.5% |

### `issue/encrypted-name-id`

| Metric | Before | Opt | Gamlastan | Opt vs before | Opt vs Gamlastan |
| --- | ---: | ---: | ---: | ---: | ---: |
| Time (µs) | 1,163.98 [1,139.56–1,228.45] | 1,120.23 [1,111.54–1,137.50] | — | −3.8% | — |
| Operations/s | 859 | 893 | — | +3.9% | — |
| Allocations | 2,460 [2,460–2,462] | 2,453 [2,453–2,457] | — | −0.3% | — |
| Total bytes | 795,097 [795,097–795,609] | 771,235 [771,235–772,259] | — | −3.0% | — |
| Peak net bytes | 73,737 | 53,934 | — | −26.9% | — |
| Bytes at return | 9,896 | 9,896 | — | 0% | — |

### `issue/encrypted-attributes`

| Metric | Before | Opt | Gamlastan | Opt vs before | Opt vs Gamlastan |
| --- | ---: | ---: | ---: | ---: | ---: |
| Time (µs) | 1,244.07 [1,235.99–1,272.55] | 1,235.10 [1,222.78–1,301.06] | — | −0.7% | — |
| Operations/s | 804 | 810 | — | +0.7% | — |
| Allocations | 2,877 [2,877–2,881] | 2,869 [2,869–2,871] | — | −0.3% | — |
| Total bytes | 1,080,076 [1,080,076–1,081,100] | 1,008,904 [1,008,904–1,009,416] | — | −6.6% | — |
| Peak net bytes | 118,779 | 74,853 | — | −37.0% | — |
| Bytes at return | 17,132 | 17,132 | — | 0% | — |

### `issue/simple-sign`

| Metric | Before | Opt | Gamlastan | Opt vs before | Opt vs Gamlastan |
| --- | ---: | ---: | ---: | ---: | ---: |
| Time (µs) | 1,004.19 [997.72–1,012.71] | 1,000.07 [995.29–1,024.72] | — | −0.4% | — |
| Operations/s | 996 | 1,000 | — | +0.4% | — |
| Allocations | 1,775 [1,775–1,783] | 1,770 [1,770–1,772] | — | −0.3% | — |
| Total bytes | 433,142 [433,142–435,190] | 427,321 [427,321–427,833] | — | −1.3% | — |
| Peak net bytes | 17,400 | 14,323 | — | −17.7% | — |
| Bytes at return | 3,807 | 3,807 | — | 0% | — |

## Complete login

### `login/rsa`

| Metric | Before | Opt | Gamlastan | Opt vs before | Opt vs Gamlastan |
| --- | ---: | ---: | ---: | ---: | ---: |
| Time (µs) | 1,159.01 [1,147.97–1,175.14] | 1,158.02 [1,145.38–1,261.08] | 1,099.44 [1,080.96–1,153.41] | −0.1% | +5.3% |
| Operations/s | 863 | 864 | 910 | +0.1% | −5.1% |
| Allocations | 3,073 [3,073–3,075] | 3,067 [3,066–3,067] | 2,240 [2,240–2,244] | −0.2% | +36.9% |
| Total bytes | 1,199,360 [1,199,304–1,200,072] | 1,185,862 [1,185,250–1,185,971] | 1,079,702 [1,079,672–1,080,759] | −1.1% | +9.8% |
| Peak net bytes | 353,378 [353,376–353,379] | 353,378 [353,377–353,379] | 355,803 | 0% | −0.7% |

### `login/groups-100`

| Metric | Before | Opt | Gamlastan | Opt vs before | Opt vs Gamlastan |
| --- | ---: | ---: | ---: | ---: | ---: |
| Time (µs) | 1,367.91 [1,347.12–1,427.19] | 1,354.73 [1,331.71–1,408.87] | 1,324.65 [1,294.70–1,436.55] | −1.0% | +2.3% |
| Operations/s | 731 | 738 | 755 | +1.0% | −2.2% |
| Allocations | 3,960 [3,959–3,961] | 3,952 [3,951–3,956] | 3,321 [3,319–3,327] | −0.2% | +19.0% |
| Total bytes | 2,078,457 [2,077,862–2,078,832] | 1,934,340 [1,933,808–1,935,526] | 1,889,081 [1,888,554–1,890,638] | −6.9% | +2.4% |
| Peak net bytes | 353,378 [353,376–353,378] | 353,378 [353,377–353,379] | 370,005 | 0% | −4.5% |

### `login/groups-500`

| Metric | Before | Opt | Gamlastan | Opt vs before | Opt vs Gamlastan |
| --- | ---: | ---: | ---: | ---: | ---: |
| Time (µs) | 2,134.93 [2,112.76–2,186.30] | 2,132.52 [2,095.57–2,459.72] | 2,144.00 [2,106.96–2,193.57] | −0.1% | −0.5% |
| Operations/s | 468 | 469 | 466 | +0.1% | +0.5% |
| Allocations | 7,203 [7,203–7,206] | 7,195 [7,194–7,201] | 7,362 [7,362–7,368] | −0.1% | −2.3% |
| Total bytes | 5,462,716 [5,462,597–5,463,115] | 4,854,870 [4,854,405–4,856,481] | 5,063,292 [5,063,265–5,064,810] | −11.1% | −4.1% |
| Peak net bytes | 1,141,913 | 810,322 | 961,753 | −29.0% | −15.7% |

### `login/two-signatures`

| Metric | Before | Opt | Gamlastan | Opt vs before | Opt vs Gamlastan |
| --- | ---: | ---: | ---: | ---: | ---: |
| Time (µs) | 2,285.06 [2,252.24–2,386.99] | 2,267.71 [2,232.59–2,393.90] | 2,178.38 [2,143.79–2,278.30] | −0.8% | +4.1% |
| Operations/s | 438 | 441 | 459 | +0.8% | −3.9% |
| Allocations | 5,329 [5,329–5,331] | 5,319 [5,318–5,323] | 4,253 [4,253–4,257] | −0.2% | +25.1% |
| Total bytes | 1,922,365 [1,922,186–1,922,768] | 1,895,248 [1,894,719–1,896,272] | 1,741,044 [1,741,008–1,742,068] | −1.4% | +8.9% |
| Peak net bytes | 353,378 [353,376–353,379] | 353,378 [353,376–353,379] | 355,803 | 0% | −0.7% |

### `login/encrypted-assertion`

| Metric | Before | Opt | Gamlastan | Opt vs before | Opt vs Gamlastan |
| --- | ---: | ---: | ---: | ---: | ---: |
| Time (µs) | 2,305.46 [2,274.23–2,440.48] | 2,282.35 [2,258.59–2,358.73] | 2,167.51 [2,140.22–2,228.76] | −1.0% | +5.3% |
| Operations/s | 434 | 438 | 461 | +1.0% | −5.0% |
| Allocations | 5,480 [5,476–5,484] | 5,469 [5,468–5,477] | 4,053 [4,051–4,055] | −0.2% | +34.9% |
| Total bytes | 2,029,984 [2,028,849–2,031,064] | 1,970,809 [1,970,211–1,972,942] | 1,708,732 [1,708,217–1,709,292] | −2.9% | +15.3% |
| Peak net bytes | 353,378 [353,376–353,379] | 353,378 [353,377–353,379] | 355,803 | 0% | −0.7% |

### `login/two-signatures-groups-500`

| Metric | Before | Opt | Gamlastan | Opt vs before | Opt vs Gamlastan |
| --- | ---: | ---: | ---: | ---: | ---: |
| Time (µs) | 4,019.40 [3,939.61–4,361.55] | 4,007.65 [3,943.08–4,221.00] | 4,045.43 [3,997.04–4,825.42] | −0.3% | −0.9% |
| Operations/s | 249 | 250 | 247 | +0.3% | +0.9% |
| Allocations | 11,533 [11,532–11,537] | 11,520 [11,519–11,523] | 11,457 [11,455–11,465] | −0.1% | +0.5% |
| Total bytes | 9,090,211 [9,089,757–9,091,376] | 8,084,890 [8,084,838–8,085,566] | 8,535,923 [8,535,414–8,538,013] | −11.1% | −5.3% |
| Peak net bytes | 1,160,668 | 849,487 | 1,071,373 | −26.8% | −20.7% |

### `login/encrypted-groups-500`

| Metric | Before | Opt | Gamlastan | Opt vs before | Opt vs Gamlastan |
| --- | ---: | ---: | ---: | ---: | ---: |
| Time (µs) | 3,887.42 [3,778.85–4,072.28] | 3,867.25 [3,813.11–4,084.43] | 3,634.84 [3,586.84–3,777.41] | −0.5% | +6.4% |
| Operations/s | 257 | 259 | 275 | +0.5% | −6.0% |
| Allocations | 9,563 [9,560–9,572] | 9,553 [9,552–9,559] | 7,082 [7,082–7,090] | −0.1% | +34.9% |
| Total bytes | 11,660,112 [11,659,629–11,662,681] | 10,304,123 [10,303,504–10,305,858] | 8,651,869 [8,651,776–8,653,890] | −11.6% | +19.1% |
| Peak net bytes | 1,684,454 | 1,418,807 | 1,548,120 | −15.8% | −8.4% |

### `login/signed-request`

| Metric | Before | Opt | Gamlastan | Opt vs before | Opt vs Gamlastan |
| --- | ---: | ---: | ---: | ---: | ---: |
| Time (µs) | 2,214.62 [2,167.49–2,266.09] | 2,195.94 [2,141.54–2,238.14] | 2,143.29 [2,113.01–2,336.32] | −0.8% | +2.5% |
| Operations/s | 452 | 455 | 467 | +0.9% | −2.4% |
| Allocations | 4,855 [4,854–4,858] | 4,851 [4,848–4,854] | 3,895 [3,893–3,897] | −0.1% | +24.5% |
| Total bytes | 1,651,398 [1,651,137–1,652,339] | 1,638,278 [1,637,753–1,639,484] | 1,496,972 [1,496,495–1,497,564] | −0.8% | +9.4% |
| Peak net bytes | 353,378 [353,376–353,379] | 353,377 [353,375–353,378] | 355,803 | −0.000283% | −0.7% |

## Response acceptance

### `finish/groups-500`

| Metric | Before | Opt | Gamlastan | Opt vs before | Opt vs Gamlastan |
| --- | ---: | ---: | ---: | ---: | ---: |
| Time (µs) | 442.38 [430.64–454.47] | 436.52 [431.38–449.73] | 425.52 [412.66–445.71] | −1.3% | +2.6% |
| Operations/s | 2,260 | 2,291 | 2,350 | +1.3% | −2.5% |
| Allocations | 2,243 | 2,243 | 2,327 | 0% | −3.6% |
| Total bytes | 1,149,008 | 1,149,008 | 987,926 | 0% | +16.3% |
| Peak net bytes | 681,728 | 681,728 | 646,466 | 0% | +5.5% |

### `finish/encrypted-assertion`

| Metric | Before | Opt | Gamlastan | Opt vs before | Opt vs Gamlastan |
| --- | ---: | ---: | ---: | ---: | ---: |
| Time (µs) | 1,140.49 [1,130.20–1,152.35] | 1,131.33 [1,104.27–1,162.44] | 1,059.12 [1,052.46–1,072.68] | −0.8% | +6.8% |
| Operations/s | 877 | 884 | 944 | +0.8% | −6.4% |
| Allocations | 2,797 [2,797–2,799] | 2,798 [2,798–2,800] | 1,990 [1,990–1,992] | +0.0358% | +40.6% |
| Total bytes | 764,434 [764,434–764,946] | 769,535 [769,535–770,047] | 568,824 [568,824–569,336] | +0.7% | +35.3% |
| Peak net bytes | 81,275 | 63,969 | 62,362 | −21.3% | +2.6% |

### `finish/encrypted-groups-500`

| Metric | Before | Opt | Gamlastan | Opt vs before | Opt vs Gamlastan |
| --- | ---: | ---: | ---: | ---: | ---: |
| Time (µs) | 2,067.58 [2,044.16–2,111.91] | 2,060.01 [2,035.64–2,249.42] | 1,820.15 [1,779.27–1,976.01] | −0.4% | +13.2% |
| Operations/s | 484 | 485 | 549 | +0.4% | −11.6% |
| Allocations | 6,358 [6,358–6,360] | 6,359 [6,359–6,365] | 4,017 [4,017–4,021] | +0.0157% | +58.3% |
| Total bytes | 5,282,941 [5,282,941–5,283,453] | 5,410,106 [5,410,106–5,411,642] | 3,230,102 [3,230,102–3,231,126] | +2.4% | +67.5% |
| Peak net bytes | 1,510,746 | 1,245,317 | 1,304,845 | −17.6% | −4.6% |

### `finish/encrypted-name-id`

| Metric | Before | Opt | Gamlastan | Opt vs before | Opt vs Gamlastan |
| --- | ---: | ---: | ---: | ---: | ---: |
| Time (µs) | 1,186.47 [1,173.33–1,303.89] | 1,172.96 [1,160.95–1,374.97] | — | −1.1% | — |
| Operations/s | 843 | 853 | — | +1.2% | — |
| Allocations | 2,828 [2,828–2,832] | 2,831 [2,829–2,831] | — | +0.1% | — |
| Total bytes | 721,874 [721,874–722,898] | 725,249 [724,737–725,249] | — | +0.5% | — |
| Peak net bytes | 77,605 | 76,116 | — | −1.9% | — |

### `finish/encrypted-attributes`

| Metric | Before | Opt | Gamlastan | Opt vs before | Opt vs Gamlastan |
| --- | ---: | ---: | ---: | ---: | ---: |
| Time (µs) | 3,272.95 [3,230.45–3,353.06] | 3,283.25 [3,222.50–4,347.84] | — | +0.3% | — |
| Operations/s | 306 | 305 | — | −0.3% | — |
| Allocations | 6,461 [6,459–6,465] | 6,462 [6,462–6,470] | — | +0.0155% | — |
| Total bytes | 1,713,208 [1,712,696–1,714,232] | 1,721,759 [1,721,759–1,723,807] | — | +0.5% | — |
| Peak net bytes | 110,762 | 110,762 | — | 0% | — |

## Request construction

### `request/post-signed`

| Metric | Before | Opt | Gamlastan | Opt vs before | Opt vs Gamlastan |
| --- | ---: | ---: | ---: | ---: | ---: |
| Time (µs) | 1,020.19 [1,000.10–1,046.65] | 1,021.06 [989.74–1,064.03] | 1,002.92 [994.11–1,023.00] | +0.1% | +1.8% |
| Operations/s | 980 | 979 | 997 | −0.1% | −1.8% |
| Allocations | 1,900 [1,900–1,904] | 1,895 [1,895–1,897] | 1,799 [1,799–1,801] | −0.3% | +5.3% |
| Total bytes | 533,533 [533,533–534,557] | 522,290 [522,290–522,802] | 506,693 [506,693–507,205] | −2.1% | +3.1% |
| Peak net bytes | 34,744 | 24,204 | 28,185 | −30.3% | −14.1% |

### `request/post-unsigned`

| Metric | Before | Opt | Gamlastan | Opt vs before | Opt vs Gamlastan |
| --- | ---: | ---: | ---: | ---: | ---: |
| Time (µs) | 2.58 [2.53–2.68] | 2.50 [2.44–2.62] | 0.83 [0.79–0.89] | −3.1% | +201.1% |
| Operations/s | 387,364 | 399,932 | 1,204,256 | +3.2% | −66.8% |
| Allocations | 57 | 55 | 10 | −3.5% | +450.0% |
| Total bytes | 5,426 | 4,746 | 3,113 | −12.5% | +52.5% |
| Peak net bytes | 2,236 | 2,236 | 2,792 | 0% | −19.9% |

### `request/simple-sign`

| Metric | Before | Opt | Gamlastan | Opt vs before | Opt vs Gamlastan |
| --- | ---: | ---: | ---: | ---: | ---: |
| Time (µs) | 1,009.12 [1,001.30–1,048.23] | 995.64 [988.41–1,016.54] | — | −1.3% | — |
| Operations/s | 991 | 1,004 | — | +1.4% | — |
| Allocations | 1,657 [1,657–1,659] | 1,653 | — | −0.2% | — |
| Total bytes | 411,832 [411,832–412,344] | 410,753 | — | −0.3% | — |
| Peak net bytes | 8,993 | 8,993 | — | 0% | — |

## Complete logout

### `logout/post`

| Metric | Before | Opt | Gamlastan | Opt vs before | Opt vs Gamlastan |
| --- | ---: | ---: | ---: | ---: | ---: |
| Time (µs) | 2,223.01 [2,121.08–2,317.00] | 2,193.77 [2,156.67–2,220.42] | 2,117.57 [2,099.40–2,191.85] | −1.3% | +3.6% |
| Operations/s | 450 | 456 | 472 | +1.3% | −3.5% |
| Allocations | 5,141 [5,139–5,149] | 5,129 [5,129–5,131] | 4,042 [4,042–4,044] | −0.2% | +26.9% |
| Total bytes | 1,349,883 [1,349,371–1,351,931] | 1,328,170 [1,328,170–1,328,682] | 1,158,452 [1,158,452–1,158,964] | −1.6% | +14.7% |
| Peak net bytes | 45,999 | 45,999 | 37,157 | 0% | +23.8% |

### `logout/soap`

| Metric | Before | Opt | Gamlastan | Opt vs before | Opt vs Gamlastan |
| --- | ---: | ---: | ---: | ---: | ---: |
| Time (µs) | 2,239.01 [2,150.54–2,306.71] | 2,218.93 [2,141.33–2,278.95] | 2,116.52 [2,088.34–2,158.32] | −0.9% | +4.8% |
| Operations/s | 447 | 451 | 472 | +0.9% | −4.6% |
| Allocations | 5,566 [5,566–5,570] | 5,558 [5,558–5,564] | 4,058 [4,058–4,066] | −0.1% | +37.0% |
| Total bytes | 1,428,837 [1,428,837–1,429,861] | 1,404,435 [1,404,435–1,405,971] | 1,169,333 [1,169,333–1,171,381] | −1.7% | +20.1% |
| Peak net bytes | 58,908 | 56,319 | 37,149 | −4.4% | +51.6% |

### `logout/redirect`

| Metric | Before | Opt | Gamlastan | Opt vs before | Opt vs Gamlastan |
| --- | ---: | ---: | ---: | ---: | ---: |
| Time (µs) | 2,163.32 [2,138.10–2,219.25] | 2,140.18 [2,123.62–2,196.00] | 2,067.84 [2,052.98–2,119.12] | −1.1% | +3.5% |
| Operations/s | 462 | 467 | 484 | +1.1% | −3.4% |
| Allocations | 4,113 [4,109–4,116] | 4,114 [4,109–4,119] | 3,440 [3,440–3,446] | +0.0243% | +19.6% |
| Total bytes | 1,812,827 [1,811,185–1,813,904] | 1,813,303 [1,811,895–1,814,474] | 1,713,198 [1,712,786–1,714,620] | +0.0263% | +5.8% |
| Peak net bytes | 355,691 [355,665–355,706] | 355,694 [355,668–355,714] | 357,261 | +0.000843% | −0.4% |

## Other writers

### `artifact/roundtrip`

| Metric | Before | Opt | Gamlastan | Opt vs before | Opt vs Gamlastan |
| --- | ---: | ---: | ---: | ---: | ---: |
| Time (µs) | 1,269.08 [1,257.10–1,899.93] | 1,262.15 [1,249.86–1,276.41] | — | −0.5% | — |
| Operations/s | 788 | 792 | — | +0.5% | — |
| Allocations | 3,783 [3,783–3,785] | 3,774 [3,774–3,776] | — | −0.2% | — |
| Total bytes | 1,152,208 [1,152,208–1,152,720] | 1,129,675 [1,129,675–1,130,187] | — | −2.0% | — |
| Peak net bytes | 129,767 | 129,767 | — | 0% | — |

### `metadata/sign`

| Metric | Before | Opt | Gamlastan | Opt vs before | Opt vs Gamlastan |
| --- | ---: | ---: | ---: | ---: | ---: |
| Time (µs) | 1,237.28 [1,224.99–1,317.74] | 1,223.10 [1,213.80–1,263.02] | — | −1.1% | — |
| Operations/s | 808 | 818 | — | +1.2% | — |
| Allocations | 4,332 [4,332–4,336] | 4,329 [4,329–4,331] | — | −0.1% | — |
| Total bytes | 906,736 [906,736–907,760] | 900,189 [900,189–900,701] | — | −0.7% | — |
| Peak net bytes | 46,346 | 35,540 | — | −23.3% | — |

### `post/render-html`

| Metric | Before | Opt | Gamlastan | Opt vs before | Opt vs Gamlastan |
| --- | ---: | ---: | ---: | ---: | ---: |
| Time (µs) | 7.33 [6.05–8.44] | 8.00 [6.39–8.37] | — | +9.1% | — |
| Operations/s | 136,344 | 125,018 | — | −8.3% | — |
| Allocations | 6 | 6 | — | 0% | — |
| Total bytes | 20,286 | 20,286 | — | 0% | — |
| Peak net bytes | 15,456 | 15,456 | — | 0% | — |

### `name-id-management/redirect-roundtrip`

| Metric | Before | Opt | Gamlastan | Opt vs before | Opt vs Gamlastan |
| --- | ---: | ---: | ---: | ---: | ---: |
| Time (µs) | 2,205.55 [2,182.53–2,247.12] | 2,161.69 [2,146.89–2,195.49] | — | −2.0% | — |
| Operations/s | 453 | 463 | — | +2.0% | — |
| Allocations | 3,999 [3,993–4,002] | 3,997 [3,995–4,006] | — | −0.1% | — |
| Total bytes | 1,803,712 [1,802,359–1,804,216] | 1,803,438 [1,802,463–1,805,706] | — | −0.0152% | — |
| Peak net bytes | 355,409 [355,395–355,431] | 355,420 [355,409–355,431] | — | +0.0031% | — |
