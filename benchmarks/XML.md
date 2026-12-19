# XML parsing cost

## Indentation between attribute values

Each group value in the signed responses declares two namespaces and
has an `xsi:type` attribute. The [start-tag cache](../src/xml/dom/element.rs)
only stores unprefixed attributes from tags without namespace declarations.
For simple text values, the [reader](../src/xml/dom/reader.rs) can reuse
the previous sibling’s validated attributes across XML whitespace. The
prefix and raw attributes must match in the same scope, and the previous
value must not have increased the namespace byte count.

We checked this on `519fccd82` and with the change applied. With LF, CRLF
or CR between values, the qualified tree went from one attribute collection
per group to one shared by all 100 or 500 groups. Compact inputs and inputs
with all the whitespace before the first group already shared one collection.

The reader keeps the [text on the parent](https://www.w3.org/TR/xml/#sec-white-space).
It [normalizes line endings](https://www.w3.org/TR/xml/#sec-line-ends) once per run of identical gaps
and writes their text together. For every gap, it checks the parent’s
text limit before counting the next element.
Offsets and signatures still refer to the original bytes.

### Original indentation benchmark

The timings and heap counts below compare `6c3ed96d6` with `ef18ce5a0`.
Both builds predate the start-tag cache and the
[reuse of verification keys](VERIFICATION.md) across requests.

For 500 group values separated by LF and four spaces, reading the
qualified tree took **86.4% less time**. The SP accepted the signed POST
in **29.0% less time**.

We compared two signed responses of 98,646 bytes each. One had all
2,495 bytes of whitespace before the first group. The other spread them
across the 499 gaps. Spreading the whitespace made the qualified tree
take 7.08× as long on `6c3ed96d6` and 1.01× as long after the change.
The corresponding change in POST time went from +47.0% to -3.1%. After the
change, the ratio for POST acceptance ranged from 0.92× to 1.04×
across rounds, so neither layout was consistently faster.

The reader examines up to 256 bytes of whitespace. Longer gaps and
failed matches leave the stream at the last complete sibling. In a
separate test, scanning without a bound read 768 KiB of trailing spaces
twice and took 312 µs, up from 119 µs. The 256-byte bound took
118 µs and still covered a 129-byte indent that a 64-byte bound missed.
Repeated longer gaps can cost more because the general reader scans
their first 256 bytes again.

#### Timings and allocations

The first four timing columns show saml-rs medians in µs before
and after the change. Gamlastan 0.12.0 accepted the same inputs with
different trust setup, checks and results. The operations overlap.

| Signed input | Qualified tree | Local-name tree | Verify from XML | Accept POST | Gamlastan POST |
| --- | ---: | ---: | ---: | ---: | ---: |
| RSA, compact | 10.71 → 11.03 | 10.75 → 10.89 | 83.19 → 86.16 | 97.35 → 97.75 | 58.06 |
| 100 groups, compact | 14.49 → 15.75 | 14.57 → 16.03 | 144.38 → 150.08 | 165.89 → 179.91 | 138.95 |
| 100 groups, one block | 15.06 → 15.65 | 15.72 → 15.98 | 143.29 → 147.93 | 170.10 → 170.30 | 138.29 |
| 100 groups, between values | 57.06 → 16.78 | 59.37 → 16.42 | 194.84 → 150.36 | 220.95 → 177.11 | 145.31 |
| 500 groups, compact | 30.68 → 30.69 | 30.27 → 30.72 | 402.82 → 401.88 | 484.50 → 473.27 | 447.70 |
| 500 groups, one block | 33.93 → 32.15 | 30.90 → 31.51 | 404.15 → 408.51 | 473.07 → 509.29 | 444.13 |
| 500 groups, between values | 240.35 → 32.58 | 241.57 → 32.62 | 647.01 → 422.63 | 695.20 → 493.74 | 457.74 |

With 500 indented values, the POST speedup ranged from
1.42× to 1.61× across the three paired rounds. Verifying with the tree
already built took 397.97 µs in a separate control.

Median time rose in 17 of the 28 saml-rs comparisons. The largest
relative increase was 10.05% for the local-name tree (100 groups, compact),
from 14.57 to 16.03 µs. It took longer in all three paired rounds.

For 500 indented values the qualified tree used 1,139 → 129
allocations. POST acceptance used 3,254 → 2,244 allocations,
1,305,810 → 1,225,800 cumulative bytes and 796,176 → 755,196 peak
net bytes. None of the three heap metrics rose in any case.

To repeat the comparison, start with the [signed corpus](#reproduce).
For each group count, insert LF and four spaces between consecutive
group values or put all those separators before the first value.
Sign each response with the [fixture IdP key](benches/sso/main.rs#L44), update `SAMLResponse` and
restore the pending request ID. Check the signature, correlation and
group count with both SPs before timing.

On an Apple M5 Pro with Rust 1.99.1, RustCrypto and Bergshamra 0.12.3,
we ran seven batches in each of three rounds. We rotated the layouts
and engines so that each ran first, second and third once. We measured
heap usage separately on three calls after warmup. The earlier studies
below used their own builds and runs.

## With a shared SSO tree

After [SSO acceptance](SSO.md) started reusing one bounded tree, the
reader still cut the median time to accept a 500-group response by **44.6%**.
We compared `6136d0eb9` with `147e79e45` on the same host and signed inputs
as the [original parser study](#original-parser-study). Both revisions reuse
the tree. The earlier SSO timings used a separately generated response.

### Component benchmark

Throughput in the unchanged `parse/groups-500` case rose **12.25× (+1,125%)**.
Including drop, the median fell from 392.31 µs (388.96–410.31) to
32.02 µs (30.94–35.14). Four pairs of seven batches gave 12.01× to
12.63×. Each build ran first twice. The heap measurements matched the
local-name tree row below.

On the parser build, Bergshamra took 353.31 µs to verify the 500-group
response with a prepared context and 377.04 µs including key setup.
The saml-rs verifier took 385.53 µs starting with an existing bounded tree
and 418.86 µs starting with the XML. These timings overlap.

Median times rose in 27 of 55 component rows. The largest relative increase
was `xml/profile-tree-groups-500`. Checking an existing tree took 5.19 µs
(5.13–5.68) on main and 7.89 µs (7.76–8.45) after the change, up 2.70 µs.
All four `xml/profile-tree` rows took longer. Outside those four, the largest
relative increase was 6.1% for `xml/status-tree` (0.084 to 0.089 µs).
No median heap metric rose across the 55 component rows.

### Comparison with Gamlastan

We repeated the four pairs in a separate build. A local driver used the
benchmark workspace defaults, including serde, and ran Gamlastan 0.12.0
alongside the changed build. It restored each pending request ID and checked
that the saved POST decoded to the same XML before timing. The 96,151-byte
response had SHA-256
`a1a8216d0f85a6a4dfc7f837cdb799954b2135e355249b7fca1533112156749e`.

| Operation | Main µs | Change µs | Gamlastan µs |
| --- | ---: | ---: | ---: |
| Read local-name tree, 500 groups | 404.39 | 31.31 | 75.00 |
| Read qualified tree, 500 groups | 413.10 | 32.09 | — |
| Verify, RSA | 90.66 | 85.42 | 54.06 |
| Verify, 500 groups | 812.80 | 421.95 | 375.59 |
| Accept POST, RSA | 104.40 | 98.04 | 60.09 |
| Accept POST, 100 groups | 263.70 | 176.18 | 145.99 |
| Accept POST, 500 groups | 881.83 | 488.83 | 479.31 |

The standalone saml-rs verifier reads a local-name tree. POST acceptance
uses a qualified tree for verification, session construction and replay
checks. It excludes issuance and network time. The adapters differ in trust
setup, policy checks and returned data.
The 500-group acceptance batches spanned 855.48–1,033.61 µs on main,
470.83–520.61 µs on the change and 441.22–509.32 µs in Gamlastan.

| 500 groups, allocations / cumulative bytes / peak net bytes | Main | Change | Gamlastan |
| --- | ---: | ---: | ---: |
| Read local-name tree | 4,757 / 378,430 / 189,476 | 127 / 136,529 / 102,547 | 13 / 211,136 / 200,576 |
| Read qualified tree | 4,758 / 409,230 / 211,692 | 128 / 155,001 / 116,539 | — |
| Verify | 6,102 / 1,046,143 / 632,673 | 1,468 / 803,776 / 575,368 | 1,798 / 816,604 / 550,313 |
| Accept POST | 6,889 / 1,404,786 / 743,025 | 2,243 / 1,149,008 / 681,728 | 2,327 / 987,926 / 646,466 |

Gamlastan's `parse_secure` borrows the XML. The [historical adapter](benches/sso/reference.rs)
also builds an owned typed response. That longer operation took 94.97 µs
and 567 allocations in this run, with 376,744 cumulative and 315,184 peak
bytes. Neither reference timing enters the speedup against main.

In the supplemental flows, accepting encrypted attributes took 1.1% longer
(3,552.39 to 3,590.74 µs). The ranges overlapped. Peak heap rose by 37 B
for the local-name request tree and by 1 B for each of the signed-request
and two-signature login exchanges.

## Original parser study

In the unchanged `parse/groups-500` benchmark, throughput rose from
2,528 to 29,346 operations per second, **11.61× (+1,061%)**.
An 11× gain required a median of 35.96 µs or less. The median fell from
395.56 to 34.08 µs. The four ratios of paired medians were
11.73×, 10.75×, 12.94×, 12.35×. One pair fell short of 11×.

Each 500-group parse made 127 allocations, down from 4,757. Cumulative bytes
fell from 378,430 to 136,529 and peak net bytes from 189,476 to 102,547.
These results include dropping the DOM. They measure one parse.
An SSO request also verifies signatures and processes the result.

### Inputs and results

We compared `a736db633` (main) with `4c4e31770` on 2026-12-18. The Apple M5
Pro had 48 GiB of memory and ran macOS 26.7.3 on arm64. Both release builds
used rustc 1.99.1, default saml-rs features, RustCrypto, Bergshamra 0.12.3,
quick-xml 0.42.0 and the system allocator. A shared lock serialized runs,
profiles and builds with the other workload on the host.

Each parse starts with a string in memory and includes dropping the result.
The tables show median times in microseconds (minimum–maximum) from
28 batches per revision unless marked otherwise. For each operation, the benchmark
doubled the iteration count until a warmup batch lasted at least 50 ms,
then took seven samples with that count. We held the lock across both runs
in each of four pairs and alternated which build went first.

**Heap** columns give allocations / cumulative bytes / peak net bytes on
the calling thread.
A separate optimized build used allocation-counter 0.8.1 for three calls
after warmup. We report the median for each metric. Peak excludes the input
and does not measure process RSS.

| Input | Main µs | Change µs | Throughput | Main heap | Change heap |
| --- | ---: | ---: | ---: | ---: | ---: |
| RSA | 16.02 (15.35–17.17) | 11.86 (10.29–15.57) | 1.35× | 242 / 28,031 / 17,918 | 115 / 22,017 / 17,283 |
| RSA, distinct names | 16.96 (16.19–20.42) | 11.63 (10.82–13.43) | 1.46× | 242 / 28,031 / 17,918 | 115 / 22,017 / 17,283 |
| RSA, distinct URIs | 17.51 (16.45–21.00) | 11.45 (10.88–14.48) | 1.53× | 248 / 28,251 / 18,138 | 121 / 22,237 / 17,503 |
| 100 groups | 95.35 (87.58–112.32) | 17.45 (14.88–19.39) | 5.47× | 1,155 / 105,070 / 53,796 | 125 / 50,513 / 38,035 |
| 100 groups, distinct names | 101.59 (93.57–117.18) | 20.66 (19.19–22.76) | 4.92× | 1,155 / 105,070 / 53,796 | 125 / 50,513 / 38,035 |
| 100 groups, distinct URIs | 110.25 (98.93–131.13) | 68.61 (66.66–78.13) | 1.61× | 1,464 / 120,122 / 65,016 | 632 / 79,029 / 52,015 |
| 500 groups | 395.56 (378.10–445.29) | 34.08 (31.05–40.89) | 11.61× | 4,757 / 378,430 / 189,476 | 127 / 136,529 / 102,547 |
| 500 groups, distinct names | 437.69 (399.33–483.74) | 50.70 (48.78–66.49) | 8.63× | 4,757 / 378,430 / 189,476 | 127 / 136,529 / 102,547 |
| 500 groups, distinct URIs | 489.86 (441.84–618.84) | 312.98 (290.89–421.32) | 1.57× | 6,269 / 467,970 / 244,696 | 2,637 / 293,933 / 183,055 |

The four medians for the unchanged `parse/groups-500` benchmark were
381.14, 394.20, 419.99, 428.71 µs on main and 32.49, 36.67, 32.46, 34.70 µs
after the change. In a pilot that released the lock between the two runs
of each pair, the first baseline median was 585.84 µs.
Across all four of those pairs, the medians were 499.65 and
30.74 µs.

We also isolated this row and ran twelve alternating pairs under a single
lock to keep the two builds close in time. The 84 batches per revision
gave 383.79 µs (378.11–442.24) on main and 29.42 µs (28.55–35.24) after
the change. That is 2,606 to 33,993 operations per second, or 13.05×.
Individual paired medians gave 12.70× to 13.49×.

One corpus supplied the signed responses to both builds. RSA, 100 groups and
500 groups were 4,604, 22,951 and 96,151 bytes. Each contained three ordinary
attribute values plus the group values. For the parse-only controls, we
changed either every `AttributeValue` tag pair to a distinct local name of
the same length or each `xs` namespace URI to a distinct URI of the same
length. These edits invalidate signatures. Only original inputs went through
signature verification.

Adjacent text elements can share immutable attributes when their prefixes
and raw attributes match, the parent scope stays the same and the first
element consumed neither cumulative namespace budget. Each new local name must
be an NCName. The reader checks the closing name, counts the element,
applies the text limit and records the actual offsets. The depth and
attribute limits are unchanged from the previous sibling. References, CR,
markup or a possible `]]>` pass through quick-xml. A change in a declaration
requires normal resolution. No table retains distinct element names.
For character checks, see [XML 1.0 §2.2](https://www.w3.org/TR/xml/#charsets)
and [attribute normalization](https://www.w3.org/TR/xml/#AVNormalize).
For prefix scope, see [Namespaces in XML §6](https://www.w3.org/TR/xml-names/#scoping).

### Shared readers

| Input | Main µs | Change µs | Throughput | Main heap | Change heap |
| --- | ---: | ---: | ---: | ---: | ---: |
| Qualified DOM, 500 groups | 443.40 (395.39–482.94) | 34.74 (31.07–41.39) | 12.77× | 4,758 / 409,230 / 211,692 | 128 / 155,001 / 116,539 |
| Qualified DOM, request | 3.96 (3.62–6.78) | 2.64 (2.50–3.07) | 1.50× | 60 / 5,887 / 4,092 | 35 / 5,107 / 4,081 |
| Qualified DOM, metadata | 9.02 (8.68–14.57) | 5.57 (5.36–6.39) | 1.62× | 119 / 15,999 / 11,438 | 61 / 12,679 / 10,678 |
| Qualified DOM, 1,000 IdPs | 2329.19 (2195.63–3393.38) | 1402.13 (1329.01–1613.96) | 1.66× | 28,031 / 2,717,133 / 1,815,059 | 12,028 / 1,997,690 / 1,674,936 |
| Qualified DOM, SOAP | 3.91 (3.73–4.81) | 2.72 (2.56–3.24) | 1.44× | 61 / 5,727 / 4,494 | 35 / 4,684 / 4,140 |
| Read IdP metadata | 22.32 (21.33–43.11) | 14.40 (13.51–16.62) | 1.55× | 356 / 48,912 / 24,547 | 193 / 40,733 / 20,848 |
| Read SOAP body | 6.46 (6.10–11.70) | 5.28 (4.95–6.93) | 1.22× | 110 / 9,240 / 4,094 | 84 / 8,245 / 3,788 |
| Extract, 500 groups | 820.41 (770.83–959.29) | 94.44 (77.29–102.29) | 8.69× | 9,578 / 748,430 / 313,829 | 369 / 267,904 / 166,449 |
| Verify, 500 groups | 800.06 (754.91–973.86) | 476.75 (407.90–574.09) | 1.68× | 6,136 / 1,237,833 / 656,067 | 1,502 / 995,466 / 598,762 |

### Slower measurements

Median time fell for every saml-rs DOM parse. The median allocation count,
cumulative bytes and peak net bytes held steady or fell on all 35 component
rows and all 42 reader rows. Timings varied more. In the component run, 20
of 35 rows took 0.2% to 16.3% longer. Six Uppsala or Bergshamra control
rows also took 0.5% to 3.1% longer. Both builds used the same versions of
those dependencies.

We isolated the eight operations below and two parse rows. Each control
used six alternating pairs, with 42 batches per build. The profile and
status checks stream the XML. Building field selectors does not parse it.
The key, signing and base64 operations use separate code. Decryption uses
the DOM and a newly encrypted assertion in each process.

| Control | Full run µs, main → change | Isolated main µs | Isolated change µs | Time change |
| --- | ---: | ---: | ---: | ---: |
| `binding/base64` | 5.61 → 5.95 | 5.33 (4.64–6.55) | 5.25 (4.58–6.29) | -1.5% |
| `crypto/decrypt` | 1,145.08 → 1,329.21 | 1,109.90 (1,082.42–1,211.99) | 1,124.20 (1,085.52–1,354.23) | +1.3% |
| `crypto/sign` | 1,096.56 → 1,196.60 | 1,204.84 (1,017.66–1,623.25) | 1,153.51 (1,049.75–1,690.55) | -4.3% |
| `keys/cert` | 10.91 → 11.99 | 11.63 (10.82–13.42) | 11.89 (10.80–14.56) | +2.2% |
| `keys/private` | 67.48 → 78.44 | 70.91 (66.91–78.26) | 71.00 (66.79–80.82) | +0.1% |
| `xml/fields-groups-500` | 1.37 → 1.53 | 1.42 (1.36–1.84) | 1.42 (1.34–1.68) | +0.1% |
| `xml/profile-groups-500` | 141.04 → 152.38 | 149.93 (136.35–182.56) | 142.00 (137.27–170.53) | -5.3% |
| `xml/status-groups-500` | 113.51 → 119.54 | 129.15 (121.97–143.91) | 129.24 (122.64–134.59) | +0.1% |

Each control had both slower and faster pairs.
The largest median slowdown in isolation was 2.2% on `keys/cert`.
The full runs also showed increases of 0.6% for two-signature verification,
1.3% for encryption and 1.5% for octet signature verification. Those three
ran faster in the pilot. These data cannot establish a persistent slowdown
or rule out a small one.

The same isolation method put `parse/groups-500` at 451.48 → 37.05 µs
(12.19×, paired ratios 11.48× to 13.20×) and `parse/rsa` at
16.04 → 11.14 µs (1.44×).

We then held the ciphertext constant for twelve more alternating pairs
(84 batches per build). We also repeated the certificate control in those
binaries. The last two columns compare the medians within each pair.

| Control | Main → change µs | Time change | Changes across pairs | Slower pairs |
| --- | ---: | ---: | ---: | ---: |
| `crypto/decrypt` | 1,156.72 (1,103.63–1,573.00) → 1,157.20 (1,095.33–1,813.99) | +0.04% | -5.3% to +15.4% | 6/12 |
| `keys/cert` | 10.75 (10.30–13.21) → 10.75 (10.31–12.50) | -0.01% | -3.1% to +2.6% | 5/12 |

### What Bergshamra measures

The closest comparison is a DOM with namespaces. Both the
[crypto reader](../src/crypto/document.rs) and Bergshamra use Uppsala.
Times below come from the same reader benchmark on the changed build
and include dropping each result.

| Input | Qualified saml-rs DOM | Uppsala | Bergshamra owned | Uppsala heap | Bergshamra owned heap |
| --- | ---: | ---: | ---: | ---: | ---: |
| RSA | 11.25 (10.72–14.37) | 3.18 (3.00–3.79) | 3.34 (3.04–3.68) | 5 / 9,016 / 9,016 | 6 / 13,620 / 13,620 |
| 100 groups | 16.52 (15.77–18.03) | 18.69 (17.37–26.21) | 19.11 (18.15–25.51) | 11 / 52,960 / 50,032 | 12 / 75,911 / 72,983 |
| 500 groups | 34.74 (31.07–41.39) | 76.22 (72.63–92.97) | 78.15 (75.17–87.23) | 13 / 211,136 / 200,576 | 14 / 307,287 / 296,727 |
| 500, distinct names | 52.15 (50.02–60.79) | 76.54 (73.01–102.34) | 81.52 (75.74–110.85) | 13 / 211,136 / 200,576 | 14 / 307,287 / 296,727 |
| 500, distinct URIs | 306.83 (294.97–427.03) | 164.92 (150.45–206.01) | 159.99 (154.40–189.46) | 19 / 235,328 / 212,672 | 20 / 331,479 / 308,823 |

In `bergshamra-xml` 0.12.3, `src/document.rs` lines 197–201 and 233–235,
`XmlDocument::parse` validates and retains an owned string. The owned column
includes making that copy. Calling `parse_doc` builds another borrowed DOM.
The Uppsala column measures just `uppsala::parse(&str)`. Its defaults include
a depth cap of 128 and allow DTDs (`uppsala` 0.12.3, `src/lib.rs` lines
159–162 and `src/parser.rs` lines 31, 75–86 and 116–119). The local DOM
owns its strings, rejects DTDs and enforces [the XML limits](../src/xml/dom.rs).

On the uniform 500-group input, the qualified DOM took less time and
peaked at 116,539 B versus 200,576 B for Uppsala. It still made 128
allocations to Uppsala's 13. Uppsala took less time on small RSA and
on the input with 503 distinct namespace URIs. The latter changes a
declaration on every value. The local reader has to resolve it, expand
the type and store fresh attributes.

A separate control measured the reader up to and including element
namespace resolution. It scanned every event, normalized the attributes
and maintained the declaration stack, without resolving attribute names
or building a DOM. The seven batches followed a warmup of at least 25 ms.

| Input | Main scan µs | Change scan µs | Scan allocations, main → change | Uppsala DOM µs in the same control |
| --- | ---: | ---: | ---: | ---: |
| RSA | 5.63 (5.53–6.46) | 5.57 (5.38–5.83) | 55 → 44 | 3.29 (3.18–3.51) |
| 500 groups, distinct URIs | 198.01 (188.60–206.09) | 157.42 (155.57–160.86) | 2,064 → 1,053 | 155.47 (152.69–156.92) |

With a different URI on every value, that partial scan already costs about
as much as Uppsala's full parse. Reducing DOM allocations alone would
still leave 5.57 µs of work on RSA, versus 3.29 µs for Uppsala.

In the [historical run](RESULTS.md), the
[Gamlastan 0.12.0 adapter](benches/sso/reference.rs) called `parse_secure`
and built an owned, typed SAML response.
It took 100 µs (89–112) and [used](MEMORY.md) 567 allocations, 376,744
cumulative bytes and 315,184 peak bytes for 500 groups. Those figures came
from a different run and operation. We excluded them from the speedup calculation.

### Where the time went

We ran the DOM modules separately with the same release optimizations
and dependencies. These diagnostic probes use shorter batches and
overlap. For example, the namespace probe reads events and normalizes
attributes. Its timings cannot be added to those of the DOM.

| Work on `groups-500` | Main, µs | Change, µs | Allocations, main → change |
| --- | ---: | ---: | ---: |
| Validate XML characters | 45.5 | 3.1 | 0 → 0 |
| Read every quick-xml event | 41.0 | unchanged code | 6 |
| Also iterate attributes and check duplicate names | 79.2 | unchanged code | 530 |
| Also normalize values | 92.8 | unchanged code | 530 |
| Also track declarations and resolve element names | 157.8 | 124.0 | 1,556 → 545 |

Reading every event took longer than the 35.96 µs target. The reader
uses [quick-xml’s stream](https://docs.rs/quick-xml/0.42.0/quick_xml/reader/struct.Reader.html#method.stream)
to advance over a complete, checked sibling after the previous end tag.
The reader stack stays at the parent (`quick-xml` 0.42.0,
`src/reader/mod.rs` lines 722–737). Uppsala 0.12.3 uses the same idea of
comparing a closing name with a validated opening name in `src/pull.rs`
lines 1403–1420. Its tokenizer also reuses temporary attribute storage
(line 337), as does roxmltree 0.21.3 (`src/parse.rs` line 1025).

Allocation backtraces for one 500-group parse account for the totals below.
Counts include reallocations. Each column reports requests / cumulative bytes.

| Allocation site | Main | Change |
| --- | ---: | ---: |
| Copied namespace prefixes | 1,011 / 2,532 | 0 / 0 |
| Local element names | 539 / 7,458 | 0 / 0 |
| Attribute names | 532 / 2,246 | 0 / 0 |
| Attribute values | 532 / 5,319 | 14 / 599 |
| Text | 511 / 12,111 | 7 / 1,574 |
| Temporary attributes and expanded names | 528 / 84,240 | 2 / 960 |
| Retained attribute collections | 522 / 29,792 | 23 / 2,216 |
| quick-xml duplicate checks | 524 / 33,600 | 25 / 1,664 |
| Element vectors during parsing | 32 / 134,880 | 32 / 125,552 |
| Element vectors during drop | 3 / 64,080 | 1 / 1,792 |
| Namespace storage and expanded type | 17 / 1,866 | 17 / 1,866 |
| quick-xml start events | 6 / 306 | 6 / 306 |
| **Total** | 4,757 / 378,430 | 127 / 136,529 |

In a separate series on this input, checking bytes before decoding
individual characters reduced 384 µs to 308 µs. Borrowing prefixes
reduced that to 288 µs. Reusing attribute scratch space and detecting
normalization from the decoded value brought it to 268 µs. Reusing the
validated opening of a plain sibling while still cloning strings took 71 µs.
Sharing immutable attribute slices brought it to 43 µs. An intermediate
design shared the entire header and kept text inline. On 500 groups it took
27 µs and peaked at 87,170 B, but it made 266 allocations. On RSA it took
12.3 µs and made 245 allocations, three more than main. Keeping a separate
attribute vector per element took 51 µs and 1,683 allocations on 500 groups.

In this series, the final layout took 29 µs and 127 allocations on 500
groups, and 10.0 µs and 115 allocations on RSA. It keeps short strings inline with
[compact_str](https://docs.rs/compact_str/) and shares
only the immutable attributes and existing namespace and type data.

Counting siblings up front took 34 µs and raised peak usage to 175,759 B.
Buffering them took 29 µs but allocated 231,089 B. Growing the child vector
as elements arrive avoids both costs. During destruction the larger vector
can hold pending elements only if it has room. For 512 one-character leaves
with other nodes pending, always swapping increased the peak from 128,098 to
172,480 B. Checking capacity first reduced it to 115,248 B.

We also tried storing the attribute type and a vector behind one shared
pointer. In a head-to-head probe, this reduced the 500-group peak from
102,547 to 89,571 B at the cost of 150 allocations instead of 127. When we
varied both local names and namespace URIs, the peak rose from 183,055 to
190,015 B and the allocation count rose from 2,637 to 3,159. We kept
the immutable slice.

Changing the name or value of one extra short attribute on each sibling
forced the regular reader. Either change took about 268 µs and 1,125
allocations, compared with 30 µs and 127 allocations for a constant extra
attribute. In that study, indenting between the 500 values took 240 µs.
The reader could only reuse attributes when the next start tag followed
the previous end tag immediately. The [indentation study](#indentation-between-attribute-values)
measures the same optimization across whitespace.

## Reproduce

Use an idle host. For the component benchmark with the shared SSO tree,
run `tests::benchmarks::components` on `6136d0eb9` and `147e79e45`.
The public benchmark normally generates fresh POSTs. To compare the same
POST, save its fields and request ID and restore the pending request from
its snapshot before timing [acceptance](benches/sso/login.rs).

From the repository root, generate the signed corpus once.
Each run generates new IDs and signatures. Keep those files for both builds.

```sh
export SAML_BENCH_CORPUS="$(mktemp -d)/corpus"
cargo bench --locked --manifest-path benchmarks/Cargo.toml --features allocations -- --test
```

Run the original component benchmark on each revision. To run the extra
controls on the baseline, copy [the reader benchmark](../src/tests/benchmarks/xml.rs)
to the same path there and append `mod xml;` to `src/tests/benchmarks.rs`.
Run the two tests separately and alternate the order of the revisions.

```sh
cargo test --release --locked -p saml-rs --lib -- tests::benchmarks::components \
    --ignored --exact --test-threads=1 --show-output
cargo test --release --locked -p saml-rs --lib -- tests::benchmarks::xml::readers \
    --ignored --exact --test-threads=1 --show-output
```

For the heap pass, use [the benchmark runner](run.py) with the same corpus.
Save `component-heap.log` before measuring the other revision.

```sh
PYTHONPATH=benchmarks python3 - <<'PY'
import os
from pathlib import Path
import run

run.COMPONENTS[:2] = ["tests::benchmarks::components", "tests::benchmarks::xml::readers"]
run.component_heap(Path(os.environ["SAML_BENCH_CORPUS"]).parent)
PY
```

For the focused run, append this test to `src/tests/benchmarks.rs` in
disposable copies of each revision. Use the same flags as above with
`tests::benchmarks::only_groups_500`. Run twelve pairs, alternating the
first revision each time.

```rust
#[test]
#[ignore]
fn only_groups_500() -> Result<(), Box<dyn std::error::Error>> {
    let limits = XmlLimits::default();
    let dir = std::path::PathBuf::from(std::env::var("SAML_BENCH_CORPUS")?);
    let source = std::fs::read_to_string(dir.join("groups-500.xml"))?;
    let xml = source.as_str();
    measure("parse/groups-500", || {
        dom::parse_document(black_box(xml), limits)
    })?;
    Ok(())
}
```

To repeat an isolated component control, use a disposable copy of each
revision. Insert the following filter before `let mut iterations = 1;`
in `measure` in `src/tests/benchmarks.rs`. Set `SAML_ONLY` to the row
name, such as `crypto/decrypt`, then run `tests::benchmarks::components`
in six pairs, alternating the first revision. This keeps the setup and
the timed operation for that row.

```rust
if std::env::var("SAML_ONLY").ok().as_deref() != Some(name) {
    return Ok(());
}
```

For the fixed-ciphertext run, save the output of `encrypt()?` once in
the disposable baseline. In both copies, read that file into `encrypted`
with `std::fs::read_to_string` before constructing the decryption closure.
Run `crypto/decrypt` and `keys/cert` separately, with twelve pairs per row.
