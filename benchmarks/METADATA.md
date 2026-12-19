# Metadata import and lookup

Importing 1,000 minimal IdPs took **843.25 µs** including the index,
down from 1,309.86 µs. Throughput rose 55.3%. The three paired
speedups ranged from 1.49× to 1.55×. The peak fell
44.8% and was 77.6% below Gamlastan's on the same input.

| Build | µs (range) | Ops/s | Allocations | Cumulative bytes | Peak net bytes |
| --- | ---: | ---: | ---: | ---: | ---: |
| Before | 1,309.86 (1,279.60–1,353.39) | 763 | 13,041 | 2,699,136 | 2,274,370 |
| Opt | 843.25 (829.81–906.55) | 1,186 | 8,036 | 1,515,886 | 1,255,308 |
| Gamlastan | 715.02 (706.35–723.10) | 1,399 | 12,030 | 5,790,348 | 5,606,892 |
| Opt vs before | −35.6% | +55.3% | −38.4% | −43.8% | −44.8% |
| Opt vs Gamlastan | +17.9% | −15.2% | −33.2% | −73.8% | −77.6% |

The [times by case](#times-by-case) and [heap counts](#heap-by-case)
cover individual roles, aggregate imports, verification, MDQ and controls.
The libraries do different work. See [what the operations include](#what-the-operations-include).

## What changed for callers

The public API and trust policies are unchanged. Importing an individual
IdP took 5.952 µs instead of 12.31 µs. Importing an SP took 4.167 µs
instead of 9.026 µs. Verifying and refreshing the MDQ entry took 25.4%
less time for the IdP and 24.4% less for the SP. The cached IdP read moved
from 1.258 to 1.260 ns. Its ranges overlap, so these runs do not establish
a slowdown.

Gamlastan imported the flat aggregate 128 µs faster. Looking up the last
IdP took 2.595 µs in Gamlastan and 0.722 µs in Opt, down from 4.000 µs.
That advantage depends on the search position and the different work
each library does. Enumerating all 1,000 IdPs still took 806 µs in Opt
and 200 µs in Gamlastan.

The lower peak for minimal imports does not extend to every case. Both
signed aggregate imports used about 30% less peak heap than before but
peaked 2.3% above Gamlastan's median. The signed flat import still took
1,729 µs. The isolated XML read took 600 µs. Signature verification also
parses the original bytes with Bergshamra and checks coverage.

## Where the time went

In a separate diagnostic run on the baseline, a bounded XML read took
1,255 µs of the 1,324 µs import. Building the index took 65 µs and copying
the input into shared storage took 5.4 µs. These measurements overlap.
The CPU samples pointed to attribute parsing, name checks, normalization
and allocation in the XML reader.

Reading the last member again as an XML fragment cost 1.60 µs and 27
allocations. Looking for group extensions among its siblings cost another
0.95 µs. Computing the lifetime bounds took 0.044 µs. For one SimpleSAMLphp
IdP, copying the selected role took 0.44 µs and 12 allocations. Grouping
its certificates took 0.27 µs. These are medians of five batches on fixed
inputs. They guided the changes and do not enter the comparison below.

For a literal XML 1.0 attribute, one pass checks for bytes below space,
`&` and `<`. Other values still go through the existing rejection of
literal `<` and quick-xml's [attribute normalization](https://www.w3.org/TR/xml/#AVNormalize).
The document character check and limits on decoded values still apply.
In two exploratory runs, this scan took the flat XML read from 1,012 and
922 µs to 821 and 837 µs. A short-circuiting scan took 900 and 861 µs.

The reader shares an attribute list only when the source bytes match
an already checked list in the same document. A reusable list contains
neither namespace declarations nor prefixed attributes. The reader still
resolves the element in the current scope and charges the namespace
budgets. Four slots, selected by the length of the element name, bound the
storage. A collision can evict a list, but a hit requires matching bytes.
Compared with two slots selected by depth, four by name length cut
allocations on a signed flat import from 6,446 to 5,648. In two exploratory
rounds, the flat signed XML read fell from 681 to 643 µs. The individual IdP
import took 2.6% longer in this comparison. Both prototypes predate the
attribute scan. The reader also avoids reserving space for four children
when the only child is followed immediately by its parent's closing tag.

Import, role selection and signature checks share a namespace-aware tree.
The signature provider still verifies the original XML. The aggregate
records each unique member's byte offset and which children of each group
contain metadata extensions. Lookup follows the offset through the ordered
children and reads only the extensions of groups on that path. It still
selects the requested SAML 2.0 roles and applies the inherited bounds.

Reserving the index from the root child count underestimated nested groups
and included unrelated children. Counting members with an ID first also
works for nested groups. It overestimates the number of keys when IDs
repeat. For 1,000 identical IDs, the isolated index peak rose from 306 to
83,992 bytes. The full import peak fell from 2,151,459 to 1,255,420 bytes.
The lookup still reports a duplicate.

## Measurement conditions

The baseline used the same library source as `33883a01b`. Opt used
[`e39f50c07`](https://github.com/salasebas/saml-rs/tree/e39f50c075f385bde448dfa3e6e161537352851d)
(`src` tree `e9ea94193a302096ae9a0219a0d18f84aabeb5e0`).
Both builds predate [verification key reuse](VERIFICATION.md). The signed
timings therefore include loading the public key on each import.

The local driver linked the locked benchmark dependencies with the default RustCrypto
provider, serde, quick-xml 0.42.0, Bergshamra 0.12.3 and Gamlastan 0.12.0.
The host ran macOS 26.7.3 on an 18-core Apple M5 Pro with 48 GB of memory.
Rust 1.99.1 targeted arm64 with optimization level 3, 16 codegen units
and the system allocator.

The local comparison is preliminary. Three complete rounds ran in order
before–Opt–Gamlastan, Gamlastan–Opt–before and Opt–Gamlastan–before.
The driver reversed the case groups in the second round. The order was
not fully balanced. It checked CPU load before, during and after each
group and discarded busy groups. We stopped during the fourth round
because of persistent contention and excluded that round from every case.
Only the baseline CPU profiles passed the load checks.
Each measurement warmed up, doubled the iteration count to reach at least
22 ms, then timed five batches at that size. The driver dropped the result
inside each iteration. A separate build with allocation-counter 0.8.1
measured five warmed operations per case. The peak is the largest net
increase in live heap bytes on the measuring thread. It excludes prepared
inputs and does not measure process RSS.

As a cross-check, the public Criterion 0.7.0 benchmark ran three more
rounds with the two Cargo-built libraries. Its median estimates for
`metadata/aggregate-1000` were 1,295.94 µs before, 855.09 µs in Opt and
718.76 µs in Gamlastan. For `metadata/lookup-1000` they were 3.769,
0.652 and 2.485 µs. Each run used 300 ms of warm-up, a one-second target,
30 samples and 5,000 resamples. These times are separate from the tables.
The allocation build of the public benchmark matched all 12 overlapping
saml-rs Opt and Gamlastan cases on all three heap metrics.

A second check repeated the flat minimal and both signed aggregate imports
in five more processes per build. All counters for saml-rs stayed constant
over the 30 calls per case. Gamlastan's signed peak ranged from 5,607,513
to 5,705,817 bytes for flat inputs and 5,608,681 to 5,706,985 for nested
inputs. Its other counters stayed constant. The tables report the original
five-call medians.

The [published timings](RESULTS.md) and [heap counts](MEMORY.md) are
historical. They report 2,106.35 µs and 29,044 allocations on saml-rs
`622da310e` for the flat aggregate. The baseline here already includes
subsequent XML improvements. All deltas use the new runs.

## What the operations include

- `minimal` uses the 477,891-byte input from `metadata/aggregate-1000`.
  `nested` adds an outer group with a validity bound. `signed` uses 400 IdPs,
  one certificate per member and an RSA-SHA256 signature over the root.
  `large` uses 10,000 IdPs and raises only the saml-rs input byte limit to
  8 MiB. `duplicates` repeats the same ID with different service URLs.
- `parse` and `xml` read XML without verifying signatures. `index` starts
  with a parsed tree and no rejected members. `lookup` asks for the last
  ID after import and any signature verification. The last position makes
  a linear search more expensive than an early hit.
- Gamlastan parses a borrowed tree with `parse_secure` and materializes
  the descriptors on import. It builds no comparable index. Its lookup
  flattens the entity list, finds the ID and clones the entity. Its
  enumeration filters for SAML 2.0 IdPs and clones each matching entity.
  saml-rs retains the XML and tree, indexes the members and constructs
  each requested descriptor with its inherited data. The libraries apply
  different validation policies and resource limits.
- Individual imports use SimpleSAMLphp 2.5.2 fixtures. The signed cases
  use fixed test documents. Gamlastan starts with a prepared verifier.
  The measured saml-rs builds set up the verifier from the pinned
  certificates in each call.
  For the attribute authority, the Gamlastan adapter selects the first
  HTTPS SOAP service from the matching roles. Both return the same URL.
- MDQ refresh replaces a live entry at a fixed time without network I/O.
  The cache read uses that entry. The inheritance cases use the federation
  fixture and a single-member variant with an organization. The request
  and response controls exercise the same XML reader outside metadata.

Run these commands from the repository root on an idle machine. The first
two cover the public Criterion benchmarks. The third separates parsing,
indexing, import and lookup for flat and nested inputs with and without a
signature. These cases also form part of the local comparison. The exact
three-round protocol and extra probes used a separate local driver.

```sh
cargo bench --locked --manifest-path benchmarks/Cargo.toml --bench sso -- '^metadata/' --noplot
cargo bench --locked --manifest-path benchmarks/Cargo.toml --features allocations --bench sso -- --test '^metadata/'
cargo test --release --locked -p saml-rs --features serde --lib -- \
  tests::benchmarks::aggregate::aggregate_components --ignored --exact --test-threads=1 --show-output
```

## Times by case

Each time is the median of the three round medians in microseconds per
operation. Parentheses give the smallest and largest of those medians.
Throughput is the reciprocal of the unrounded time. The two rightmost
columns show the percentage change in operations per second. A dash
means that the driver has no matching comparison.

| Case | Before, µs | Opt, µs | Gamlastan, µs | Opt ops/s | vs before | vs Gamlastan |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `minimal/flat/import` | 1,309.86 (1,279.60–1,353.39) | 843.25 (829.81–906.55) | 715.02 (706.35–723.10) | 1,186 | +55.3% | −15.2% |
| `minimal/flat/parse` | 1,276.53 (1,227.10–1,286.84) | 826.72 (811.73–864.35) | 292.94 (286.42–303.39) | 1,210 | +54.4% | −64.6% |
| `minimal/flat/index` | 66.32 (63.79–67.60) | 26.45 (26.45–28.11) | — | 37,806 | +150.7% | — |
| `minimal/flat/lookup` | 4.000 (3.853–4.059) | 0.722 (0.703–0.746) | 2.595 (2.543–2.824) | 1,385,644 | +454.3% | +259.6% |
| `minimal/nested/import` | 1,369.51 (1,279.32–1,375.42) | 885.76 (883.29–902.79) | 711.85 (697.16–750.25) | 1,129 | +54.6% | −19.6% |
| `minimal/nested/parse` | 1,247.04 (1,193.72–1,248.62) | 835.55 (822.69–875.43) | 294.38 (290.13–306.32) | 1,197 | +49.2% | −64.8% |
| `minimal/nested/index` | 81.09 (76.70–82.02) | 26.74 (26.49–27.38) | — | 37,392 | +203.2% | — |
| `minimal/nested/lookup` | 4.104 (3.967–4.216) | 0.859 (0.824–0.873) | 2.815 (2.750–2.846) | 1,163,638 | +377.6% | +227.6% |
| `signed/flat/import` | 2,787.86 (2,780.82–2,842.55) | 1,729.41 (1,701.36–1,732.23) | 1,268.79 (1,255.93–1,279.72) | 578 | +61.2% | −26.6% |
| `signed/flat/parse` | 828.23 (824.55–881.37) | 600.28 (599.30–605.94) | 406.25 (401.74–418.25) | 1,666 | +38.0% | −32.3% |
| `signed/flat/index` | 21.85 (21.66–21.90) | 10.83 (10.62–11.05) | — | 92,305 | +101.7% | — |
| `signed/flat/lookup` | 4.572 (4.485–4.656) | 0.836 (0.833–0.869) | 1.282 (1.158–1.375) | 1,196,043 | +446.8% | +53.4% |
| `signed/nested/import` | 2,812.04 (2,794.68–2,943.68) | 1,712.93 (1,687.89–1,778.93) | 1,256.66 (1,256.34–1,332.07) | 584 | +64.2% | −26.6% |
| `signed/nested/parse` | 813.82 (812.23–830.04) | 594.72 (592.25–625.10) | 415.92 (408.48–423.12) | 1,681 | +36.8% | −30.1% |
| `signed/nested/index` | 28.40 (27.32–28.99) | 11.01 (10.65–11.02) | — | 90,821 | +157.9% | — |
| `signed/nested/lookup` | 4.680 (4.614–4.880) | 0.967 (0.956–0.978) | 1.171 (1.147–1.230) | 1,034,420 | +384.1% | +21.1% |
| `metadata/idp` | 12.31 (12.15–12.95) | 5.952 (5.945–6.094) | 3.157 (3.068–3.223) | 167,998 | +106.9% | −47.0% |
| `metadata/sp` | 9.026 (8.868–9.540) | 4.167 (4.105–4.214) | 2.152 (2.145–2.154) | 239,998 | +116.6% | −48.4% |
| `metadata/verify` | 86.53 (84.81–90.77) | 68.44 (67.04–68.88) | 44.00 (43.50–44.57) | 14,612 | +26.4% | −35.7% |
| `metadata/verify-sp` | 98.01 (91.46–98.07) | 74.60 (73.46–74.61) | 49.82 (49.12–50.19) | 13,405 | +31.4% | −33.2% |
| `metadata/verify-aa` | 81.30 (80.12–81.58) | 70.89 (70.76–72.59) | 49.62 (48.65–49.96) | 14,106 | +14.7% | −30.0% |
| `descriptor/idp` | 13.11 (12.86–13.25) | 6.265 (6.248–6.576) | — | 159,619 | +109.3% | — |
| `descriptor/sp` | 9.662 (9.526–9.670) | 4.477 (4.425–4.510) | — | 223,352 | +115.8% | — |
| `untyped/idp` | 11.50 (11.22–11.55) | 5.538 (5.399–5.749) | — | 180,570 | +107.6% | — |
| `untyped/sp` | 8.088 (8.021–8.380) | 3.844 (3.826–3.940) | — | 260,132 | +110.4% | — |
| `mdq/refresh-idp` | 90.56 (90.07–91.32) | 67.59 (67.40–69.24) | — | 14,796 | +34.0% | — |
| `mdq/refresh-sp` | 97.87 (96.81–99.33) | 73.94 (73.40–75.59) | — | 13,524 | +32.4% | — |
| `mdq/cached-idp` | 0.001258 (0.001257–0.001267) | 0.001260 (0.001256–0.001284) | — | 793,682,919 | −0.1% | — |
| `mdq/cached-sp` | 0.001254 (0.001248–0.001255) | 0.001246 (0.001242–0.001256) | — | 802,558,557 | +0.7% | — |
| `inherited/single` | 21.75 (21.70–21.78) | 5.639 (5.624–5.843) | — | 177,337 | +285.8% | — |
| `inherited/idp` | 3.980 (3.959–4.180) | 1.157 (1.129–1.161) | — | 864,670 | +244.1% | — |
| `inherited/sp` | 2.669 (2.617–2.902) | 0.778 (0.778–0.785) | — | 1,284,908 | +242.9% | — |
| `iterate/minimal` | 4,226.06 (4,179.75–4,790.05) | 806.34 (787.08–865.76) | 200.32 (187.93–202.97) | 1,240 | +424.1% | −75.2% |
| `iterate/signed` | 1,915.49 (1,896.64–2,062.14) | 379.35 (376.53–390.28) | 95.25 (93.77–100.47) | 2,636 | +404.9% | −74.9% |
| `large/flat/import` | 12,601.73 (12,337.88–13,936.67) | 8,277.74 (8,176.57–8,365.03) | 7,591.72 (7,461.62–8,463.95) | 121 | +52.2% | −8.3% |
| `large/flat/parse` | 11,964.40 (11,734.98–13,193.27) | 7,990.45 (7,855.78–8,235.46) | 2,860.39 (2,854.36–2,882.49) | 125 | +49.7% | −64.2% |
| `large/flat/index` | 587.36 (579.76–588.98) | 266.39 (262.06–266.56) | — | 3,754 | +120.5% | — |
| `large/flat/lookup` | 13.77 (13.69–13.90) | 0.741 (0.694–0.743) | 27.96 (27.23–33.21) | 1,350,100 | +1759.4% | +3675.4% |
| `minimal/duplicates/import` | 1,294.80 (1,274.46–1,304.00) | 847.51 (837.29–852.47) | 721.35 (709.21–723.05) | 1,180 | +52.8% | −14.9% |
| `minimal/duplicates/index` | 36.57 (36.30–38.97) | 25.72 (25.66–26.19) | — | 38,881 | +42.2% | — |
| `xml/request` | 2.379 (2.322–2.439) | 2.227 (2.167–2.255) | 0.596 (0.590–0.638) | 449,050 | +6.8% | −73.2% |
| `xml/response` | 9.062 (8.949–9.362) | 8.487 (8.248–8.746) | 2.709 (2.604–2.750) | 117,825 | +6.8% | −68.1% |
| `xml/idp` | 4.778 (4.711–4.896) | 4.744 (4.576–4.800) | 2.349 (2.302–2.356) | 210,795 | +0.7% | −50.5% |
| `xml/sp` | 3.494 (3.340–3.581) | 3.207 (3.163–3.242) | 1.444 (1.421–1.450) | 311,799 | +9.0% | −55.0% |
| `xml/verify` | 5.472 (5.262–5.557) | 4.974 (4.917–4.991) | 2.283 (2.207–2.407) | 201,055 | +10.0% | −54.1% |
| `xml/verify-sp` | 5.511 (5.499–5.840) | 5.053 (5.044–5.093) | 2.550 (2.493–2.754) | 197,884 | +9.1% | −49.5% |
| `xml/inherited` | 4.828 (4.811–4.892) | 4.540 (4.525–4.746) | 1.141 (1.139–1.145) | 220,264 | +6.3% | −74.9% |

## Heap by case

Each cell gives **allocations / cumulative bytes / peak net bytes** per
operation. The values are medians of five separate measurements.

| Case | Before | Opt | Gamlastan |
| --- | ---: | ---: | ---: |
| `minimal/flat/import` | 13,041 / 2,699,136 / 2,274,370 | 8,036 / 1,515,886 / 1,255,308 | 12,030 / 5,790,348 / 5,606,892 |
| `minimal/flat/parse` | 12,028 / 1,997,690 / 1,674,936 | 8,032 / 953,966 / 695,148 | 19 / 1,679,280 / 1,642,800 |
| `minimal/flat/index` | 1,012 / 223,534 / 171,121 | 3 / 84,008 / 83,992 | — |
| `minimal/flat/lookup` | 68 / 6,227 / 3,038 | 23 / 1,430 / 1,366 | 16 / 17,098 / 12,288 |
| `minimal/nested/import` | 14,047 / 2,716,584 / 2,291,082 | 8,043 / 1,516,982 / 1,255,636 | 12,032 / 5,791,348 / 5,607,892 |
| `minimal/nested/parse` | 12,033 / 1,998,922 / 1,675,816 | 8,037 / 954,814 / 695,644 | 19 / 1,679,648 / 1,643,168 |
| `minimal/nested/index` | 2,013 / 239,630 / 185,529 | 5 / 84,136 / 84,056 | — |
| `minimal/nested/lookup` | 71 / 6,371 / 3,046 | 26 / 1,566 / 1,502 | 17 / 25,098 / 16,192 |
| `signed/flat/import` | 16,109 / 11,303,057 / 8,170,660 | 5,648 / 7,002,703 / 5,737,277 | 6,302 / 7,228,251 / 5,607,513 |
| `signed/flat/parse` | 7,659 / 2,054,805 / 1,860,235 | 5,265 / 1,272,057 / 1,128,559 | 18 / 2,647,744 / 2,617,408 |
| `signed/flat/index` | 410 / 59,190 / 42,769 | 3 / 21,032 / 21,016 | — |
| `signed/flat/lookup` | 89 / 15,051 / 7,117 | 28 / 4,302 / 4,174 | 17 / 10,409 / 6,345 |
| `signed/nested/import` | 16,520 / 11,311,833 / 8,172,308 | 5,657 / 7,004,287 / 5,738,405 | 6,304 / 7,229,419 / 5,608,681 |
| `signed/nested/parse` | 7,662 / 2,055,461 / 1,860,827 | 5,268 / 1,272,713 / 1,129,151 | 18 / 2,648,152 / 2,623,960 |
| `signed/nested/index` | 811 / 65,686 / 46,425 | 5 / 21,160 / 21,080 | — |
| `signed/nested/lookup` | 92 / 15,195 / 7,261 | 31 / 4,438 / 4,310 | 18 / 13,609 / 7,296 |
| `metadata/idp` | 193 / 40,733 / 20,848 | 89 / 23,171 / 18,688 | 32 / 14,404 / 14,092 |
| `metadata/sp` | 152 / 27,975 / 13,371 | 65 / 15,629 / 12,010 | 25 / 9,972 / 9,972 |
| `metadata/verify` | 637 / 149,026 / 52,516 | 397 / 93,922 / 39,366 | 204 / 63,629 / 23,251 |
| `metadata/verify-sp` | 661 / 160,032 / 56,817 | 418 / 101,557 / 42,695 | 248 / 72,376 / 30,928 |
| `metadata/verify-aa` | 528 / 116,525 / 46,693 | 393 / 85,960 / 31,641 | 252 / 66,354 / 28,052 |
| `descriptor/idp` | 208 / 41,301 / 20,873 | 103 / 23,613 / 19,098 | — |
| `descriptor/sp` | 167 / 28,547 / 13,400 | 79 / 16,077 / 12,426 | — |
| `untyped/idp` | 159 / 39,212 / 20,663 | 82 / 22,288 / 17,805 | — |
| `untyped/sp` | 116 / 26,951 / 13,182 | 60 / 15,062 / 11,443 | — |
| `mdq/refresh-idp` | 709 / 163,830 / 52,516 | 397 / 93,922 / 39,366 | — |
| `mdq/refresh-sp` | 732 / 175,464 / 56,817 | 418 / 101,557 / 42,695 | — |
| `mdq/cached-idp` | 0 / 0 / 0 | 0 / 0 / 0 | — |
| `mdq/cached-sp` | 0 / 0 / 0 | 0 / 0 / 0 | — |
| `inherited/single` | 324 / 48,586 / 18,616 | 100 / 16,073 / 10,858 | — |
| `inherited/idp` | 89 / 8,442 / 4,023 | 35 / 3,053 / 2,349 | — |
| `inherited/sp` | 71 / 5,775 / 2,641 | 25 / 1,424 / 1,360 | — |
| `iterate/minimal` | 69,002 / 6,249,506 / 3,117 | 24,001 / 1,452,466 / 1,405 | 7,009 / 762,132 / 12,288 |
| `iterate/signed` | 36,002 / 6,029,106 / 7,196 | 11,601 / 1,729,466 / 4,213 | 3,608 / 907,540 / 6,345 |
| `large/flat/import` | 130,048 / 28,178,248 / 23,356,914 | 80,040 / 16,565,822 / 13,187,164 | 120,041 / 59,416,356 / 56,861,316 |
| `large/flat/parse` | 120,032 / 21,535,850 / 17,519,016 | 80,036 / 11,096,126 / 7,752,270 | 26 / 16,806,888 / 16,315,752 |
| `large/flat/index` | 10,015 / 1,844,486 / 1,375,242 | 3 / 671,784 / 671,768 | — |
| `large/flat/lookup` | 68 / 6,231 / 3,038 | 23 / 1,434 / 1,370 | 20 / 262,860 / 196,608 |
| `minimal/duplicates/import` | 13,032 / 2,498,974 / 2,151,459 | 8,036 / 1,515,998 / 1,255,420 | 12,030 / 5,790,786 / 5,607,330 |
| `minimal/duplicates/index` | 1,003 / 23,260 / 306 | 3 / 84,008 / 83,992 | — |
| `xml/request` | 35 / 5,107 / 4,081 | 35 / 4,723 / 3,697 | 5 / 2,000 / 2,000 |
| `xml/response` | 110 / 21,734 / 17,432 | 110 / 17,894 / 13,592 | 5 / 8,560 / 8,560 |
| `xml/idp` | 61 / 12,679 / 10,678 | 61 / 12,679 / 10,678 | 8 / 7,896 / 7,792 |
| `xml/sp` | 45 / 8,695 / 7,494 | 45 / 8,695 / 7,494 | 5 / 5,112 / 5,112 |
| `xml/verify` | 72 / 14,804 / 12,088 | 72 / 12,884 / 10,168 | 5 / 7,840 / 7,840 |
| `xml/verify-sp` | 71 / 15,432 / 12,716 | 71 / 13,512 / 10,796 | 5 / 8,904 / 8,904 |
| `xml/inherited` | 68 / 10,530 / 8,963 | 68 / 10,146 / 8,579 | 5 / 3,784 / 3,784 |
