# SAML performance comparison

[Compare operation timings](RESULTS.md) or repeat the short run from the
repository root with Python 3.12+ and the Rust toolchain.
The separate Cargo workspace keeps benchmark dependencies out of the library.

```sh
python3 benchmarks/run.py --quick --rounds 2 --crewjam --opensaml
```

Drop `--crewjam` if Go 1.25+ is unavailable. Drop `--opensaml` if Maven or a
JDK 17+ is unavailable. Omit `--quick` for longer sampling. Add
`--variants` to compare Rust providers and allocators in the CSV.
The runner prints its output directory under `benchmarks/target/`. Keep its
`summary.csv` and logs together. To rebuild the CSV and Markdown from a completed run,
pass that directory to `python3 benchmarks/summary.py`. Review the generated
`RESULTS.md` before copying it here and update the environment below.
Use an idle host when comparing revisions. Shared runners can introduce noise.

For a quick check or a single comparison, run these from `benchmarks/`.

```sh
cargo bench --locked -- --test
cargo bench --locked -- 'finish/groups-500' --noplot
cargo bench --locked --features allocations -- --test
```

## What each row measures

- `login`, `logout`, `artifact` and `name-id-management` run the participating
  local roles together. They exclude the browser, network, TLS, user
  authentication and external storage. SOAP assumes a protected channel.
- `redirect` and `request` build requests. `receive` accepts them at the IdP.
  `issue` builds a response. `finish` consumes it at the SP with the original
  request ID. Generated users have three attributes. The group cases add
  one attribute with 100 or 500 values. Encryption uses AES-256-GCM and
  RSA-OAEP with SHA-256 and MGF1-SHA256.
- `post/signatures-*` accepts unsolicited SimpleSAMLphp responses. The
  second signature covers the assertion. Successful iterations start with
  fresh replay state. The replay case reuses the populated cache. The
  validation clock is fixed to 2026-12-17 00:04:40 UTC. Gamlastan uses
  wall time for cache expiry, so its adapter preserves the remaining lifetime.
- `metadata` separates loading, publication, verification and cached access.
  The synthetic aggregate contains 1,000 minimal IdPs. saml-rs also builds an
  index. The expiry case purges 10,000 keys at once before inserting a pair.
- `binding`, `parse`, `verify`, `keys`, `crypto` and `xml` isolate work.
  The ignored release test in `src/tests/benchmarks.rs` accesses private
  saml-rs functions. Its standalone encryption helper uses RSA-OAEP-MGF1P.
  XML verification includes parsing. **Do not add component rows to a flow.**

## Comparison limits

The shared captures, credentials and generated data are test fixtures.
The Rust peers consume identical generated responses in each process.
Crewjam reads equivalent signed fixtures exported by the Rust preflight
through `SAML_BENCH_CORPUS`. Random IDs and signature bytes vary across runs.
The Go form is already parsed. Crewjam verifies signatures present in the
two-signature fixture, but its policy does not require both. Its P-256 check
rejected the generated response, so that timing is absent.

Gamlastan can reuse loaded keys. saml-rs includes the credential work
performed by its API and constructs pending state or a POST form. Gamlastan
returns a URL or an encoded response. XML parsing builds a limited DOM in
saml-rs and typed objects in the other libraries. OpenSAML checks the XML
signature profile and signatures against a pinned credential. It does not
perform full SSO acceptance here. Its validators use wall time and the
captures expire. A blank cell means no comparable measurement.

## Reading the CSV

Criterion runs three times per build by default, rotating the build order.
The CSV reports the median and range of the per-run medians in nanoseconds.
Private components use seven timed batches after warmup. Go uses five
one-second samples. JMH uses three JVMs with five warmup and five measured
iterations each. These are batch timings, not request percentiles.
Compare `rustcrypto` and `aws-lc` with the same optional capabilities disabled.
Compare `default` and `mimalloc` to isolate the allocator.

Rust counts cumulative allocated bytes on the measuring thread in a separate
run. Go uses `-benchmem` and Java uses JMH's GC profiler. These counters
measure allocation traffic, not peak memory or retained memory. Compare
within a runtime. Estimate serial work in seconds per second by multiplying
milliseconds per call by calls per second and dividing by 1,000.

## Recorded run

The [timings](RESULTS.md) use the command above on 2026-12-17 with the
library at `45f2dbfb`. The host was an Apple M5 Pro with 48 GiB of memory
running macOS 26.7.3 on arm64. The Rust builds used rustc 1.99.1,
saml-rs 0.9.0, Bergshamra 0.12.3 with RustCrypto and Gamlastan 0.12.0.
The public benchmarks enable serde. The private test uses default features.
The other runtimes were Go 1.27.4 with Crewjam 0.6.3 and OpenJDK 27.0.1
with OpenSAML 5.3.0 and JMH 1.37.

The short run used two Criterion passes, each with 50 ms of warmup,
a 200 ms measurement target, 12 samples and 1,000 resamples. Go ran three
300 ms samples. JMH ran two forks with three warmup and three measured
iterations of 500 ms each. Short runs can hide small differences.

SimpleSAMLphp 2.5.2 provided the IdP and SP metadata (3,690 and 2,474 bytes)
and signed responses (4,364 and 6,587 bytes). The DEFLATE input was 783
bytes. Generated RSA responses before Base64 encoding were 4,604 bytes
for three attributes, 22,951 with 100 group values and 96,151 with 500.
The double signature and encrypted assertion cases were 6,899 and 7,759
bytes respectively.
