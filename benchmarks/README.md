# SAML benchmarks

[Results and priorities](RESULTS.md) · [All operations](data/summary.csv) ·
[Process memory](data/rss.csv) · [Clean builds](data/build.csv) ·
[Measurement samples](data/samples.json.gz)

## Repeat the run

Check out `16c1e9db33525909d006f5bc30c64931f524e7fc` for the measured code.
Run these commands at the repository root. Use Python 3.12+, Rust, Go 1.25+,
Maven and JDK 17+. Each process runs separately.

```sh
python3 benchmarks/run.py --quick --rounds 3 --variants --crewjam --opensaml
(
    cd benchmarks
    for i in 1 2 3; do
        SAML_BENCH_RSS=all cargo bench --locked --bench sso > "target/rss$i.csv"
    done
)
for i in 1 2 3; do
    RUSTC_WRAPPER= CARGO_TARGET_DIR="$(mktemp -d)" /usr/bin/time -l \
        cargo build --locked --release -p axum-sp
done
```

The runner prints its directory under `benchmarks/target/`. Pass that path
to `python3 benchmarks/summary.py` to rebuild `summary.csv` from the logs
and Criterion estimates. The measured revision also writes Markdown.
The current generator writes only CSV. For a shorter run omit the optional
peer and variant flags. To time one public case, run
`cargo bench --locked -- 'finish/groups-500' --noplot` in `benchmarks/`.
Set `SAML_BENCH_RSS=groups-500-4` to isolate one RSS workload.

## Run conditions

On 2026-12-18 we used an Apple M5 Pro with 18 cores, 48 GiB RAM and
arm64 macOS 26.7.3. The machine was shared. We ran the suites in sequence
without waiting for idle time. Builds used cached dependencies. The clean
Axum SP builds used empty target directories, default features and no
compiler wrapper. The macOS `time` command measures elapsed wall time.

- Rust 1.99.1, saml-rs 0.9.0, Bergshamra 0.12.3 with RustCrypto,
  Gamlastan 0.12.0 and the system allocator. Public cases enable serde.
  Compare `rustcrypto` with `aws-lc` for provider builds with fewer features,
  and `default` with `mimalloc` for the allocator.
- Criterion 0.7.0 ran three passes in rotating build order. Each used
  50 ms warmup, a 200 ms target, 12 samples and 1,000 resamples.
  Private release tests ran seven batches after calibration to at least
  50 ms. They cover XML, keys, cryptography, codecs and aggregate stages.
- Go 1.27.4 and Crewjam 0.6.3 ran three 300 ms samples with `-benchmem`.
  OpenJDK 27.0.1, Maven 3.9.11, OpenSAML 5.3.0 and JMH 1.37 used two
  512 MiB forks, each with three warmup and three measured 500 ms
  iterations and the GC profiler.

## Read the data

The CSV reports the median and range of pass medians, private batch
averages, Go runs or Java fork medians in ns per operation. These are
separate from the request percentiles in the RSS run. Empty fields mean
unmeasured. Rust heap columns use medians of three separately counted
calls after warmup in the default build. Setup can allocate inputs before
counting and the operation can free them. Compare heap within a runtime.

`login` runs both roles locally. `request` and `redirect` create requests,
`receive` accepts them, `issue` creates responses and `finish` accepts them
against the original request. No browser, network, TLS, user authentication
or external storage runs here. Never add overlapping stages or peaks.
`verify` includes parsing, `verify-tree` starts with a bounded tree and
`verify-cold` starts with fresh pins. Provider rows bypass application checks.

The Rust peers share signed inputs within a process. IDs and signatures
vary between processes. The heap run exports the corpus for private tests,
Go and Java. SimpleSAMLphp 2.5.2 supplied the 4,364 and 6,587 byte POST
captures and 3,690 and 2,474 byte metadata. The DEFLATE input is 783 bytes.
Generated RSA XML with three attributes is 4,604 bytes. Adding 100 or 500
groups gives 22,951 or 96,151 bytes. Double signatures take 6,899 or
98,446 bytes without or with 500 groups. Encrypted assertions give 7,759
or 129,823 bytes. The 1,000-IdP aggregate is 477,891 bytes.

## Comparison limits

- The saml-rs adapter copies POST fields and clones attributes for isolated
  issuance. Gamlastan borrows inputs there. Complete flows include each
  API's own state and output work. Both reuse RSA keys. Assertion encryption
  uses AES-256-GCM and RSA-OAEP with SHA-256 and MGF1-SHA256. The standalone
  encryption tests use OAEP-MGF1P. Compression settings differ.
- Captured POSTs are unsolicited. The validation clock is 2026-12-17
  00:04:40 UTC. Gamlastan adjusts cache lifetime for wall time. Success
  uses fresh replay state. Replay rejection starts with a populated cache.
  Gamlastan inserts two keys independently. saml-rs inserts the pair atomically.
- For `reject/signature`, both Rust receivers start with the same POST
  value after a one-character change to `SignatureValue`. Both stop at
  refusal. The Gamlastan adapter builds an owned response before inspecting
  the signature result. saml-rs copies the POST field and applies its own
  validation policy. These costs differ even at the same entry point.
  `reject/base64` sends `!` through both receivers. The published Gamlastan
  rows at `16c1e9db3` measured only decoding through XML verification and
  Base64 decoding, respectively. Run `reject/signature-verify` and
  `reject/base64-decode` to reproduce those narrower controls.
- Crewjam starts with parsed forms, checks signatures present without
  requiring both, and skips replay storage for IdP requests. Its adapter
  has no P-256 row. OpenSAML checks pinned signatures and their profile,
  without accepting a session. XML readers build different representations.
- Both Rust peers sign and verify SOAP logout messages. saml-rs assumes
  an unattested channel there and a confidential, mutually authenticated
  channel for artifact and attribute queries. It also checks assertion
  conditions on attribute queries and indexes aggregate metadata.
- Missing peers indicate adapter coverage. Only saml-rs measures RSS,
  private stages, MDQ, pending state, discovery, artifact, NameID management,
  SimpleSign and separately encrypted attributes or identifiers here.

## Check coverage

Match Criterion IDs to each build's `check-*.log` for every pass. Filter
mimalloc to `/saml-rs$`. Match private timing IDs to `component-heap.log`
and public default IDs to `heap.log`. Check Go against the subbenchmarks
in [Crewjam](crewjam/) and JMH against `JAVA_CASES` in [summary.py](summary.py).
The adapters check successful results and expected refusals before timing.
For example, the encrypted peer checks the signed response ID, attributes
and replay rejection. These checks do not establish policy equivalence.

Decompress [samples.json.gz](data/samples.json.gz) with `gzip -dc`.
Each Criterion build and pass maps case IDs to a median in ns and the
original iteration counts and batch times in ns. Internal and heap arrays
keep the log fields in order: tag, case, then ns or count, bytes and peak.
Go keeps benchmark lines. Java stores time in µs and bytes per operation
as two arrays of fork samples per method.
