# SAML benchmarks

[Results and priorities](RESULTS.md) · [All operations](data/summary.csv) ·
[Process memory](data/rss.csv) · [Clean builds](data/build.csv) ·
[Measurement samples](data/samples.json.gz)

## Repeat the run

The 22 default Rust rows in [before.csv](data/before.csv) identify the
cases we measured again on the same Mac. The baseline was `3b0b88ac9`
([samples](data/before.json.gz)). The matching rows in
[summary.csv](data/summary.csv) and [samples.json.gz](data/samples.json.gz)
use the production code at `d3720a44f`. Only a test changed after timing.
Both runs include the same Gamlastan version. We ran the baseline first,
then the change, without waiting for the machine to become idle.

From `benchmarks/` at each revision, choose a fresh output directory.

```sh
d=$(mktemp -d)
cases='^(finish(-prepared)?|login)/(rsa|groups-500|encrypted-[^/]+)/'
cargo bench --locked --features allocations -- --test > "$d/all.log"
rg "^heap,${cases#^}" "$d/all.log" > "$d/heap.log"
for i in 1 2 3; do
    CRITERION_HOME="$d/default/$i" cargo bench --locked -- --noplot \
        --warm-up-time 0.05 --measurement-time 0.2 --sample-size 12 \
        --nresamples 1000 "$cases"
done
python3 summary.py "$d"
```

### Earlier full run

The other 705 rows, their samples, RSS and clean builds come from
`8ee2220410161f5839930f8111c83573b275b1f3`.
Use the baseline checkout at `3b0b88ac9` to repeat the full run. It includes the same
benchmark workloads and a summary generator that accepts the two
Gamlastan controls. Set `JAVA_HOME` and put Maven and the JDK on `PATH`.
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
    dir=$(mktemp -d)
    RUSTC_WRAPPER= CARGO_TARGET_DIR="$dir" /usr/bin/time -l \
        cargo build --locked --release -p axum-sp
    stat -f %z "$dir/release/axum-sp"
done
```

The runner prints its directory under `benchmarks/target/`. Pass that path
to `python3 benchmarks/summary.py` to rebuild `summary.csv` from the logs
and Criterion estimates. The runner also does this after the last suite.
For a shorter run omit the optional peer and variant flags. To time one public case, run
`cargo bench --locked -- 'finish/groups-500' --noplot` in `benchmarks/`.
Set `SAML_BENCH_RSS=groups-500-4` to isolate one RSS workload.

## Run conditions

On 2026-12-19 we used an Apple M5 Pro with 18 cores, 48 GiB RAM and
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

We resumed only OpenSAML with the JDK on `PATH` after Maven could not
locate Java. It used the same corpus as Crewjam.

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
- `finish-prepared` and `post-prepared` move field construction outside
  the measured call. The receiver still consumes the fields. This changes
  the accounting boundary for both cumulative and peak heap.
- Captured POSTs are unsolicited. The validation clock is 2026-12-17
  00:04:40 UTC. Gamlastan adjusts cache lifetime for wall time. Success
  uses fresh replay state. Replay rejection starts with a populated cache.
  Gamlastan stores the assertion ID for the captured POST. In the isolated
  `cache/insert-pair` benchmark, Gamlastan inserts the response and assertion
  IDs independently. saml-rs inserts the pair atomically.
- For `reject/signature`, both Rust receivers start with the same POST
  value after a one-character change to `SignatureValue`. Both stop at
  refusal. The Gamlastan adapter builds an owned response before inspecting
  the signature result. saml-rs copies the POST field and applies its own
  validation policy. These costs differ even at the same entry point.
  `reject/base64` sends `!` through both receivers. The Gamlastan controls
  `reject/signature-verify` and `reject/base64-decode` stop at verification
  and decoding. Only those narrower operations match the old Gamlastan
  rejection rows at `16c1e9db3`.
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
