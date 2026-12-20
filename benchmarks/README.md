# SAML benchmarks

[Compare libraries](data/README.md) · [All measurements](data/summary.csv) · [Samples](data/samples.json.gz) ·
[Process memory](data/rss.csv) · [Clean builds](data/build.csv) · [HTTP adapters](http/README.md)

Keep the latest measurement for each case here. Put comparisons with the
base revision in the pull request. For a new comparison, measure both
revisions on the same host with the same settings. After updating the CSV,
run `python3 benchmarks/compare.py` from the repository root to refresh
the comparison. The CSV lists default builds first, then other builds
grouped by operation.

## Read the results

The summary reports nanoseconds per operation. The median and range cover
Criterion pass medians, private batch averages, Go runs or Java fork medians.
Blank cells mean unmeasured. Use `gzip -dc benchmarks/data/samples.json.gz`
to inspect the samples.

Rust heap columns show the median of three calls after warmup in the
default build. Cumulative bytes include allocations freed during the call.
Peak measures growth in live heap on the counted thread. RSS measures
resident process pages, including memory the allocator keeps after release.

- `login` runs both roles locally without a browser, network or external
  storage. `finish` measures the receiver alone. Preparing the POST moves
  field construction outside `finish-prepared`. Do not add overlapping stages.
- saml-rs copies POST fields and validates the rebuilt XML after decryption.
  Gamlastan borrows fields and inserts a typed assertion. Both reuse RSA keys.
  The Gamlastan controls `reject/signature-verify` and `reject/base64-decode`
  stop before full receipt.
- Crewjam starts with parsed forms. OpenSAML checks signatures without
  accepting a session. Compare heap within a runtime. The adapters check
  results and refusals but apply different policies.

## Repeat the measurements

We ran the suites sequentially on a shared Apple M5 Pro with 48 GiB RAM,
arm64 macOS 26.7.3 and Rust 1.99.1 on 2026-12-19. Public default cases
use serde, RustCrypto, Bergshamra 0.12.3, Gamlastan 0.12.0 and the system
allocator. IDs and signatures vary between processes.

### Default Rust cases

The Rust benchmark below selects the 22 rows measured with production code
at `381dc0e59`. Run from `benchmarks/` with Python 3.12 or later.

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

### Full suite

The other 705 rows, RSS and build data come from `8ee222041`. To repeat
that run, use `3b0b88ac9`. It adds support for both Gamlastan controls
to the summary generator without changing the workloads.

Run from the repository root with Python 3.12+, Go 1.25+, Maven and JDK 17+.
Set `JAVA_HOME` and put Maven and Java on `PATH`. We used Go 1.27.4,
Crewjam 0.6.3, Maven 3.9.11, OpenJDK 27.0.1 and OpenSAML 5.3.0.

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

The runner writes the summary under `benchmarks/target/`. Match each
Criterion pass against its `check-*.log` and the default cases against
the heap logs. For mimalloc, include only IDs that end in `/saml-rs`.
