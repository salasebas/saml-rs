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

We measured Rust at `c2072ad91` on 2026-12-20 on a shared Apple M5 Pro
with 48 GiB RAM, arm64 macOS 26.7.3, Rust 1.99.1 and Python 3.14.10.
The default build uses serde, RustCrypto, Bergshamra 0.12.3 from crates.io,
Gamlastan 0.12.0 and the system allocator.

The HTTP lockfile in that revision still lists five local web crates at
`0.0.0`. Use the corrected lockfile here or run
`cargo tree --offline --manifest-path benchmarks/http/Cargo.toml` with
the dependencies cached before measuring that revision.

Run from the repository root. Finish each command before starting the next.

```sh
export CARGO_BUILD_JOBS=3 RAYON_NUM_THREADS=1
python3 benchmarks/run.py --quick --rounds 1 --variants
(
    cd benchmarks
    SAML_BENCH_RSS=all cargo bench --locked --bench sso > target/rss-final.csv
)
python3 benchmarks/http/run.py
```

The runner writes results under `benchmarks/target/` and HTTP samples to
`target/http.json`. Each public Rust case has one Criterion pass with
50 ms warmup, a 200 ms target and 12 samples. Its minimum and maximum
equal the pass median. Private cases use seven timed batches.
Small timing differences on this host do not
establish a speedup or regression. IDs and signatures vary between runs.

Crewjam, OpenSAML and clean builds retain the 2026-12-19 results from
`8ee222041`. See the [original commands](https://github.com/salasebas/saml-rs/blob/c2072ad91/benchmarks/README.md#full-suite)
for those workloads.
