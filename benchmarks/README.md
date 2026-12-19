# SAML performance comparison

[Operation timings](RESULTS.md) · [Memory per operation](MEMORY.md) · [Process RSS](RSS.md) ·
[AuthnRequest receipt](REQUESTS.md) · [SSO response issuance](ISSUANCE.md) ·
[SSO response acceptance](SSO.md) · [XML parsing costs](XML.md) ·
[XML signature verification](VERIFICATION.md) ·
[Metadata imports and lookups](METADATA.md)

Repeat the short run from the repository root with Python 3.12+ and Rust.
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
`RESULTS.md` and `MEMORY.md` before copying them here and update the environment below.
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
  authentication and external storage. Both libraries sign and verify the
  SOAP logout request and response. For logout, saml-rs uses
  `SoapChannel::unattested()`. For artifact resolution and attribute queries,
  it assumes a mutually authenticated, confidential channel.
- `redirect` and `request` build requests. `receive` accepts them at the IdP.
  `issue` builds a response. `finish` consumes it at the SP with the original
  request ID. Generated users have three attributes. The group cases add
  one attribute with 100 or 500 values. The 500-group cases also cover
  signing both the assertion and response, and encrypting the assertion
  before signing the response. Encryption uses AES-256-GCM and RSA-OAEP
  with SHA-256 and MGF1-SHA256.
- `post/signatures-*` accepts unsolicited SimpleSAMLphp responses. The
  second signature covers the assertion. Successful iterations start with
  fresh replay state. The replay case reuses the populated cache. The
  response validation clock is fixed to 2026-12-17 00:04:40 UTC. Gamlastan uses
  wall time for cache expiry, so its adapter preserves the remaining lifetime.
- `metadata` separates loading, publication, verification and MDQ access.
  `refresh-mdq` verifies a signed IdP document and replaces an existing entry
  without network I/O. `cached-mdq` reads a live entry. The synthetic aggregate
  contains 1,000 minimal IdPs. saml-rs also builds an index.
- The replay expiry case purges 10,000 keys at once before inserting a pair.
- `binding`, `parse`, `verify`, `keys`, `crypto` and `xml` isolate work.
  The ignored release test in `src/tests/benchmarks.rs` accesses private
  saml-rs functions. Its standalone encryption helper uses RSA-OAEP-MGF1P.
  XML verification includes parsing. **Do not add component rows to a flow.**

## Comparison limits

The shared captures, credentials and generated data are test fixtures.
The Rust peers consume the same signed inputs in each process. The Rust
preflight exports XML and request IDs through `SAML_BENCH_CORPUS` for Go,
Java and the private Rust components. Random IDs and signatures vary across
processes. The generated `rsa`, `groups-100` and `groups-500` cases separate
XML parsing, parsing plus signature verification and full SP acceptance.
Use `xml/fields-*` to measure selector construction. The `xml/extract-*`
cases reuse those selectors and include parsing the response and assertion.

The private Rust components also isolate work on an existing response tree.
`parse-qualified` retains namespace names. `xml/profile-tree` and
`xml/status-tree` check that tree, excluding the read. The earlier
`xml/profile` and `xml/status` rows each read XML independently.
`verify` reads the message and verifies its signatures with the same peer
on each call. `verify-cold` uses a fresh set of pinned certificates per
call. Both include signature policy, resource limits and coverage checks.
`verify-tree` starts with the bounded tree and includes building the key
manager, the provider's XML read and the saml-rs signature checks.

`verify-provider` calls Bergshamra's `verify_all` directly with a prepared
context. `verify-provider-keys` also builds the context from fresh pins.
Both cold cases exclude copying the certificate text. On inputs with one
signature, `verify-provider-first` parses the same bytes with Uppsala and
calls Bergshamra's `verify_document_with_source` with the prepared context.
All three include the provider's XML read.

The Go form is already parsed. Crewjam verifies signatures present in the
two-signature fixture, but its policy does not require both. Its P-256 check
rejected the generated response, so that timing is absent.

Both Rust libraries reuse loaded RSA keys. saml-rs keeps each verification
key with its certificate and checks the current signature policy on every
message. For credentials without a passphrase, saml-rs keeps validated RSA
and elliptic curve keys for message signing and RSA keys for decryption.
The last configuration clone releases the key. Other local private keys
load on each operation. Flow timings include the credential work
performed by the API and the cost of building pending state or a POST form. Gamlastan
returns a URL or an encoded response. XML parsing builds a limited DOM in
saml-rs and typed objects in the other libraries. OpenSAML checks the XML
signature profile and signatures against a pinned credential. It does not
perform full SSO acceptance here. Its validators use wall time and the
captures expire.

The reports group rows by measured peers. An omitted peer indicates a
measurement gap, not zero cost or a claim about library support.

| Cases | Coverage limits |
| --- | --- |
| XML components | Crewjam uses encoding/xml for parsing and etree plus goxmldsig for verification. Java uses OpenSAML for typed XML and signatures. |
| Bindings and keys | Go uses standard codecs and X.509. Java uses Shibboleth codecs and JCA. Compression levels differ. Detached verification in the peers uses prepared credentials. |
| Login and logout | The two Rust implementations run both roles locally. Gamlastan uses its wall clock for newly created requests. Crewjam measures individual request and response paths. Its IdP request validation excludes replay storage. |
| Encrypted data | Gamlastan uses an explicit OAEP template for the encrypted assertion exchange. The standalone encryption components use the older OAEP-MGF1P parameter set. No peer adapter here decrypts individual attributes or NameIDs. |
| Rejections | Invalid Base64 stops at the decoder. Gamlastan rejects the corrupted XML at signature verification. Replay runs after a valid acceptance. |
| Metadata and cache | Only saml-rs builds the aggregate index. Gamlastan searches a materialized list and returns an owned entity. Its pair insertion uses two independent calls and its cache has no equivalent controlled expiration clock. Signed import in Gamlastan checks a pinned signature and parses the entity. |
| SOAP | Gamlastan checks the query correlation and status and returns the requested attribute. saml-rs also validates assertion conditions. The artifact and NameID management adapters cover saml-rs only. |
| Library-specific workflows | Pending snapshots, pre-encoded HTML rendering, SimpleSign, discovery, metadata publication, MDQ refresh and cache access, and internal XML stages lack matched adapters here. |
| JVM | Only the metadata, XML, key, codec and detached signature stages have matching inputs. The JVM harness excludes the browser SSO profile and replay checks. |

## Reading the CSV

Criterion runs three times per build by default, rotating the build order.
The CSV reports the median and range of the per-run medians in nanoseconds.
Private components use seven timed batches after warmup. Go uses five
one-second samples. JMH uses three JVMs with five warmup and five measured
iterations each. These are batch timings, not request percentiles.
Compare `rustcrypto` and `aws-lc` with the same optional capabilities disabled.
Compare `default` and `mimalloc` to isolate the allocator.

Rust reports the median of three separately instrumented calls after a warmup
call. The counter records cumulative allocated bytes, allocation count and
the peak net increase in allocated bytes on that thread. A call can allocate
and free the same amount many times. A batched call can also free prepared
inputs, lowering its net increase. The runner compiles the private tests twice. The timed
executable uses the normal allocator. For the memory pass, Cargo supplies
the paths to the benchmark counter and an isolated test binary built with
`--cfg saml_bench_allocations`. The library has no dependency on the counter.
Go uses `-benchmem` and Java uses the JMH GC profiler. Compare
within a runtime. For resident memory during load and after release, run the
[separate RSS workload](RSS.md). Estimate serial work in seconds per second by multiplying
milliseconds per call by calls per second and dividing by 1,000.

## Recorded run

The [timings](RESULTS.md) and [heap measurements](MEMORY.md) combine two
runs. The historical baseline and the other libraries come from the command
above on 2026-12-17 with saml-rs at `45f2dbfb`. On 2026-12-18 we measured
saml-rs at `73b6fbe2f` and `622da310e` with the same short settings.
To repeat the Rust measurements, omit the Go and Java flags and append
`/saml-rs$` to the arguments after `--` in each public benchmark invocation
in `run.py`. Keep both private component tests.

The host was an Apple M5 Pro with 48 GiB of memory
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
