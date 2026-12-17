---
title: "Crypto provider"
description: "Choose RustCrypto, AWS-LC, or FIPS and check the provider at startup."
---

Keep RustCrypto unless you need [AWS-LC or FIPS](#aws-lc-and-fips).

## Default

```sh
cargo add saml-rs
```

The default `crypto-bergshamra` feature enables RustCrypto, legacy algorithms, post-quantum algorithms, and PKCS#11.

If you commit `Cargo.lock`, check your application's lockfile for [`ecdsa` 0.17.1 or later](https://rustsec.org/advisories/RUSTSEC-2026-0675.html) and [`p521` 0.14.1 or later](https://rustsec.org/advisories/RUSTSEC-2026-0662.html). Updating the library's lockfile leaves yours unchanged.

## Check at startup

By default, `saml-rs` initialises the provider before its first crypto operation. To catch failures before accepting traffic, call `initialize_crypto_provider` at startup.

```rust
fn startup() -> Result<(), saml_rs::SamlError> {
    let provider = saml_rs::initialize_crypto_provider()?;
    assert_ne!(
        provider.fips_status(),
        saml_rs::CryptoFipsStatus::Uninitialized,
    );
    Ok(())
}
```

With `crypto-fips`, this call also initialises the certificate verifier in `tsp-ltv`. It may use a different version of Kryptering with separate FIPS state.

| Error | Cause |
| --- | --- |
| `SamlError::Crypto` | Initialisation, attestation, or key import failed, or the provider lacks the requested signing or encryption algorithm. |
| `SamlError::AlgorithmUnsupported` | The provider or `XmlSignatureProfile` excludes the received signature algorithm. |

## AWS-LC and FIPS

On Linux x86_64 or aarch64, disable default features and select one provider. The repository tests both options on Linux x86_64.

For AWS-LC, run

```sh
cargo add saml-rs --no-default-features --features crypto-aws-lc
```

For AWS-LC in FIPS mode, run

```sh
cargo add saml-rs --no-default-features --features crypto-fips
```

Enabling multiple providers, including with `--all-features`, fails at compile time.

With `crypto-fips`, successful initialisation reports `CryptoFipsStatus::Active`. This attests to the provider's FIPS mode. Certification of your binary or deployment is separate.

FIPS rejects SHA-1 `RSA_OAEP_MGF1P` key transport and `RSA_SHA1` signing and verification. Outside FIPS mode, AWS-LC can verify RSA-SHA1 Redirect and XML-DSig signatures.

Check [signature](../reference/conformance/xml-security-algorithms.md#signature-algorithms-by-build) and [encryption](../reference/conformance/xml-security-algorithms.md#encryption-algorithms-by-provider) support before switching. The default build supports all algorithms required by Conformance §4.1 and §4.2 and both SHA-1 `SigAlg` methods for HTTP-Redirect and HTTP-POST-SimpleSign. RustCrypto alone lacks DSA-SHA1, Triple DES, and RSA-v1.5.

## Next

- [Cargo features](../reference/features.md)
- [XML signatures](../explanation/xml-signature-recommendations.md)
