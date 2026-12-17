---
title: "Crypto provider"
description: "Select RustCrypto or AWS-LC and check provider initialization at startup."
---

Keep the default RustCrypto provider unless you need [AWS-LC or FIPS](#aws-lc-and-fips).

## Default

```sh
cargo add saml-rs --git https://github.com/salasebas/saml-rs.git --branch main
```

`crypto-bergshamra` selects RustCrypto together with Bergshamra's legacy-algorithm, post-quantum, and PKCS#11 capabilities. `saml-rs` initializes that provider before the first crypto operation.

If your application uses RustCrypto and commits `Cargo.lock`, check that it resolves [`ecdsa`](https://rustsec.org/advisories/RUSTSEC-2026-0675.html) to at least 0.17.1 and [`p521`](https://rustsec.org/advisories/RUSTSEC-2026-0662.html) to at least 0.14.1.

## Sign messages with an external key

With a crypto provider, use `Credentials::rsa_sha256_signer(certificate, sign)`
to sign messages with an external key. To replace the message signer on
existing credentials, use `credentials.with_rsa_sha256_signer(certificate, sign)`.
Metadata signing and decryption require separate PEM credentials.

Pass the certificate for the external key and a synchronous callback.
The callback signs the supplied bytes with RSA PKCS#1 v1.5 and SHA-256
and returns the raw signature. For example,
with a [Kryptering PKCS#11 signer](https://docs.rs/kryptering/0.8.3/kryptering/pkcs11/struct.Pkcs11Signer.html),
pass `move |bytes| signer.sign(bytes)` with `kryptering::Signer` in scope.
Your application opens the token session and selects the key. The
`crypto-pkcs11` feature alone configures neither.

The SP or IdP publishes the certificate when you build its metadata.
Before distributing it, send a test message to check the key pair.
A callback error or a signature that fails verification stops the send.
The external signer controls where the private key operation runs, even
on a FIPS build.

## AWS-LC and FIPS

Bergshamra supports AWS-LC and FIPS on Linux x86_64 and aarch64. This repository tests providers on Linux x86_64.

Check the [signature](../reference/conformance/xml-security-algorithms.md#signature-algorithms-by-build) and [encryption](../reference/conformance/xml-security-algorithms.md#encryption-algorithms-by-provider) tables against your peers' algorithms before switching. Bergshamra lists custom URIs in [provider capabilities](https://github.com/kushaldas/bergshamra/blob/v0.12.0/docs/provider-capabilities.md).

- The default build supports all algorithms required by Conformance §§4.1 and 4.2 and both SHA-1 `SigAlg` methods for HTTP-Redirect and HTTP-POST-SimpleSign. RustCrypto without `crypto-legacy-algorithms` lacks DSA-SHA1, Triple DES, and RSA-v1.5.
- `crypto-aws-lc` can verify incoming RSA-SHA1 Redirect and XML signatures.
- `crypto-fips` rejects RSA-SHA1 signing and verification and SHA-1 `RSA_OAEP_MGF1P` key transport.

Disable default features and select one provider. For AWS-LC, run the following command. For FIPS mode, replace `crypto-aws-lc` with `crypto-fips`.

```sh
cargo add saml-rs --git https://github.com/salasebas/saml-rs.git --branch main --no-default-features --features crypto-aws-lc
```

Combining providers triggers a compile error, including with `--all-features`. See [Cargo features](../reference/features.md).

## Check at startup

To catch initialization or attestation failures before accepting traffic, call `initialize_crypto_provider` at startup.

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

With `crypto-fips`, initialization also covers the certificate chain verifier in `tsp-ltv`. It can use a separate version of Kryptering with its own FIPS state. A successful call returns `CryptoFipsStatus::Active` through `provider.fips_status()`. This attests to the provider's FIPS mode. It does not certify your binary or deployment.

Initialization, attestation, and key import failures return `SamlError::Crypto`. Signing or encrypting with an unsupported algorithm returns the same error. If an incoming signature fails verification because its algorithm is unsupported or outside `XmlSignatureProfile`, the verifier returns `SamlError::AlgorithmUnsupported`. See [XML signatures](../explanation/xml-signature-recommendations.md).
