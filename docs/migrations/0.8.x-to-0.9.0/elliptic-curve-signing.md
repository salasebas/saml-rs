# Configure ECDSA and Ed25519 signing

If you already sign with an ECDSA or Ed25519 URI in
`SignatureAlgorithm::Custom`, you can use
`SignatureAlgorithm::EcdsaSha256`, `EcdsaSha384`, `EcdsaSha512`, or
`Ed25519` in `AlgorithmPolicy::signature`.

```rust
use saml_rs::{AlgorithmPolicy, SignatureAlgorithm};

let mut algorithms = AlgorithmPolicy::default();
algorithms.signature = SignatureAlgorithm::EcdsaSha256;
```

Pass the policy to `SpConfigBuilder::algorithms` or
`IdpConfigBuilder::algorithms`. Set the signing credential to an EC or
Ed25519 private key and its matching certificate. Use a P-256 key with
ECDSA-SHA256 for compatibility across providers.

`build()` returns `SamlError::Invalid` when the selected method needs a key
of another family than the signing key, such as `EcdsaSha256` with an RSA
key, as
[Select a signature method of the signing key's family](config.md#select-a-signature-method-of-the-signing-keys-family)
describes. `Ed25519` on `crypto-fips` returns `SamlError::Unsupported`.
Select ECDSA with an EC credential if you need the FIPS provider. Existing
matches on the non-exhaustive enum can keep their wildcard arm.
