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

`build()` checks the named variants. `EcdsaSha256`, `EcdsaSha384`, or
`EcdsaSha512` with a signing key of another family, or `Ed25519` with a key
that is not Ed25519, returns `SamlError::Invalid`. `Ed25519` on
`crypto-fips` returns `SamlError::Unsupported`. Select ECDSA with an EC
credential if you need the FIPS provider.

A `Custom` URI with a key of another family builds as before and fails with
`SamlError::Crypto` when the first message is signed. A named variant
reports the same mismatch from `build()`. Existing matches on the
non-exhaustive enum can keep their wildcard arm.
