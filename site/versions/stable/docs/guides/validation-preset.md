---
title: "Configure validation"
description: "Start with the role defaults and change an individual validation rule when a peer or deployment needs it."
---

To change a validation rule, pass the updated policy to
`SpConfigBuilder::validation` or `IdpConfigBuilder::validation` before
calling `build()`. If you start with a provider builder, set the required
endpoints first, then call `.into_config_builder()?`.

## Start with the role defaults

Use `IdpValidationPolicy::default()` for the identity provider (IdP).
For the service provider (SP), start with the policy below.

```rust
# use saml_rs::SpValidationPolicy;
let policy = SpValidationPolicy::default();
```

To require a signature on the assertion itself, set `assertion_signatures`
on the SP policy. This leaves the accepted algorithms unchanged.

```rust
# use saml_rs::{AssertionSignaturePolicy, SpValidationPolicy};
let mut require_assertion_signature = SpValidationPolicy::default();
require_assertion_signature.assertion_signatures = AssertionSignaturePolicy::RequireSigned;
```

To require RSA-SHA2 while keeping assertion signatures optional, set
`xml_signatures` alone.

```rust
# use saml_rs::{SpValidationPolicy, XmlSignatureProfile};
let mut require_rsa_sha2 = SpValidationPolicy::default();
require_rsa_sha2.xml_signatures = XmlSignatureProfile::StrictRsaSha2;
```

To require both, set both fields on the same policy.

## Relax one rule

By default, the SP requires a signed `Response` for a CBC-encrypted
assertion. Without that signature, an attacker who can distinguish
decryption outcomes may recover the plaintext.

Allow an unsigned response only for an IdP that signs the assertion,
cannot sign the response, and cannot use AES-GCM.

```rust
# use saml_rs::{ResponseSignaturePolicy, SpValidationPolicy};
let mut validation = SpValidationPolicy::default();
validation.response_signatures = ResponseSignaturePolicy::AllowUnsignedEncryptedCbc;
```

See [Validation defaults](../explanation/validation-presets.md) and the
[options for each flow](../reference/conformance.md). If you used
`strict()`, see [Upgrade from 0.6 to 0.7](upgrade/v0-6-to-v0-7.md).
