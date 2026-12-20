---
title: "Validation defaults"
description: "Which checks the SP and IdP enable by default and which choices belong to your application."
---

The SP and IdP builders use `SpValidationPolicy::default()` and
`IdpValidationPolicy::default()`. Each field controls a separate rule.
For example, requiring a signature on the assertion leaves the set of
accepted signature algorithms unchanged.

Mandatory rules apply whenever their conditions hold. The builders enable
recommendations by default. The [conformance records](../reference/conformance.md)
list the options for each flow and identify library policies.

For browser login, the SP signs an `AuthnRequest` when the IdP sets `WantAuthnRequestsSigned`
in metadata and the SP has the right key. Without the key, the default
`AuthnRequestSigningPolicy::SignWhenIdpWants` sends an unsigned request.
The IdP can refuse it.

PAOS signs by default even with the browser policy `DoNotSign`. The SP
needs a signing key unless you call `allow_unsigned_authn_request()` and
neither provider requires signing in metadata.

Both roles use `XmlSignatureProfile::ExcludeWeakAlgorithms`. It rejects
MD5 and RIPEMD-160 signatures and digests, and RSA keys shorter than 2048
bits. `AllowWeakAlgorithms` relaxes these checks.

Your application chooses how to trust metadata and where to store replay
records. For signed metadata, `MetadataTrustPolicy::RequireSignature` and
`RequireSignatureAllowingInclusiveCanonicalization` enforce the same
algorithm restrictions. `RequireSignatureAllowingWeakAlgorithms` relaxes them.

The old `compatibility()` preset allowed unsigned logout and weak signature
algorithms and skipped audience checks. Browser logout now requires a
verified signature. The SP checks every audience restriction it receives.

See [Configure validation](../guides/validation-preset.md) for examples.
If you used an earlier preset, see [Replace `compatibility()`](https://github.com/salasebas/saml-rs/blob/main/docs/migrations/0.8.x-to-0.9.0/compile-errors.md#replace-compatibility)
or [Upgrade from 0.6 to 0.7](../guides/upgrade/v0-6-to-v0-7.md).
