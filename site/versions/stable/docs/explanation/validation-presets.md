---
title: "Validation defaults"
description: "How service providers and identity providers handle request signing, weak algorithms, and metadata trust."
---

The SP and IdP builders use `SpValidationPolicy::default()` and `IdpValidationPolicy::default()`. Both enforce mandatory rules when they apply and enable [recommended checks](../reference/conformance.md). Each policy field controls a separate rule.

## Request signing

With `AuthnRequestSigningPolicy::SignWhenIdpWants`, the SP signs an `AuthnRequest` if the IdP requests a signature and the SP has a signing key. Without a key, the SP sends an unsigned request that the IdP may reject.

## Signature algorithms

Both roles use `XmlSignatureProfile::ExcludeWeakAlgorithms`. It rejects MD5 and RIPEMD-160 signatures and digests, and RSA keys shorter than 2048 bits. `AllowWeakAlgorithms` relaxes these limits.

An SP can [require a signature on the assertion, restrict signatures to RSA-SHA2, or both](../guides/validation-preset.md).

## Metadata and replay protection

Your application chooses how to trust metadata and where to store replay IDs. `MetadataTrustPolicy::RequireSignature` and `RequireSignatureAllowingInclusiveCanonicalization` apply the same algorithm limits to signed metadata. `RequireSignatureAllowingWeakAlgorithms` relaxes them.

## Earlier presets

The [older presets](../guides/upgrade/v0-6-to-v0-7.md) grouped unrelated choices. For example, selecting `compatibility()` for unsigned logout also allowed weak algorithms and skipped audience checks.

Browser logout now requires a verified signature. The SP checks every audience restriction it receives. See [how to replace `compatibility()`](https://github.com/salasebas/saml-rs/blob/v0.9.0/docs/migrations/0.8.x-to-0.9.0/compile-errors.md#replace-compatibility).
