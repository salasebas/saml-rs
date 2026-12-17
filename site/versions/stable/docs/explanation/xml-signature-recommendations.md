---
title: "XML signatures"
description: "How saml-rs checks which XML a signature covers and which keys can authenticate a peer."
---

A valid XML signature authenticates the content its references cover.
To trust an assertion, the SP must also trust the key and confirm that
the signature covers the assertion it reads.

## Wrapping

An attacker moves a signed assertion and puts a forged one where the SP
expects it. The original signature can still verify. This is signature
wrapping.

[bergshamra](https://crates.io/crates/bergshamra) rejects duplicate IDs.
In strict mode, each reference within the document must point to the root,
an ancestor of the `Signature`, or a sibling of the `Signature`.

saml-rs goes further. To authenticate its parent, a signature must reference
the parent's unqualified `ID`. A reference to a sibling cannot authenticate
the parent. The verifier allows only the enveloped-signature transform
followed by at most one supported canonicalization transform.

## Key injection

An attacker can sign a document with a new key and include the public key
in `KeyInfo`. A verifier that accepts that key lets the attacker choose
whom to trust.

saml-rs uses only configured keys. For SSO, these include signing keys
from trusted peer metadata. Inline `KeyInfo` can affect which trusted key
the verifier tries first. It cannot add a key.

## HMAC truncation

An attacker can use `HMACOutputLength` to request a MAC short enough to
guess (CVE-2009-0217). For explicit truncation, saml-rs requires at least
160 bits, or 192 bits for HMAC-SHA384 and 256 bits for HMAC-SHA512.

## Already on

saml-rs builds its own bergshamra `DsigContext` with three checks enabled.

- `trusted_keys_only` limits verification to trusted keys.
- `strict_verification` checks where references point.
- `require_reference_digests` requires digests for local references.

For protocol responses, saml-rs also rejects an `Assertion` or `Signature`
inside `SubjectConfirmationData`. It extracts authenticated content only
from elements that verified references cover.

saml-rs treats metadata certificates as pinned keys. Its
`with_insecure(true)` setting skips X.509 chain and certificate validity
period checks. Signature, digest, reference, duplicate ID, and wrapping
checks still apply. Keep this configuration if you adapt the verifier.
`DsigContext::new_permissive()` drops protections.

## Your choices

A certificate in a metadata `KeyDescriptor` cannot establish trust in the
publisher (Approved Errata 05 E69). `MetadataTrustPolicy::Unverified`
parses even signed metadata without marking the signature as verified.
The examples use it for metadata they generate in the same process.

Your application chooses whom to trust and how to prevent replay.

- For signed metadata, use `MetadataTrustPolicy::RequireSignature` with a
  certificate you obtained independently.
- For browser SSO, supply a shared cache with `ReplayPolicy::RequireCache`.
- To require a signature on the assertion or restrict algorithms to
  RSA-SHA2, [configure validation](../guides/validation-preset.md).
- Keep RSA-v1.5 key transport disabled unless a peer cannot use RSA-OAEP.
  See [Security](../reference/security.md).

If you use [bergshamra directly](https://github.com/kushaldas/bergshamra#recommended-configuration-for-saml),
enable trusted keys only, strict verification, and a minimum HMAC length.
Keep raw inline keys disabled for untrusted XML. Check the references in
`VerifyResult` before reading an assertion.

Run `cargo run` in [secexample](https://github.com/kushaldas/secexample)
to see demonstrations of these attacks.
