---
title: "Cargo features"
description: "Crypto providers, optional algorithms, and serialization of pending requests."
---

| Feature | Enables |
| --- | --- |
| `crypto-bergshamra` (default) | RustCrypto, legacy algorithms, post-quantum algorithms, and PKCS#11 |
| `crypto-rustcrypto` | RustCrypto |
| `crypto-aws-lc` | AWS-LC |
| `crypto-fips` | AWS-LC in FIPS mode |
| `crypto-legacy-algorithms` | Legacy algorithms, including DSA-SHA1, Triple DES, and RSA-v1.5 with RustCrypto |
| `crypto-post-quantum` | Post-quantum algorithms |
| `crypto-pkcs11` | PKCS#11 support |
| `serde` | Serialization and deserialization of pending request snapshots |

Selecting multiple providers fails at compile time. [AWS-LC and FIPS](../guides/crypto-provider.md#aws-lc-and-fips) require `default-features = false`. The legacy, post-quantum, and PKCS#11 features extend a provider without selecting one.

Without a provider, the crate builds messages, parses metadata, and extracts fields. Signing, verification, and encryption return `SamlError::Unsupported`.

With `crypto-fips`, `KeyEncryptionAlgorithm::default()` uses XML Encryption 1.1 RSA-OAEP with SHA-256 for both the digest and MGF1. Encryption with `KeyEncryptionAlgorithm::RsaOaepMgf1p` fails.

See bergshamra's [provider capabilities](https://github.com/kushaldas/bergshamra/blob/v0.12.0/docs/provider-capabilities.md) for custom algorithm URIs.

## Serialize pending snapshots with `serde`

The optional `serde` feature implements `Serialize` and `Deserialize` only for these snapshots.

| Snapshot | Returned by |
| --- | --- |
| `PendingAuthnRequestSnapshot` | `PendingAuthnRequest::snapshot` |
| `PendingLogoutRequestSnapshot` | `PendingLogoutRequest::snapshot` |
| `PendingManageNameIdRequestSnapshot` | `PendingManageNameIdRequest::snapshot` |

```sh
cargo add saml-rs --features serde
```

```rust
# use saml_rs::PendingAuthnRequest;
# trait SessionStore {
#     fn set(&mut self, key: &str, value: String) -> std::io::Result<()>;
#     fn get(&self, key: &str) -> std::io::Result<String>;
# }
# #[cfg(feature = "serde")]
# fn keep(
#     store: &mut dyn SessionStore,
#     key: &str,
#     started: saml_rs::Started<saml_rs::AuthnRequest>,
# ) -> Result<(), Box<dyn std::error::Error>> {
store.set(key, serde_json::to_string(&started.pending.snapshot())?)?;

let stored = store.get(key)?;
let pending = PendingAuthnRequest::from_snapshot(serde_json::from_str(&stored)?)?;
# Ok(()) }
```

Your application supplies `store`, `key`, and `started`. Deserialization checks the data structure. `from_snapshot` validates the values, just as it does for snapshots built with `new`.

### Stored format

This JSON represents a `PendingAuthnRequestSnapshot`.

```json
{
  "request_id": "_request123",
  "relay_state": "return-to-cart",
  "idp_entity_id": "https://idp.example.com/metadata",
  "acs_binding": "post",
  "acs_url": "https://sp.example.com/acs",
  "acs_index": null,
  "acs_is_default": false,
  "required_authn_context_class_refs": [],
  "required_authn_context_decl_refs": []
}
```

The fields depend on the request type.

| Field | JSON value | Snapshots | On read |
| --- | --- | --- | --- |
| `request_id` | String | All | Required |
| `relay_state` | String, or `null` when the request carried no RelayState. `""` is an empty RelayState | All | Optional, absent reads as `None` |
| `idp_entity_id` | String | AuthnRequest | Required |
| `peer_entity_id` | String | LogoutRequest, ManageNameIDRequest | Required |
| `acs_binding` | Binding short name | AuthnRequest | Required |
| `acs_url` | String | AuthnRequest | Required |
| `acs_index` | Integer or `null` | AuthnRequest | Optional, absent reads as `None` |
| `acs_is_default` | Boolean | AuthnRequest | Optional, absent reads as `false` |
| `required_authn_context_class_refs` | Array of strings | AuthnRequest | Optional, absent reads as `[]` |
| `required_authn_context_decl_refs` | Array of strings | AuthnRequest | Optional, absent reads as `[]` |
| `request_binding` | Binding short name | LogoutRequest | Required |
| `not_on_or_after` | String or `null` | LogoutRequest | Optional, absent reads as `None` |

Serialization writes every field under its stable Rust name. Missing values appear as `null`, `false`, or `[]`. For bindings, `snapshot` writes the short name from `Binding::short_name` (`post`, `redirect`, `simpleSign`, `artifact`, or `soap`). `from_snapshot` also accepts a binding URN.

For upgrades, use JSON or another format that stores field names. Readers ignore unknown fields. New fields are optional on read and default to the previous behaviour. Positional formats such as bincode and postcard can fail when fields change.

Use a separate storage key for each snapshot type. Snapshots have no type tag, so a LogoutRequest snapshot can deserialize as a ManageNameIDRequest snapshot.

### Keep the stored snapshot unchanged

Keep each snapshot in the server-side session that started the request. If the browser carries the snapshot, authenticate it and reject changes. Snapshots contain no key material.

The finish operation trusts the snapshot when it checks the request ID, peer entity ID, and RelayState. For SSO, it also checks the assertion consumer service binding and any required authentication context. Without a receiving URL, it uses the stored service location.

Older releases ignore `required_authn_context_class_refs` and `required_authn_context_decl_refs` in JSON. They can finish a login without enforcing either requirement.

- Before enabling `StartSso::require_exact_authn_context`, upgrade every instance that can finish a login.
- Before a rollback, finish or invalidate pending step-up logins.
