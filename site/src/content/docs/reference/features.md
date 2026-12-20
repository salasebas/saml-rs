---
title: "Cargo features"
description: "Crypto providers, optional algorithms, and the stored format for pending requests."
---

By default, `saml-rs` uses RustCrypto for signing, verification, and encryption.

| Feature | Effect |
| --- | --- |
| `crypto-bergshamra` (default) | Enables `crypto-rustcrypto` and all three capabilities below. |
| `crypto-rustcrypto` | Selects RustCrypto. |
| `crypto-aws-lc` | Selects AWS-LC. |
| `crypto-fips` | Selects AWS-LC with FIPS attestation. |
| `crypto-legacy-algorithms` | Enables Bergshamra's legacy algorithms. |
| `crypto-post-quantum` | Enables Bergshamra's post-quantum algorithms. |
| `crypto-pkcs11` | Enables Bergshamra's PKCS#11 support. |
| `serde` | Enables serialization and deserialization of pending snapshots, `NameId`, and `NameIdFormat`. |

Selecting multiple providers fails at compile time. The three Bergshamra capabilities require a provider. See [Crypto provider](../guides/crypto-provider.md) for setup and [AWS-LC and FIPS](../guides/crypto-provider.md#aws-lc-and-fips) for algorithm limits.

With `default-features = false` and no provider, the crate can still build messages, parse metadata, and extract fields. Signing, verification, and encryption return `SamlError::Unsupported`.

With `crypto-fips`, `KeyEncryptionAlgorithm::default()` uses XML Encryption 1.1 RSA-OAEP with SHA-256 for both the digest and MGF1. Encryption with `KeyEncryptionAlgorithm::RsaOaepMgf1p` fails.

Bergshamra lists custom algorithm URIs in [provider capabilities](https://github.com/kushaldas/bergshamra/blob/v0.12.0/docs/provider-capabilities.md).

## Serialize pending snapshots with `serde`

The optional `serde` feature implements `Serialize` and `Deserialize` for these snapshots and their nested types.

| Snapshot | Returned by |
| --- | --- |
| `PendingAuthnRequestSnapshot` | `PendingAuthnRequest::snapshot` |
| `PendingPaosSsoSnapshot` | `PendingPaosSso::snapshot` |
| `PendingLogoutRequestSnapshot` | `PendingLogoutRequest::snapshot` |
| `PendingManageNameIdRequestSnapshot` | `PendingManageNameIdRequest::snapshot` |

For browser login and logout, use `into_snapshot()` to move the owned values into storage. Use `snapshot()` when you still need the pending request.

```sh
cargo add saml-rs --git https://github.com/salasebas/saml-rs.git --branch main --features serde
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
store.set(key, serde_json::to_string(&started.pending.into_snapshot())?)?;

let stored = store.get(key)?;
let pending = PendingAuthnRequest::from_snapshot(serde_json::from_str(&stored)?)?;
# Ok(()) }
```

Your application supplies `store`, `key`, and `started`. Deserialization checks the data structure. `from_snapshot` validates the values.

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
  "required_subject": null,
  "required_authn_context_class_refs": [],
  "required_authn_context_decl_refs": []
}
```

| Field | JSON value | Snapshots | On read |
| --- | --- | --- | --- |
| `request_id` | String | All | Required |
| `relay_state` | String, or `null` when the request carried no RelayState. `""` is an empty RelayState | All | Optional, absent reads as `None` |
| `idp_entity_id` | String | AuthnRequest, PaosSso | Required |
| `peer_entity_id` | String | LogoutRequest, ManageNameIDRequest | Required |
| `acs_binding` | Binding short name | AuthnRequest | Required |
| `acs_url` | String | AuthnRequest, PaosSso | Required |
| `acs_index` | Integer or `null` | AuthnRequest | Optional, absent reads as `None` |
| `acs_is_default` | Boolean | AuthnRequest | Optional, absent reads as `false` |
| `required_subject` | `null` or an object with `value`, `format`, `name_qualifier`, `sp_name_qualifier`, and `sp_provided_id` | AuthnRequest | Optional, absent means any account |
| `required_authn_context_class_refs` | Array of strings | AuthnRequest | Optional, absent reads as `[]` |
| `required_authn_context_decl_refs` | Array of strings | AuthnRequest | Optional, absent reads as `[]` |
| `request_binding` | Binding short name | LogoutRequest | Required |
| `not_on_or_after` | String or `null` | LogoutRequest | Optional, absent reads as `None` |

JSON and other formats with named fields use stable Rust field names. Serialization writes every field. Deserialization ignores unknown fields. New fields are optional and default to the previous behavior when absent.

`snapshot` writes the short name from `Binding::short_name` (`post`, `redirect`, `simpleSign`, `artifact`, or `soap`). `from_snapshot` also accepts a binding URN.

Use a format with named fields for storage across upgrades. Adding a field can break positional formats such as bincode and postcard.

### Keep the stored snapshot unchanged

The finish operation trusts the snapshot. It checks the request ID, peer entity ID, and RelayState against the response. For browser SSO, it also checks the assertion consumer service binding, required subject, and required authentication context. If you omit the receiving URL, it uses the stored service location.

Keep the snapshot in the client's server-side session. If the client carries the snapshot, authenticate it and bind it to the session that started the request. Snapshots contain no key material.

Use a separate storage key for each snapshot type. The format has no type tag, so a LogoutRequest snapshot can deserialize as a ManageNameIDRequest snapshot.

Older instances can ignore `required_subject` and accept a different account. They can also ignore `required_authn_context_class_refs` and `required_authn_context_decl_refs` and skip the required authentication context check.

Upgrade every instance that finishes login before enabling `StartSso::require_subject` or `StartSso::require_exact_authn_context`. Drain or invalidate those pending logins before rolling back.
