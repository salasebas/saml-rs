# Handle encrypted NameID management identifiers without a crypto provider

This affects an identity provider that has a decryption credential on a build
without a crypto provider feature, such as `default-features = false` with no
`crypto-*` feature.

Such a provider publishes the credential's certificate as an encryption key in
its metadata, but cannot decrypt. `IdentityProvider::receive_name_id_management`
now refuses a `ManageNameIDRequest` that carries an `EncryptedID` or
`NewEncryptedID` with `NameIdManagementRefusal::DecryptionUnavailable`, and the
response has status `Responder` with no subordinate code. 0.8 refused it with
`UndecryptableIdentifier` or `UndecryptableNewIdentifier`, and status
`Requester`, although the requester used the published key.

A provider without a decryption credential still answers
`UndecryptableIdentifier` or `UndecryptableNewIdentifier` with `Requester`,
because its metadata offers no encryption key. Its
`RefusedNameIdManagement::decryption_error()` now returns
`SamlError::MissingKey`, as on a build with a crypto provider, instead of
`SamlError::Unsupported`.

For `DecryptionUnavailable`, `RefusedNameIdManagement::decryption_error()`
returns the `SamlError::Unsupported` that names the missing crypto provider.
Send `refused.response()` as for the other refusals.

If your code matches the reason, add the new variant. 0.8:

```rust,ignore
match refused.reason() {
    NameIdManagementRefusal::UndecryptableIdentifier
    | NameIdManagementRefusal::UndecryptableNewIdentifier => {
        log::warn!("undecryptable identifier: {:?}", refused.decryption_error());
    }
    _ => {}
}
```

0.9:

```rust
# use saml_rs::{NameIdManagementRefusal, RefusedNameIdManagement};
# mod log { pub(crate) use std::{eprintln as error, eprintln as warn}; }
# fn run(refused: &RefusedNameIdManagement) {
match refused.reason() {
    NameIdManagementRefusal::UndecryptableIdentifier
    | NameIdManagementRefusal::UndecryptableNewIdentifier => {
        log::warn!("undecryptable identifier: {:?}", refused.decryption_error());
    }
    NameIdManagementRefusal::DecryptionUnavailable => {
        log::error!("enable a crypto provider feature: {:?}", refused.decryption_error());
    }
    _ => {}
}
# }
```

`NameIdManagementRefusal` is `#[non_exhaustive]`, so a `match` on it already
has a wildcard arm and compiles unchanged. Without the new arm, the refusal
falls into that wildcard.
