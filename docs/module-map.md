# Module map

| Behaviour | File |
| --- | --- |
| Decoding, verification, extraction, and validation of browser messages | `src/flow.rs` |
| Detached HTTP-Redirect and SimpleSign signature checks | `src/flow/detached.rs` |
| Embedded XML signatures and the order of assertion decryption and verification | `src/flow/embedded.rs` |
| Checks before reporting a login `Response` error status | `src/flow/error_response.rs` |
| `Issuer` of a login `Response` | `src/flow/response_issuer.rs` |
| Assertion conditions, audience, and bearer confirmation of an accepted response | `src/assertion_acceptance.rs` |
| SP processing of each encrypted assertion, subject identifier, and attribute in a login response | `src/flow.rs`, `src/flow/embedded.rs`, `src/encrypted_elements.rs` |
| SP or IdP decryption of the principal identifier in an authenticated logout request | `src/logout/encrypted_id.rs` |
| Protocol response roots subject to wrapping and signature coverage checks | `src/crypto/response_root.rs` |
| Allowed algorithms and RSA key sizes per `XmlSignatureProfile`, plus provider support for signature and digest algorithms | `src/crypto/signature_profile.rs` |
| uppsala parsing for verification and decryption, the 128-level depth limit shared with signing, and tests against the DOM parser | `src/crypto/document.rs` |
| Response rendering for HTTP-Artifact | `src/idp/posted_response.rs` |
| IdP choice of assertion consumer by URL, index, binding, or default | `src/api/response_acs.rs`, `src/metadata/sp.rs` |
| Duplicate binding parameter detection | `src/binding/parameters.rs` |
| Namespace checks and `Status` extraction for protocol elements | `src/xml/protocol_element.rs` |
| Status extraction from a SOAP response body | `src/soap.rs`, `src/xml/status.rs` |
| Received SOAP fault codes | `src/soap/fault.rs` |
| Selection of SAML 2.0 roles in peer metadata | `src/metadata/role.rs` |
| Signature trust for imported metadata and selection of an entity in a signed aggregate | `src/config/metadata_trust.rs`, `src/config/descriptors/aggregate.rs`, `src/metadata/members.rs` |
| Per-entity MDQ request URLs and verified descriptor reuse | `src/mdq.rs` |
| Metadata refresh and expiry from group, entity, and role bounds | `src/metadata/refresh.rs`, `src/metadata/role.rs`, `src/metadata/validity.rs` |
| Entity attributes and registrar inherited from an enclosing `EntitiesDescriptor` | `src/metadata/bound_extensions.rs` |
| Receiving endpoint, replay retention, and request age in the validation context | `src/model/validation.rs` |
| Signing credential selection for a signature algorithm | `src/config/credentials.rs`, `src/config/builders.rs` |
| Conversion of typed configuration to the internal `EntitySetting` | `src/config/entity_setting.rs` |
| Conversion of typed configuration to the metadata generator input and the internal provider | `src/config/provider.rs` |
| `EncryptedID` in the requested `Subject` of a received `AuthnRequest` | `src/api/requested_subject.rs` |
| The library's only system clock read and random bytes for IDs and artifact handles | `src/entity.rs` |

Put new behaviour in a focused file. Large modules to avoid extending include
`src/api/slo.rs`, `src/soap.rs`, `src/xml/dom.rs`, `src/idp.rs`,
`src/metadata/mod.rs`, and `src/xml/profile.rs`.

`crates/opensaml` re-exports `saml-rs`.

The [web adapter comparison](../crates/saml-rs-web/README.md) explains which
browser rules the adapters share and which checks stay in each framework.
All four adapters use the [pending stores](../crates/saml-rs-web/src/store.rs)
and optional [Redis backend](../crates/saml-rs-web/src/redis_store.rs).

The unpublished [Actix Web adapter](../crates/saml-rs-actix-web/README.md)
shares pending requests and replay caches across workers through `web::Data`.
Its [host](../crates/saml-rs-actix-web/examples/actix_contract.rs) owns sessions.

The unpublished [Axum adapter](../crates/saml-rs-axum/README.md) keeps
browser correlation in `src/pending.rs` and blocking work in `src/runtime.rs`
under that crate. The application supplies the session and account policy.
The [Axum SP example](../examples/axum-sp/src/adapter.rs) shows how to commit
a login and revoke matching sessions under the same lock.

The unpublished [Rocket adapter](../crates/saml-rs-rocket/README.md) checks
the POST body in `src/lib.rs` and browser correlation in `src/sp/pending.rs`.
The host uses a data guard for verified logins and request or data guards for
IdP decisions.

The unpublished [Warp adapter](../crates/saml-rs-warp/README.md) handles
callback failures inside the matching filters. The [host](../crates/saml-rs-warp/examples/warp_contract.rs)
authorizes verified logins and revokes account sessions.

The unpublished `crates/markdown-doctests` crate builds doctests from the README,
the site docs except past upgrade guides and generated conformance pages,
and the newest migration guide.
See [how to compile the examples](../CONTRIBUTING.md#how-to-keep-the-rust-code-blocks-compiling).
