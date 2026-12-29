#[cfg(crypto)]
#[path = "../../tests/common/mod.rs"]
mod common;
#[cfg(crypto)]
#[path = "../../tests/common/post_validation.rs"]
mod post_validation;
#[path = "../../tests/common/replay_cache.rs"]
mod replay_cache;
#[cfg(crypto)]
#[path = "../../tests/common/response_signature.rs"]
mod response_signature;

mod artifact_sso;
mod assertion_conditions;
mod attribute_query;
mod attribute_value_content;
mod authentication_context;
mod authn_request_options;
#[cfg(crypto)]
mod authn_request_version;
#[cfg(all(crypto, not(feature = "crypto-fips")))]
pub(crate) mod benchmarks;
mod binding;
mod browser_namespace_profile;
mod browser_signing_bindings;
mod conformance;
mod decryption_work;
mod default_xml_limits;
#[cfg(crypto)]
mod elliptic_curve_signatures;
mod encrypted_assertion_elements;
mod encrypted_requested_subject;
mod encryption_key_selection;
pub(crate) mod engine;
mod error_taxonomy;
mod external_slo_redirect;
mod flow_conformance;
mod hardening;
mod identifier_formats;
mod idp_tag_prefixes;
mod index_conformance;
mod issues_conformance;
mod logout_session_index;
mod metadata_role_keys;
mod metadata_trust;
mod name_id_management_encryption;
mod name_id_management_redirect;
#[cfg(crypto)]
mod name_id_management_soap_signatures;
mod name_id_mapping;
mod namespace_character_references;
mod namespace_declarations;
mod namespace_version;
mod no_default_features;
mod non_utf8_messages;
pub(crate) mod policies_without_crypto;
mod policy_presets;
mod provider_regression;
mod qualified_id_coverage;
mod redirect_inflate_limit;
mod redirect_xml_limits;
mod robustness;
mod signature_reference_shape;
#[cfg(crypto)]
pub(crate) mod signature_relocation;
mod simplesign_xml_limits;
mod sso_flow_document;
mod sso_response_issuer;
mod subject_identifier_attributes;
mod template;
mod typed_config;
mod typed_models;
mod typed_slo;
mod typed_sso;
mod typed_validation_context;
mod xml_document;
mod xml_injection;
mod xml_line_endings;
mod xml_signature_processing;
mod xsw;

/// `element` after a document type declaration for `name` whose entity `e40`
/// has an empty value that takes 2^40 expansions to compute.
#[cfg(all(crypto, not(feature = "crypto-fips")))]
pub(crate) fn with_nested_entities(name: &str, element: &str) -> String {
    let entities: String = (1..=40)
        .map(|level| {
            let previous = level - 1;
            format!(r#"<!ENTITY e{level} "&e{previous};&e{previous};">"#)
        })
        .collect();
    format!(r#"<!DOCTYPE {name} [<!ENTITY e0 "">{entities}]>{element}"#)
}

#[cfg(all(crypto, not(feature = "crypto-fips")))]
pub(crate) fn within_a_minute<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, std::sync::mpsc::RecvTimeoutError> {
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || sender.send(work()));
    receiver.recv_timeout(std::time::Duration::from_secs(60))
}
