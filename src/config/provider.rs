use crate::browser::{AcsEndpoint, SloEndpoint, SsoEndpoint};
use crate::error::SamlError;
use crate::idp;
use crate::metadata::{EncryptionKey, IdpMetadataInput, SpMetadataInput};
use crate::sp;

use super::algorithms::name_id_format_uris;
use super::builders::{IdpConfigBuilder, SpConfigBuilder};
use super::credentials::Credentials;
use super::descriptors::ManageNameIdService;
use super::policies::{
    assertion_signature_required, authn_request_signature_required, signs_every_authn_request,
};

impl SpConfigBuilder {
    pub(super) fn engine(&self) -> Result<sp::Engine, SamlError> {
        sp::Engine::from_config(&sp_metadata_input(self), self.entity_setting()?)
    }
}

impl IdpConfigBuilder {
    pub(super) fn engine(&self) -> Result<idp::Engine, SamlError> {
        idp::Engine::from_config(&idp_metadata_input(self), self.entity_setting()?)
    }
}

fn sp_metadata_input(config: &SpConfigBuilder) -> SpMetadataInput {
    let metadata = &config.metadata;
    SpMetadataInput {
        entity_id: config.entity_id.as_str().to_string(),
        signing_certs: signing_certificates(&config.credentials),
        encrypt_certs: Vec::new(),
        encryption_keys: encryption_keys(&config.credentials),
        authn_requests_signed: signs_every_authn_request(config.validation.authn_request_signing),
        want_assertions_signed: assertion_signature_required(
            config.validation.assertion_signatures,
        ),
        name_id_formats: name_id_format_uris(metadata.name_id_formats()),
        single_logout_services: metadata
            .slo_endpoints()
            .iter()
            .map(SloEndpoint::to_raw)
            .collect(),
        artifact_resolution_services: metadata.artifact_resolution_services().to_vec(),
        discovery_response: metadata
            .discovery_service()
            .map(|ds| ds.location().to_owned()),
        request_initiator: metadata.request_initiator().cloned(),
        attribute_consuming_services: metadata.attribute_consuming_services().to_vec(),
        paos_acs: metadata.paos_acs().to_vec(),
        assertion_consumer_services: metadata
            .acs_endpoints()
            .iter()
            .map(AcsEndpoint::to_raw)
            .collect(),
        manage_name_id_services: metadata
            .manage_name_id_services()
            .iter()
            .map(ManageNameIdService::to_raw)
            .collect(),
        lifetime: metadata.lifetime(),
        organization: metadata.organization().cloned(),
        contacts: metadata.contacts().to_vec(),
        role_description: metadata.role_description().clone(),
        additional_metadata_locations: metadata.additional_metadata_locations().to_vec(),
        error_url: metadata.error_url().map(str::to_string),
        entity_algorithm_preferences: metadata.entity_algorithm_preferences().clone(),
        ui_info: metadata.ui_info().clone(),
        role_algorithm_preferences: metadata.role_algorithm_preferences().clone(),
        entity_attributes: metadata.entity_attributes().to_vec(),
    }
}

fn idp_metadata_input(config: &IdpConfigBuilder) -> IdpMetadataInput {
    let metadata = &config.metadata;
    IdpMetadataInput {
        entity_id: config.entity_id.as_str().to_string(),
        signing_certs: signing_certificates(&config.credentials),
        encrypt_certs: Vec::new(),
        encryption_keys: encryption_keys(&config.credentials),
        want_authn_requests_signed: authn_request_signature_required(
            config.validation.authn_request_signatures,
        ),
        name_id_formats: name_id_format_uris(metadata.name_id_formats()),
        single_sign_on_services: metadata
            .sso_endpoints()
            .iter()
            .map(SsoEndpoint::to_raw)
            .chain(metadata.soap_sso().iter().map(|url| {
                crate::metadata::Endpoint::new(crate::constants::Binding::Soap, url.as_str())
            }))
            .collect(),
        single_logout_services: metadata
            .slo_endpoints()
            .iter()
            .map(SloEndpoint::to_raw)
            .collect(),
        artifact_resolution_services: metadata.artifact_resolution_services().to_vec(),
        manage_name_id_services: metadata
            .manage_name_id_services()
            .iter()
            .map(ManageNameIdService::to_raw)
            .collect(),
        name_id_mapping_service: metadata.name_id_mapping_service().cloned(),
        assertion_id_request_service: metadata.assertion_id_request_service.clone(),
        lifetime: metadata.lifetime(),
        organization: metadata.organization().cloned(),
        contacts: metadata.contacts().to_vec(),
        role_description: metadata.role_description().clone(),
        additional_metadata_locations: metadata.additional_metadata_locations().to_vec(),
        error_url: metadata.error_url().map(str::to_string),
        entity_algorithm_preferences: metadata.entity_algorithm_preferences().clone(),
        ui_info: metadata.ui_info().clone(),
        role_algorithm_preferences: metadata.role_algorithm_preferences().clone(),
        entity_attributes: metadata.entity_attributes().to_vec(),
        disco_hints: metadata.disco_hints().clone(),
        scopes: metadata.scopes().to_vec(),
        advertised_attributes: metadata.advertised_attributes().to_vec(),
        allow_uppercase_scopes: metadata.allow_uppercase_scopes,
    }
}

fn signing_certificates(credentials: &Credentials) -> Vec<String> {
    credentials
        .signing_certificates()
        .map(|certificate| certificate.as_str().to_string())
        .collect()
}

fn encryption_keys(credentials: &Credentials) -> Vec<EncryptionKey> {
    credentials
        .published_decryption_credentials()
        .map(|key| {
            EncryptionKey::new(
                key.certificate().as_str(),
                key.encryption_methods().to_vec(),
            )
        })
        .collect()
}
