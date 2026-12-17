use super::{soap_service, source_id, Artifact, ArtifactResolution, ArtifactResolveSigning};
use crate::binding::sign_soap_message;
use crate::constants::namespace;
use crate::entity::{generate_id, issue_instant_at, EntitySetting};
use crate::error::SamlError;
use crate::model::{EndpointUrl, ReplayKey, SamlValidationContext};
use crate::soap::{MessageConfidentiality, SoapAuthentication, SoapChannel, SoapRequest};
use crate::xml::write::{Prefixes, XmlWriter};
use std::time::SystemTime;

pub(crate) struct Requester<'a> {
    pub(crate) metadata: &'a crate::metadata::Metadata,
    pub(crate) setting: &'a EntitySetting,
    pub(crate) destination:
        Result<Option<crate::metadata::ArtifactResolutionServiceEndpoint>, SamlError>,
}

pub(crate) fn resolve(
    requester: Requester<'_>,
    issuer: crate::flow::Peer<'_>,
    artifact: &Artifact,
    channel: SoapChannel,
    validation: &mut SamlValidationContext<'_>,
    signing: ArtifactResolveSigning,
    issued_at: SystemTime,
) -> Result<ArtifactResolution, SamlError> {
    let setting = requester.setting;
    let requester_entity_id = requester
        .metadata
        .entity_id()
        .ok_or_else(|| SamlError::MissingMetadata("entityID".into()))?;
    let authentication = SoapAuthentication::for_channel(channel);
    let unauthenticated_requester = authentication == SoapAuthentication::Signature
        && matches!(signing, ArtifactResolveSigning::Unsigned);
    if unauthenticated_requester || channel.confidentiality() != MessageConfidentiality::Protected {
        return Err(SamlError::SoapChannelProtection);
    }
    let issuer_id = issuer.entity_id.as_str();
    if artifact.source_id() != source_id(issuer_id) {
        return Err(SamlError::issuer_mismatch(issuer_id, None));
    }
    let prefixes = Prefixes::of(setting)?;
    let service = soap_service(requester.destination?)?;
    let request_id = generate_id();
    let issue_instant = issue_instant_at(issued_at)?;
    let mut writer = XmlWriter::new();
    writer.start(
        &prefixes.protocol("ArtifactResolve"),
        &[
            (&prefixes.xmlns_protocol(), namespace::PROTOCOL),
            (&prefixes.xmlns_assertion(), namespace::ASSERTION),
            ("ID", request_id.as_str()),
            ("Version", "2.0"),
            ("IssueInstant", issue_instant.as_str()),
            ("Destination", service.location()),
        ],
    );
    writer.text_element(&prefixes.assertion("Issuer"), &[], requester_entity_id);
    writer.text_element(&prefixes.protocol("Artifact"), &[], artifact.as_str());
    writer.end(&prefixes.protocol("ArtifactResolve"));
    let xml = writer.finish();
    let xml = match signing {
        ArtifactResolveSigning::Unsigned => xml,
        ArtifactResolveSigning::Signed => sign_soap_message(setting, &xml)?,
    };
    let request = SoapRequest::try_new(EndpointUrl::try_new(service.location())?, &xml)?;
    validation.check_and_store_message_replay(ReplayKey::Artifact(artifact.clone()))?;
    Ok(ArtifactResolution {
        request,
        request_id,
        identity_provider: issuer_id.to_string(),
        artifact: artifact.as_str().to_string(),
        signing_certificates: issuer.metadata.signing_key_certificates().to_vec(),
        hmac_secret: issuer.hmac_secret.cloned(),
        signature_profile: setting.xml_signatures,
        xml_limits: setting.xml_limits,
        schema_validator: setting.schema_validator,
        authentication,
    })
}
