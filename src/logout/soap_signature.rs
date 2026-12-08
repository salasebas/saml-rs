use crate::config::{EntityId, HmacSecret};
use crate::constants::{namespace, CertUse, ParserType};
use crate::entity::EntitySetting;
use crate::metadata::Metadata;
use crate::model::{answerable_statuses, AnswerableStatuses, RefusedLogoutRequest};
use crate::soap::{read_soap_body, RequestSignature};
use crate::xml::any_uri::collapse_whitespace;
use crate::xml::protocol_element::{issuer, parse_saml_with_limits};
use crate::xml::validate_protocol_profile;

pub(crate) fn refuse_failed_signature(
    envelope: &str,
    local_setting: &EntitySetting,
    peer_entity_id: &EntityId,
    peer_metadata: &Metadata,
    peer_hmac_secret: Option<&HmacSecret>,
    expected_recipient: Option<&str>,
) -> Option<RefusedLogoutRequest> {
    let limits = local_setting.xml_limits;
    let body = read_soap_body(envelope, limits).ok()?;
    if body.local_name != "LogoutRequest" || body.namespace != namespace::PROTOCOL {
        return None;
    }
    crate::schema::document(&body.xml, limits, local_setting.schema_validator).ok()?;
    validate_protocol_profile(&body.xml, ParserType::LogoutRequest, limits).ok()?;
    let request = parse_saml_with_limits(&body.xml, limits).ok()?;
    let RequestSignature::Rejected(error) = body.check_request_signature(
        envelope,
        &request,
        peer_metadata.x509_certificates(CertUse::Signing),
        peer_hmac_secret,
        local_setting.xml_signatures,
    ) else {
        return None;
    };
    let from_peer = issuer(&request)
        .ok()
        .flatten()
        .is_some_and(|issuer| issuer.value == peer_entity_id.as_str());
    let addressed_here = request.attr("Destination").is_none_or(|destination| {
        expected_recipient == Some(collapse_whitespace(destination).as_str())
    });
    let answerable = matches!(
        answerable_statuses(request.attr("Version")),
        Ok(AnswerableStatuses::Any)
    );
    (from_peer && addressed_here && answerable)
        .then(|| RefusedLogoutRequest::signature_denied(&request, peer_entity_id, error))
}
