use crate::error::SamlError;
use crate::xml::protocol_element::SamlElement;

pub(super) const NAMESPACE: &str = "urn:oasis:names:tc:SAML:metadata:rpi";

pub(super) fn registration_authority(bound: &[SamlElement]) -> Result<Option<&str>, SamlError> {
    let Some(info) = bound
        .iter()
        .rev()
        .find(|element| element.is(NAMESPACE, "RegistrationInfo"))
    else {
        return Ok(None);
    };
    info.attr("registrationAuthority").map(Some).ok_or_else(|| {
        SamlError::Invalid("mdrpi:RegistrationInfo is missing registrationAuthority".into())
    })
}
