use crate::error::SamlError;
use crate::xml::protocol_element::SamlElement;

pub(super) const NAMESPACE: &str = "urn:oasis:names:tc:SAML:metadata:rpi";

pub(super) fn registration_authority(bound: &[SamlElement]) -> Result<Option<&str>, SamlError> {
    let mut infos = bound
        .iter()
        .filter(|element| element.is(NAMESPACE, "RegistrationInfo"));
    let Some(info) = infos.next() else {
        return Ok(None);
    };
    if infos.next().is_some() {
        return Err(SamlError::Invalid(
            "metadata applies more than one mdrpi:RegistrationInfo to the entity".into(),
        ));
    }
    info.attr("registrationAuthority").map(Some).ok_or_else(|| {
        SamlError::Invalid("mdrpi:RegistrationInfo is missing registrationAuthority".into())
    })
}
