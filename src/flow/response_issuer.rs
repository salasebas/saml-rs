use crate::config::EntityId;
use crate::constants::namespace;
use crate::error::{IdpResolutionReason, SamlError};
use crate::util::Value;
use crate::xml::any_uri::collapse_whitespace;
use crate::xml::protocol_element::{issuer_format_is_entity, parse_saml_with_limits, SamlElement};
use crate::xml::{extract_with_limits, fields, ExtractorField, XmlLimits};

pub(super) fn validate_response_issuer(
    expected: &str,
    xml: &str,
    root: Option<&crate::xml::dom::Node>,
    limits: XmlLimits,
) -> Result<(), SamlError> {
    let issuer = [ExtractorField::new(fields::ISSUER, &["Response", "Issuer"])];
    let extracted = match root {
        Some(root) => crate::xml::extract::extract_from_root(xml, root, None, &issuer, limits)?,
        None => extract_with_limits(xml, &issuer, limits)?,
    };
    match sole_issuer(&extracted, fields::ISSUER, "Response")? {
        None => Ok(()),
        Some(actual) if actual == expected => Ok(()),
        Some(actual) => Err(SamlError::issuer_mismatch(expected, Some(actual))),
    }
}

pub(super) fn sole_issuer<'a>(
    extracted: &'a Value,
    field: &str,
    element: &str,
) -> Result<Option<&'a str>, SamlError> {
    match extracted.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Str(issuer)) => Ok(Some(issuer)),
        Some(Value::Array(_) | Value::Object(_)) => Err(SamlError::ProtocolProfile(format!(
            "{element} allows at most one Issuer"
        ))),
    }
}

pub(crate) fn issuer_for_idp_resolution(xml: &str, limits: XmlLimits) -> Result<String, SamlError> {
    let response = parse_saml_with_limits(xml, limits)?;
    if !response.is(namespace::PROTOCOL, "Response") {
        return Err(SamlError::ProtocolProfile(
            "expected a SAML protocol Response".into(),
        ));
    }
    lookup_issuer(&response)
        .map(str::to_owned)
        .map_err(|reason| SamlError::IdpResolution { reason })
}

pub(crate) fn issuer_for_sp_resolution(xml: &str, limits: XmlLimits) -> Result<String, SamlError> {
    let request = parse_saml_with_limits(xml, limits)?;
    if !request.is(namespace::PROTOCOL, "AuthnRequest") {
        return Err(SamlError::ProtocolProfile(
            "expected a SAML protocol AuthnRequest".into(),
        ));
    }
    direct_entity_issuer(&request)
        .and_then(|issuer| issuer.ok_or(IdpResolutionReason::MissingIssuer))
        .map(str::to_owned)
        .map_err(|reason| SamlError::SpResolution { reason })
}

fn lookup_issuer(response: &SamlElement) -> Result<&str, IdpResolutionReason> {
    use IdpResolutionReason::{AmbiguousIssuer, MissingIssuer};

    if let Some(issuer) = direct_entity_issuer(response)? {
        return Ok(issuer);
    }
    if response.children.iter().any(|child| {
        child.is(namespace::DSIG, "Signature")
            || child.is(namespace::ASSERTION, "EncryptedAssertion")
    }) {
        return Err(MissingIssuer);
    }
    let mut issuer = None;
    for assertion in response
        .children
        .iter()
        .filter(|child| child.is(namespace::ASSERTION, "Assertion"))
    {
        let candidate = direct_entity_issuer(assertion)?.ok_or(MissingIssuer)?;
        if issuer.is_some_and(|issuer| candidate != issuer) {
            return Err(AmbiguousIssuer);
        }
        issuer = Some(candidate);
    }
    issuer.ok_or(MissingIssuer)
}

fn direct_entity_issuer(element: &SamlElement) -> Result<Option<&str>, IdpResolutionReason> {
    let mut issuers = element
        .children
        .iter()
        .filter(|child| child.is(namespace::ASSERTION, "Issuer"));
    let Some(issuer) = issuers.next() else {
        return Ok(None);
    };
    if issuers.next().is_some() {
        return Err(IdpResolutionReason::AmbiguousIssuer);
    }
    let format = issuer.attr("Format").map(collapse_whitespace);
    if !issuer.children.is_empty()
        || !issuer_format_is_entity(format.as_deref())
        || ["NameQualifier", "SPNameQualifier", "SPProvidedID"]
            .iter()
            .any(|name| issuer.attr(name).is_some())
        || EntityId::try_new(issuer.text.as_str()).is_err()
    {
        return Err(IdpResolutionReason::InvalidIssuer);
    }
    Ok(Some(&issuer.text))
}
