use super::*;
use saml_rs::constants::status_code::REQUESTER;
use saml_rs::{LogoutRequestRefusalReason, RefusedLogoutRequest};

const REQUEST_ID: &str = "_malformed";

fn sp_request_xml(binding: LogoutBinding) -> String {
    logout_request_xml(
        REQUEST_ID,
        IDP_ENTITY_ID,
        Some(LocalSloRole::Sp.endpoint(binding)),
    )
}

fn refusal_of(
    received: Result<Received<LogoutRequest>, SamlError>,
) -> Result<RefusedLogoutRequest, Box<dyn std::error::Error>> {
    match received {
        Err(SamlError::LogoutRequestRefused { refusal, .. }) => Ok(*refusal),
        other => Err(format!("expected a refusal to send, got {other:?}").into()),
    }
}

fn status_codes(xml: &str) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let document = roxmltree::Document::parse(xml)?;
    Ok(document
        .root_element()
        .descendants()
        .filter(|node| node.has_tag_name("StatusCode"))
        .filter_map(|node| node.attribute("Value").map(str::to_owned))
        .collect())
}

#[test]
fn an_authenticated_malformed_request_is_answered_with_requester(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (_, idp_descriptor) = descriptors(&sp, &idp)?;
    for binding in LOGOUT_BINDINGS_WITH_SOAP {
        let xml = sp_request_xml(binding);
        for (defect, message) in [
            ("no Version", xml.replacen(r#" Version="2.0""#, "", 1)),
            (
                "Version 2",
                xml.replacen(r#"Version="2.0""#, r#"Version="2""#, 1),
            ),
            (
                "no IssueInstant",
                xml.replacen(r#" IssueInstant="2000-01-01T00:00:00Z""#, "", 1),
            ),
            (
                "IssueInstant with an offset",
                xml.replacen("2000-01-01T00:00:00Z", "2000-01-01T01:00:00+01:00", 1),
            ),
            (
                "NotOnOrAfter with an offset",
                xml.replacen(
                    r#"Version="2.0""#,
                    r#"Version="2.0" NotOnOrAfter="2999-01-01T00:00:00+00:00""#,
                    1,
                ),
            ),
            (
                "no NameID",
                xml.replacen("<saml:NameID>alice@example.com</saml:NameID>", "", 1),
            ),
            ("empty SessionIndex", xml.replacen("_session123", "", 1)),
            (
                "a whitespace-only SessionIndex after a valid one",
                xml.replacen(
                    "</samlp:SessionIndex>",
                    "</samlp:SessionIndex><samlp:SessionIndex> \t\n</samlp:SessionIndex>",
                    1,
                ),
            ),
        ] {
            let refusal = refusal_of(sp.receive_slo(
                &idp_descriptor,
                signed_logout_request_input(&message, binding)?,
                validation(),
            ))?;
            assert_eq!(
                refusal.reason(),
                LogoutRequestRefusalReason::MalformedRequest,
                "{binding:?}, {defect}"
            );
            assert!(refusal.content_error().is_some(), "{binding:?}, {defect}");
            assert!(std::ptr::eq(
                refusal.error().ok_or("missing refusal cause")?,
                refusal.content_error().ok_or("missing content error")?
            ));
            let response = sp.respond_slo_refusal(
                &idp_descriptor,
                &refusal,
                respond_slo_for_binding(binding),
            )?;
            let answer = outbound_xml(&response, "SAMLResponse")?;
            let document = roxmltree::Document::parse(&answer)?;
            assert_eq!(
                document.root_element().attribute("InResponseTo"),
                Some(REQUEST_ID),
                "{binding:?}, {defect}"
            );
            assert_eq!(status_codes(&answer)?, [REQUESTER], "{binding:?}, {defect}");
        }
    }
    Ok(())
}

#[test]
fn a_signed_request_with_a_name_id_or_session_index_outside_its_namespace_returns_an_error(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (_, idp_descriptor) = descriptors(&sp, &idp)?;
    for binding in LOGOUT_BINDINGS_WITH_SOAP {
        let xml = sp_request_xml(binding);
        for (defect, message, error) in [
            (
                "NameID in the protocol namespace",
                xml.replace("saml:NameID", "samlp:NameID"),
                "NameID has an invalid namespace",
            ),
            (
                "SessionIndex in the assertion namespace",
                xml.replace("samlp:SessionIndex", "saml:SessionIndex"),
                "SessionIndex has an invalid namespace",
            ),
        ] {
            let received = sp.receive_slo(
                &idp_descriptor,
                signed_logout_request_input(&message, binding)?,
                validation(),
            );
            assert!(
                matches!(
                    &received,
                    Err(SamlError::ProtocolProfile(reason)) if reason == error
                ),
                "{binding:?}, {defect}: {received:?}"
            );
        }
    }
    Ok(())
}

/// A request without an `ID` that `InResponseTo` can name: none, or one that
/// is not an `xs:NCName`.
fn without_writable_id(xml: &str) -> [(&'static str, String); 3] {
    let id = format!(r#" ID="{REQUEST_ID}""#);
    [
        ("no ID", xml.replacen(&id, "", 1)),
        (
            "ID starting with a digit",
            xml.replacen(&id, r#" ID="1abc""#, 1),
        ),
        ("ID with a colon", xml.replacen(&id, r#" ID="a:b""#, 1)),
    ]
}

#[test]
fn a_soap_request_without_id_is_answered_without_in_response_to(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (_, idp_descriptor) = descriptors(&sp, &idp)?;
    for (defect, xml) in without_writable_id(&sp_request_xml(LogoutBinding::Soap)) {
        let input = Inbound::soap(
            SoapResponse::try_new(&xml)?.envelope().to_string(),
            SoapChannel::mutually_authenticated_confidential(),
        );
        let refusal = refusal_of(sp.receive_slo(&idp_descriptor, input, validation()))?;
        assert_eq!(
            refusal.reason(),
            LogoutRequestRefusalReason::MalformedRequest,
            "{defect}"
        );
        let response = sp.respond_slo_refusal(&idp_descriptor, &refusal, RespondSlo::soap())?;
        let answer = soap_body_xml(response.soap_response()?.envelope())?;
        let document = roxmltree::Document::parse(&answer)?;
        assert_eq!(
            document.root_element().attribute("InResponseTo"),
            None,
            "{defect}"
        );
        assert_eq!(status_codes(&answer)?, [REQUESTER], "{defect}");
    }
    Ok(())
}

#[test]
fn a_browser_request_without_id_returns_an_error_after_its_signature_verifies(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (_, idp_descriptor) = descriptors(&sp, &idp)?;
    for binding in [LogoutBinding::Redirect, LogoutBinding::SimpleSign] {
        for (defect, xml) in without_writable_id(&sp_request_xml(binding)) {
            let received = sp.receive_slo(
                &idp_descriptor,
                signed_logout_request_input(&xml, binding)?,
                validation(),
            );
            assert!(
                matches!(received, Err(SamlError::ProtocolProfile(_))),
                "{binding:?}, {defect}: {received:?}"
            );
        }
    }
    Ok(())
}

#[test]
fn a_request_id_with_surrounding_whitespace_is_answered_with_it(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (_, idp_descriptor) = descriptors(&sp, &idp)?;
    for binding in LOGOUT_BINDINGS_WITH_SOAP {
        let xml = sp_request_xml(binding).replacen(
            &format!(r#"ID="{REQUEST_ID}""#),
            &format!(r#"ID=" {REQUEST_ID} ""#),
            1,
        );
        let request = sp.receive_slo(
            &idp_descriptor,
            signed_logout_request_input(&xml, binding)?,
            validation(),
        )?;
        let response = sp.respond_slo(
            &idp_descriptor,
            &request,
            &saml_rs::Status::success(),
            respond_slo_for_binding(binding),
        )?;
        let answer = match binding {
            LogoutBinding::Soap => soap_body_xml(response.soap_response()?.envelope())?,
            LogoutBinding::Redirect | LogoutBinding::Post | LogoutBinding::SimpleSign => {
                outbound_xml(&response, "SAMLResponse")?
            }
        };
        let document = roxmltree::Document::parse(&answer)?;
        assert_eq!(
            document.root_element().attribute("InResponseTo"),
            Some(format!(" {REQUEST_ID} ").as_str()),
            "{binding:?}"
        );
    }
    Ok(())
}

#[test]
fn an_unauthenticated_malformed_request_returns_an_error_without_a_refusal(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (_, idp_descriptor) = descriptors(&sp, &idp)?;
    for binding in LOGOUT_BINDINGS_WITH_SOAP {
        let xml = sp_request_xml(binding).replacen(r#" Version="2.0""#, "", 1);
        let received = sp.receive_slo(
            &idp_descriptor,
            unsigned_logout_request_input(&xml, binding)?,
            validation(),
        );
        assert!(
            matches!(received, Err(SamlError::SignatureMissing)),
            "{binding:?}: {received:?}"
        );
    }
    Ok(())
}
