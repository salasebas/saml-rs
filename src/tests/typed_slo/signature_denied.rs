use super::*;
use saml_rs::constants::status_code::{REQUESTER, REQUEST_DENIED};

fn tampered_soap_request(
    sp: &ServiceProvider,
    idp_descriptor: &IdpDescriptor,
) -> Result<(String, String), Box<dyn std::error::Error>> {
    let started = sp.start_slo(idp_descriptor, &subject()?, StartSlo::soap())?;
    let signed_xml = soap_body_xml(started.outbound.soap_request()?.envelope())?;
    let tampered = signed_xml.replace("alice@example.com", "mallory@example.com");
    if tampered == signed_xml {
        return Err("failed to tamper the signed LogoutRequest".into());
    }
    Ok((started.pending.request_id().as_str().to_owned(), tampered))
}

fn soap_input(xml: &str, channel: SoapChannel) -> Result<Inbound<LogoutRequest>, SamlError> {
    Ok(Inbound::soap(
        SoapResponse::try_new(xml)?.envelope().to_string(),
        channel,
    ))
}

#[test]
fn a_failed_signature_over_an_attested_channel_is_answered_with_request_denied(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let (request_id, tampered) = tampered_soap_request(&sp, &idp_descriptor)?;
    let Err(SamlError::LogoutRequestRefused { refusal }) = idp.receive_slo(
        &sp_descriptor,
        soap_input(&tampered, mutual_tls())?,
        validation(),
    ) else {
        return Err("a tampered request from the peer must carry a refusal".into());
    };
    assert_eq!(refusal.reason(), LogoutRequestRefusalReason::RequestDenied);
    assert!(matches!(
        refusal.signature_error(),
        Some(SamlError::SignatureVerification {
            reason: SignatureVerificationReason::ReferenceDigest,
        })
    ));
    assert!(refusal.content_error().is_none());
    assert!(std::ptr::eq(
        refusal.error().ok_or("missing refusal cause")?,
        refusal.signature_error().ok_or("missing signature error")?
    ));

    let response = idp.respond_slo_refusal(&sp_descriptor, &refusal, RespondSlo::soap())?;
    let answer = soap_body_xml(response.soap_response()?.envelope())?;
    let document = roxmltree::Document::parse(&answer)?;
    let root = document.root_element();
    assert_eq!(root.attribute("InResponseTo"), Some(request_id.as_str()));
    let codes: Vec<_> = root
        .descendants()
        .filter(|node| node.has_tag_name("StatusCode"))
        .filter_map(|node| node.attribute("Value"))
        .collect();
    assert_eq!(codes, [REQUESTER, REQUEST_DENIED]);
    Ok(())
}

#[test]
fn a_failed_signature_stays_an_error_when_the_request_is_not_answerable(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let (_, tampered) = tampered_soap_request(&sp, &idp_descriptor)?;
    for (case, xml, channel) in [
        (
            "unattested channel",
            tampered.clone(),
            SoapChannel::unattested(),
        ),
        (
            "issuer other than the peer",
            tampered.replacen(SP_ENTITY_ID, "https://other.example.com/metadata", 1),
            mutual_tls(),
        ),
        (
            "Destination of another endpoint",
            tampered.replacen(
                &format!(r#"Destination="{IDP_SLO_SOAP}""#),
                r#"Destination="https://other.example.com/slo""#,
                1,
            ),
            mutual_tls(),
        ),
        (
            "later major version",
            tampered.replacen(r#"Version="2.0""#, r#"Version="3.0""#, 1),
            mutual_tls(),
        ),
        (
            "earlier major version",
            tampered.replacen(r#"Version="2.0""#, r#"Version="1.1""#, 1),
            mutual_tls(),
        ),
    ] {
        if case != "unattested channel" && xml == tampered {
            return Err(format!("failed to craft the {case} request").into());
        }
        let result = idp.receive_slo(&sp_descriptor, soap_input(&xml, channel)?, validation());
        assert!(
            matches!(
                result,
                Err(SamlError::SignatureVerification { .. } | SamlError::ProtocolProfile(_))
            ),
            "{case}: {result:?}"
        );
    }
    Ok(())
}

#[test]
fn a_failed_signature_does_not_replace_a_schema_rejection() -> Result<(), Box<dyn std::error::Error>>
{
    fn reject_logout_request(xml: &str) -> Result<(), String> {
        let document = roxmltree::Document::parse(xml).map_err(|error| error.to_string())?;
        if document.root_element().tag_name().name() == "LogoutRequest" {
            return Err("schema rejected logout request".into());
        }
        Ok(())
    }
    let (sp, idp) = facades()?;
    let rejecting_idp = IdentityProvider::new(
        idp_config_builder(signed_authn_request_idp_validation())?
            .xml(saml_rs::XmlPolicy {
                schema_validator: Some(reject_logout_request),
                ..saml_rs::XmlPolicy::default()
            })
            .build()?,
    );
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let (_, tampered) = tampered_soap_request(&sp, &idp_descriptor)?;
    let result = rejecting_idp.receive_slo(
        &sp_descriptor,
        soap_input(&tampered, mutual_tls())?,
        validation(),
    );
    assert!(
        matches!(result, Err(SamlError::Invalid(ref reason)) if reason == "schema rejected logout request"),
        "{result:?}"
    );
    Ok(())
}

#[test]
fn a_failed_signature_does_not_replace_a_protocol_profile_rejection(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let (_, tampered) = tampered_soap_request(&sp, &idp_descriptor)?;
    let foreign_name_id = tampered.replace("saml:NameID", "samlp:NameID");
    if foreign_name_id == tampered {
        return Err("failed to move the NameID into the protocol namespace".into());
    }
    let result = idp.receive_slo(
        &sp_descriptor,
        soap_input(&foreign_name_id, mutual_tls())?,
        validation(),
    );
    assert!(
        matches!(result, Err(SamlError::ProtocolProfile(ref reason)) if reason == "NameID has an invalid namespace"),
        "{result:?}"
    );
    Ok(())
}

#[test]
fn a_denied_request_whose_id_is_not_an_ncname_is_answered_without_in_response_to(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let (request_id, tampered) = tampered_soap_request(&sp, &idp_descriptor)?;
    let tampered = tampered.replacen(
        &format!(r#"ID="{request_id}""#),
        r#"ID="1-not-an-ncname""#,
        1,
    );
    let Err(SamlError::LogoutRequestRefused { refusal }) = idp.receive_slo(
        &sp_descriptor,
        soap_input(&tampered, mutual_tls())?,
        validation(),
    ) else {
        return Err("a tampered request from the peer must carry a refusal".into());
    };
    assert_eq!(refusal.reason(), LogoutRequestRefusalReason::RequestDenied);
    let response = idp.respond_slo_refusal(&sp_descriptor, &refusal, RespondSlo::soap())?;
    let answer = soap_body_xml(response.soap_response()?.envelope())?;
    let document = roxmltree::Document::parse(&answer)?;
    assert_eq!(document.root_element().attribute("InResponseTo"), None);
    Ok(())
}

#[test]
fn a_denied_request_without_a_major_minor_version_is_answered(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let (_, tampered) = tampered_soap_request(&sp, &idp_descriptor)?;
    for (case, xml) in [
        ("no Version", tampered.replacen(r#" Version="2.0""#, "", 1)),
        (
            "Version without a minor number",
            tampered.replacen(r#"Version="2.0""#, r#"Version="2""#, 1),
        ),
    ] {
        if xml == tampered {
            return Err(format!("failed to craft the {case} request").into());
        }
        let result = idp.receive_slo(
            &sp_descriptor,
            soap_input(&xml, mutual_tls())?,
            validation(),
        );
        assert!(
            matches!(&result, Err(SamlError::LogoutRequestRefused { refusal })
                if refusal.reason() == LogoutRequestRefusalReason::RequestDenied),
            "{case}: {result:?}"
        );
    }
    Ok(())
}
