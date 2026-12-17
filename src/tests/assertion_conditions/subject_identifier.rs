use super::*;
use saml_rs::{OutstandingLogout, SamlInstant};

type ErrorMatches = fn(&SamlError) -> bool;

fn replace_name_id(xml: &str, identifier: &str) -> Result<String, Box<dyn std::error::Error>> {
    let start = xml.find("<saml:NameID").ok_or("missing NameID")?;
    let close = "</saml:NameID>";
    let end = xml[start..].find(close).ok_or("unterminated NameID")? + start + close.len();
    let mut altered = xml.to_string();
    altered.replace_range(start..end, identifier);
    Ok(altered)
}

fn with_department_attribute(xml: &str) -> Result<String, Box<dyn std::error::Error>> {
    let at = xml
        .rfind("</saml:Assertion>")
        .ok_or("missing assertion end")?;
    let mut altered = xml.to_string();
    altered.insert_str(
        at,
        concat!(
            r#"<saml:AttributeStatement><saml:Attribute Name="department">"#,
            "<saml:AttributeValue>engineering</saml:AttributeValue>",
            "</saml:Attribute></saml:AttributeStatement>",
        ),
    );
    Ok(altered)
}

#[test]
fn the_bearer_identifier_does_not_become_the_session_subject(
) -> Result<(), Box<dyn std::error::Error>> {
    let exchange = exchange_for(SpValidationPolicy::default(), false)?;
    let original = response_xml(&exchange.response_fields)?;
    let mut xml = replace_name_id(&original, "")?;
    let at = xml
        .find("<saml:SubjectConfirmationData")
        .ok_or("missing bearer confirmation data")?;
    xml.insert_str(at, "<saml:NameID>delegate</saml:NameID>");

    let session = accept(&exchange, &resigned(&xml)?)?;

    assert_eq!(session.name_id(), None);
    assert!(session.logout_subject().is_none());
    Ok(())
}

#[test]
fn a_confirmation_only_subject_signs_in_without_a_logout_subject(
) -> Result<(), Box<dyn std::error::Error>> {
    for unsolicited in [false, true] {
        let exchange = exchange_for(SpValidationPolicy::default(), unsolicited)?;
        let original = response_xml(&exchange.response_fields)?;
        let unsigned = with_department_attribute(&replace_name_id(
            &strip_embedded_signatures(&original)?,
            "",
        )?)?;
        let xml = if unsolicited {
            sign_first_assertion(&unsigned, RSA_SHA256)?
        } else {
            resigned(&unsigned)?
        };

        let session = accept(&exchange, &xml)?;

        assert_eq!(session.name_id(), None, "unsolicited: {unsolicited}");
        assert_eq!(session.name_id_value(), None);
        assert!(session.logout_subject().is_none());
        let provider = exchange.sp.identity_provider(&exchange.idp_descriptor);
        assert!(matches!(
            provider.logout(&session).redirect(),
            Err(SamlError::Invalid(_))
        ));
        assert_eq!(
            session.attributes().first_value("department"),
            Some(&saml_rs::AttributeValue::new("engineering"))
        );
    }
    Ok(())
}

#[test]
fn an_outstanding_logout_does_not_apply_to_a_confirmation_only_subject(
) -> Result<(), Box<dyn std::error::Error>> {
    let exchange = exchange_for(SpValidationPolicy::default(), false)?;
    let original = response_xml(&exchange.response_fields)?;
    let xml = resigned(&replace_name_id(&original, "")?)?;
    let pending = exchange.pending.as_ref().ok_or("missing pending request")?;
    let logout_everywhere = OutstandingLogout::try_new(
        EntityId::try_new(IDP_ENTITY_ID)?,
        principal(),
        Vec::new(),
        SamlInstant::try_new("9999-12-31T23:59:59Z")?,
    )?;

    let session = exchange.sp.finish_sso_with_outstanding_logout(
        &exchange.idp_descriptor,
        pending,
        Inbound::post(fields_with_xml(exchange.response_fields.clone(), &xml)?),
        post_validation(&mut Default::default()),
        &[logout_everywhere],
    )?;

    assert_eq!(session.name_id(), None);
    Ok(())
}

#[test]
fn a_name_id_of_only_xml_whitespace_signs_in_without_a_logout_subject(
) -> Result<(), Box<dyn std::error::Error>> {
    let exchange = exchange_for(SpValidationPolicy::default(), false)?;
    let original = response_xml(&exchange.response_fields)?;
    let xml = resigned(&replace_name_id(
        &original,
        "<saml:NameID> \t</saml:NameID>",
    )?)?;

    let session = accept(&exchange, &xml)?;

    assert_eq!(session.name_id_value(), Some(" \t"));
    assert!(session.logout_subject().is_none());
    Ok(())
}

#[test]
fn a_name_id_qualifier_of_only_xml_whitespace_stays_in_the_logout_subject(
) -> Result<(), Box<dyn std::error::Error>> {
    let exchange = exchange_for(SpValidationPolicy::default(), false)?;
    let original = response_xml(&exchange.response_fields)?;
    for (name_id, issued) in [
        (
            r#"<saml:NameID NameQualifier="">alice</saml:NameID>"#,
            NameId::new("alice").with_name_qualifier(""),
        ),
        (
            r#"<saml:NameID SPNameQualifier=" ">alice</saml:NameID>"#,
            NameId::new("alice").with_sp_name_qualifier(" "),
        ),
        (
            r#"<saml:NameID SPProvidedID="&#9;&#10;">alice</saml:NameID>"#,
            NameId::new("alice").with_sp_provided_id("\t\n"),
        ),
    ] {
        let session = accept(&exchange, &resigned(&replace_name_id(&original, name_id)?)?)?;

        let subject = session.logout_subject().ok_or("missing logout subject")?;
        assert_eq!(session.name_id_value(), Some("alice"));
        assert_eq!(subject.name_id(), &issued, "{name_id}");
    }
    Ok(())
}

#[test]
fn an_outstanding_logout_applies_to_an_empty_or_whitespace_name_id(
) -> Result<(), Box<dyn std::error::Error>> {
    let exchange = exchange_for(SpValidationPolicy::default(), false)?;
    let original = response_xml(&exchange.response_fields)?;
    let pending = exchange.pending.as_ref().ok_or("missing pending request")?;
    for value in [" \t", ""] {
        let xml = resigned(&replace_name_id(
            &original,
            &format!("<saml:NameID>{value}</saml:NameID>"),
        )?)?;
        let logout = OutstandingLogout::try_new(
            EntityId::try_new(IDP_ENTITY_ID)?,
            NameId::new(value),
            Vec::new(),
            SamlInstant::try_new("2999-12-31T23:59:59Z")?,
        )?;

        match exchange.sp.finish_sso_with_outstanding_logout(
            &exchange.idp_descriptor,
            pending,
            Inbound::post(fields_with_xml(exchange.response_fields.clone(), &xml)?),
            post_validation(&mut Default::default()),
            &[logout],
        ) {
            Err(SamlError::AssertionMatchesOutstandingLogout) => {}
            other => {
                return Err(format!(
                    "expected the logout for NameID {value:?} to reject the assertion, got {other:?}"
                )
                .into());
            }
        }
    }
    Ok(())
}

#[test]
fn a_subject_without_a_readable_name_id_is_rejected() -> Result<(), Box<dyn std::error::Error>> {
    let exchange = exchange_for(SpValidationPolicy::default(), false)?;
    let original = response_xml(&exchange.response_fields)?;
    let unsupported: ErrorMatches = |error| matches!(error, SamlError::Unsupported(_));
    let protocol_profile: ErrorMatches = |error| matches!(error, SamlError::ProtocolProfile(_));
    let invalid: ErrorMatches = |error| matches!(error, SamlError::Invalid(_));
    let cases = [
        (
            concat!(
                r#"<saml:BaseID xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" "#,
                r#"xmlns:ext="urn:example:ext" xsi:type="ext:ExampleID"/>"#,
            ),
            unsupported,
        ),
        (
            concat!(
                r#"<saml:EncryptedID><xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#">"#,
                "<xenc:CipherData><xenc:CipherValue>AAAA</xenc:CipherValue></xenc:CipherData>",
                "</xenc:EncryptedData></saml:EncryptedID>",
            ),
            unsupported,
        ),
        (
            concat!(
                r#"<ext:Wrapper xmlns:ext="urn:example:ext">"#,
                "<saml:NameID>alice@example.com</saml:NameID></ext:Wrapper>",
            ),
            protocol_profile,
        ),
        (
            concat!(
                r#"</saml:Subject><saml:Subject><saml:SubjectConfirmation "#,
                r#"Method="urn:oasis:names:tc:SAML:2.0:cm:sender-vouches"/>"#,
            ),
            invalid,
        ),
    ];
    for (identifier, expected) in cases {
        let xml = resigned(&replace_name_id(&original, identifier)?)?;
        match accept(&exchange, &xml) {
            Err(error) => match error.downcast_ref::<SamlError>() {
                Some(error) if expected(error) => {}
                _ => return Err(format!("unexpected error for {identifier}: {error}").into()),
            },
            Ok(session) => {
                return Err(format!(
                    "expected an error for {identifier}, got NameID {:?}",
                    session.name_id()
                )
                .into())
            }
        }
    }
    Ok(())
}

#[test]
fn two_assertions_without_a_name_id_are_accepted() -> Result<(), Box<dyn std::error::Error>> {
    let exchange = exchange_for(SpValidationPolicy::default(), false)?;
    let original = response_xml(&exchange.response_fields)?;
    let without_name_id = replace_name_id(&strip_embedded_signatures(&original)?, "")?;
    let xml = resigned(&duplicate_assertion(&without_name_id, "_second_assertion")?)?;

    let session = accept(&exchange, &xml)?;
    assert_eq!(session.name_id(), None);
    Ok(())
}
