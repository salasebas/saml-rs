use super::*;
use crate::config::EntityId;
use crate::constants::{Binding, ParserType};
use crate::flow::{ExpectedMessage, LoginResponseCorrelation};
use crate::tests::engine::test_flow_options;
use crate::xml::dom;
use std::time::{Duration, SystemTime};

const AUDIENCE: ExpectedAudience<'static> = ExpectedAudience {
    entity_id: "https://sp.example.com/metadata",
    require_restriction: false,
};
const IDP_ENTITY_ID: &str = "https://idp.example.com/metadata";

#[test]
fn confirmation_checks_read_the_unqualified_attributes() -> Result<(), Box<dyn std::error::Error>> {
    let xml = r#"<Response><Assertion><Subject>
        <SubjectConfirmation xmlns:extra="urn:extra"
            Method="urn:oasis:names:tc:SAML:2.0:cm:bearer" extra:Method="other">
            <SubjectConfirmationData
                NotBefore="2000-01-01T00:00:00Z" extra:NotBefore="2100-01-01T00:00:00Z"
                NotOnOrAfter="2100-01-01T00:00:00Z" extra:NotOnOrAfter="2000-01-01T00:00:00Z"
                Recipient="https://sp/acs" extra:Recipient="wrong"
                InResponseTo="_req1" extra:InResponseTo="wrong"/>
        </SubjectConfirmation>
    </Subject><AuthnStatement/></Assertion></Response>"#;
    let idp = EntityId::try_new(IDP_ENTITY_ID)?;
    let opts = FlowOptions {
        now: SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000),
        message: ExpectedMessage::LoginResponse {
            audience: AUDIENCE,
            in_response_to: LoginResponseCorrelation::MessageId("_req1"),
        },
        ..test_flow_options(Binding::Post, ParserType::SamlResponse, &idp)
    };
    accept_response_assertions(
        xml,
        &dom::parse_qualified_document(xml, opts.xml_limits)?,
        None,
        &opts,
        AUDIENCE,
        Some("https://sp/acs"),
    )?;

    let reversed = xml.replace(
        "Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\" extra:Method=\"other\"",
        "extra:Method=\"other\" Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\"",
    );
    accept_response_assertions(
        &reversed,
        &dom::parse_qualified_document(&reversed, opts.xml_limits)?,
        None,
        &opts,
        AUDIENCE,
        Some("https://sp/acs"),
    )?;
    Ok(())
}

#[test]
fn an_unsolicited_confirmation_with_a_request_id_in_a_second_data_child_is_unsatisfied(
) -> Result<(), Box<dyn std::error::Error>> {
    let xml = r#"<Response><Assertion><Subject>
        <SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
            <SubjectConfirmationData NotOnOrAfter="2100-01-01T00:00:00Z" Recipient="https://sp/acs"/>
            <SubjectConfirmationData InResponseTo="_req1"/>
        </SubjectConfirmation>
    </Subject><AuthnStatement/></Assertion></Response>"#;
    let idp = EntityId::try_new(IDP_ENTITY_ID)?;
    let opts = FlowOptions {
        now: SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000),
        ..test_flow_options(Binding::Post, ParserType::SamlResponse, &idp)
    };
    assert!(matches!(
        accept_response_assertions(
            xml,
            &dom::parse_qualified_document(xml, opts.xml_limits)?,
            None,
            &opts,
            AUDIENCE,
            Some("https://sp/acs")
        ),
        Err(SamlError::SubjectConfirmationInvalid { .. })
    ));
    let single = xml.replace("<SubjectConfirmationData InResponseTo=\"_req1\"/>", "");
    accept_response_assertions(
        &single,
        &dom::parse_qualified_document(&single, opts.xml_limits)?,
        None,
        &opts,
        AUDIENCE,
        Some("https://sp/acs"),
    )?;
    Ok(())
}
