use super::*;
use std::time::SystemTime;

const ENTITY_FORMAT: &str = "urn:oasis:names:tc:SAML:2.0:nameid-format:entity";
const PARTNER: &str = "https://partner.example.org/metadata";

fn post_response(xml: &str) -> Inbound<SsoResponse> {
    Inbound::post(vec![FormField::new(
        "SAMLResponse",
        STANDARD.encode(xml.as_bytes()),
    )])
}

fn without_signature(xml: &str) -> Result<String, Box<dyn std::error::Error>> {
    let start = xml.find("<ds:Signature").ok_or("missing ds:Signature")?;
    let end = start
        + xml[start..]
            .find("</ds:Signature>")
            .ok_or("unclosed ds:Signature")?
        + "</ds:Signature>".len();
    Ok(format!("{}{}", &xml[..start], &xml[end..]))
}

fn entity_name_id_of_length(length: usize) -> NameId {
    let prefix = "https://partner.example.org/";
    let value = format!("{prefix}{}", "a".repeat(length - prefix.len()));
    NameId::new(value).with_format(NameIdFormat::Entity)
}

fn forward_upstream_status(
    upstream_code: &str,
) -> Result<Result<Outbound<SsoResponse>, SamlError>, Box<dyn std::error::Error>> {
    let sp = sp_with(SpValidationPolicy::default())?;
    let idp = idp_with(IdpValidationPolicy::default(), false)?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let upstream = Status::responder().with_subordinate(SubordinateStatusCode::try_new(
        "urn:example:status:upstream",
    )?);
    let sent = idp.initiate_sso(
        &sp_descriptor,
        SsoOutcome::Failure(upstream),
        RespondSso::post(),
    )?;
    let xml = without_signature(&response_xml(&sent)?)?
        .replace("urn:example:status:upstream", upstream_code);

    let received =
        match sp.accept_unsolicited_sso(&idp_descriptor, post_response(&xml), validation()) {
            Err(SamlError::StatusNotSuccess { status, .. }) => status,
            other => return Err(format!("expected StatusNotSuccess, got {other:?}").into()),
        };
    assert_eq!(
        received.subordinate().map(SubordinateStatusCode::as_uri),
        Some(upstream_code)
    );
    Ok(idp.initiate_sso(
        &sp_descriptor,
        SsoOutcome::Failure(received),
        RespondSso::post(),
    ))
}

#[test]
fn a_forwarded_status_is_written_only_with_an_absolute_subordinate_code(
) -> Result<(), Box<dyn std::error::Error>> {
    let relative = forward_upstream_status("upstream-failure")?;
    assert!(
        matches!(relative, Err(SamlError::Invalid(_))),
        "{relative:?}"
    );

    let with_space = "https://idp.example.com/status/needs review";
    let xml = response_xml(&forward_upstream_status(with_space)??)?;
    assert!(xml.contains(&format!("Value=\"{with_space}\"")), "{xml}");
    Ok(())
}

#[test]
fn a_status_message_needs_a_character_other_than_xml_whitespace(
) -> Result<(), Box<dyn std::error::Error>> {
    let sp = sp_with(SpValidationPolicy::default())?;
    let idp = idp_with(IdpValidationPolicy::default(), false)?;
    let (sp_descriptor, _) = descriptors(&sp, &idp)?;
    let respond = |message: &str| {
        idp.initiate_sso(
            &sp_descriptor,
            SsoOutcome::Failure(Status::responder()),
            RespondSso::post().status_message(message),
        )
    };
    for message in [" ", "\r\n\t"] {
        let response = respond(message);
        assert!(
            matches!(response, Err(SamlError::Invalid(_))),
            "{message:?}: {response:?}"
        );
    }
    let no_break_space = "\u{a0}";
    let xml = response_xml(&respond(no_break_space)?)?;
    assert!(
        xml.contains(&format!(
            "<samlp:StatusMessage>{no_break_space}</samlp:StatusMessage>"
        )),
        "{xml}"
    );
    Ok(())
}

#[test]
fn a_name_id_and_its_qualifiers_need_a_character_other_than_xml_whitespace(
) -> Result<(), Box<dyn std::error::Error>> {
    let sp = sp_with(SpValidationPolicy::default())?;
    let idp = idp_with(IdpValidationPolicy::default(), false)?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let respond = |name_id: &NameId| {
        idp.initiate_sso(
            &sp_descriptor,
            SsoAssertion::new(name_id.clone(), SystemTime::now()),
            RespondSso::post(),
        )
    };
    let alice = NameId::new("alice");
    for name_id in [
        NameId::new(""),
        NameId::new(" \r\n\t"),
        alice.clone().with_name_qualifier(" "),
        alice.clone().with_sp_name_qualifier(""),
        alice.with_sp_provided_id("\t"),
    ] {
        let response = respond(&name_id);
        assert!(
            matches!(response, Err(SamlError::Invalid(_))),
            "{name_id:?}: {response:?}"
        );
    }
    let xml = response_xml(&respond(&NameId::new("\u{a0}"))?)?;
    assert!(xml.contains("<saml:NameID>\u{a0}</saml:NameID>"), "{xml}");

    let received = idp.receive_sso(
        &sp_descriptor,
        authn_request_with_id(&sp, &idp_descriptor, "_request")?,
        validation(),
    )?;
    let response = idp.respond_sso(
        &sp_descriptor,
        &received,
        SsoAssertion::new(NameId::new(" "), SystemTime::now()),
        RespondSso::post(),
    );
    assert!(
        matches!(response, Err(SamlError::Invalid(_))),
        "{response:?}"
    );
    Ok(())
}

#[test]
fn an_entity_name_id_is_a_uri_of_at_most_1024_characters() -> Result<(), Box<dyn std::error::Error>>
{
    let sp = sp_with(SpValidationPolicy::default())?;
    let idp = idp_with(IdpValidationPolicy::default(), false)?;
    let (sp_descriptor, _) = descriptors(&sp, &idp)?;

    let longest = entity_name_id_of_length(1024);
    let response = idp.initiate_sso(
        &sp_descriptor,
        SsoAssertion::new(longest.clone(), SystemTime::now()),
        RespondSso::post(),
    )?;
    let xml = response_xml(&response)?;
    assert!(
        xml.contains(&format!(
            "<saml:NameID Format=\"{ENTITY_FORMAT}\">{}</saml:NameID>",
            longest.value()
        )),
        "{xml}"
    );

    for name_id in [
        entity_name_id_of_length(1025),
        NameId::new("partner.example.org").with_format(NameIdFormat::Entity),
        NameId::new(format!(" {PARTNER}")).with_format(NameIdFormat::Entity),
    ] {
        let response = idp.initiate_sso(
            &sp_descriptor,
            SsoAssertion::new(name_id.clone(), SystemTime::now()),
            RespondSso::post(),
        );
        assert!(
            matches!(response, Err(SamlError::Invalid(_))),
            "{name_id:?}: {response:?}"
        );
    }
    Ok(())
}

#[test]
fn an_entity_name_id_omits_every_qualifier() -> Result<(), Box<dyn std::error::Error>> {
    let sp = sp_with(SpValidationPolicy::default())?;
    let idp = idp_with(IdpValidationPolicy::default(), false)?;
    let (sp_descriptor, _) = descriptors(&sp, &idp)?;
    let entity = NameId::new(PARTNER).with_format(NameIdFormat::Entity);
    for name_id in [
        entity.clone().with_name_qualifier(IDP_ENTITY_ID),
        entity.clone().with_sp_name_qualifier(SP_ENTITY_ID),
        entity.with_sp_provided_id("partner-7"),
    ] {
        let response = idp.initiate_sso(
            &sp_descriptor,
            SsoAssertion::new(name_id.clone(), SystemTime::now()),
            RespondSso::post(),
        );
        assert!(
            matches!(response, Err(SamlError::Invalid(_))),
            "{name_id:?}: {response:?}"
        );
    }
    Ok(())
}

#[test]
fn a_name_id_without_a_format_follows_the_configured_entity_format(
) -> Result<(), Box<dyn std::error::Error>> {
    let sp = sp_with(SpValidationPolicy::default())?;
    let idp = IdentityProvider::new(
        IdpConfig::builder(
            EntityId::try_new(IDP_ENTITY_ID)?,
            SsoEndpoint::post(IDP_SSO_POST)?,
        )
        .name_id_format(NameIdFormat::Entity)
        .credentials(signing_credentials())
        .build()?,
    );
    let (sp_descriptor, _) = descriptors(&sp, &idp)?;

    let response = idp.initiate_sso(
        &sp_descriptor,
        SsoAssertion::new(NameId::new(PARTNER), SystemTime::now()),
        RespondSso::post(),
    )?;
    let xml = response_xml(&response)?;
    assert!(
        xml.contains(&format!(
            "<saml:NameID Format=\"{ENTITY_FORMAT}\">{PARTNER}</saml:NameID>"
        )),
        "{xml}"
    );

    let response = idp.initiate_sso(
        &sp_descriptor,
        SsoAssertion::new(NameId::new("partner"), SystemTime::now()),
        RespondSso::post(),
    );
    assert!(
        matches!(response, Err(SamlError::Invalid(_))),
        "{response:?}"
    );
    Ok(())
}

fn authn_request_with_id(
    sp: &ServiceProvider,
    idp_descriptor: &IdpDescriptor,
    request_id: &str,
) -> Result<Inbound<AuthnRequest>, Box<dyn std::error::Error>> {
    let started = sp.start_sso(idp_descriptor, StartSso::post())?;
    let generated = started.pending.request_id().as_str();
    let xml = authn_request_xml(&started.outbound)?.replace(
        &format!("ID=\"{generated}\""),
        &format!("ID=\"{request_id}\""),
    );
    Ok(Inbound::post(vec![FormField::new(
        "SAMLRequest",
        STANDARD.encode(xml.as_bytes()),
    )]))
}

#[test]
fn a_padded_request_id_is_one_id_for_correlation() -> Result<(), Box<dyn std::error::Error>> {
    let sp = sp_with(SpValidationPolicy::default())?;
    let idp = idp_with(IdpValidationPolicy::default(), false)?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let received = idp.receive_sso(
        &sp_descriptor,
        authn_request_with_id(&sp, &idp_descriptor, " _padded ")?,
        SamlValidationContext::new(SystemTime::now(), ReplayPolicy::NoCache),
    )?;
    assert_eq!(received.message().id().as_str(), "_padded");
    let response = idp.respond_sso(
        &sp_descriptor,
        &received,
        SsoAssertion::new(principal(), SystemTime::now()),
        RespondSso::post(),
    )?;
    let xml = response_xml(&response)?;
    assert_eq!(xml.matches("InResponseTo=\"_padded\"").count(), 2, "{xml}");

    Ok(())
}

#[test]
fn an_authentication_time_up_to_180_whole_seconds_ahead_of_issuance_is_written(
) -> Result<(), Box<dyn std::error::Error>> {
    const ISSUED: &str = "2040-01-01T00:00:00Z";
    const LIMIT: &str = "2040-01-01T00:03:00Z";
    let issued_at = SystemTime::UNIX_EPOCH + Duration::from_millis(2_208_988_800_500);
    let sp = sp_with(SpValidationPolicy::default())?;
    let idp = idp_with(IdpValidationPolicy::default(), false)?.with_clock(move || issued_at);
    let (sp_descriptor, _) = descriptors(&sp, &idp)?;
    let send = |lead: Duration| {
        idp.initiate_sso(
            &sp_descriptor,
            SsoOutcome::Success(SsoAssertion::new(principal(), issued_at + lead)),
            RespondSso::post(),
        )
    };

    let xml = response_xml(&send(Duration::from_millis(180_400))?)?;
    assert!(xml.contains(&format!("IssueInstant=\"{ISSUED}\"")), "{xml}");
    assert!(xml.contains(&format!("AuthnInstant=\"{LIMIT}\"")), "{xml}");

    let refused = send(Duration::from_millis(180_500));
    assert!(
        matches!(&refused, Err(SamlError::Invalid(message))
            if message == "AuthnInstant 2040-01-01T00:03:01Z is more than 180 seconds later than the response IssueInstant 2040-01-01T00:00:00Z"),
        "{refused:?}"
    );
    Ok(())
}

#[test]
fn a_bearer_address_is_written_in_dotted_decimal_on_the_confirmation_data(
) -> Result<(), Box<dyn std::error::Error>> {
    let sp = sp_with(SpValidationPolicy::default())?;
    let idp = idp_with(IdpValidationPolicy::default(), false)?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let response = idp.initiate_sso(
        &sp_descriptor,
        SsoAssertion::new(principal(), SystemTime::now())
            .bearer_address("::ffff:192.0.2.7".parse()?),
        RespondSso::post(),
    )?;
    let xml = response_xml(&response)?;
    let confirmation_data = xml
        .split("<saml:SubjectConfirmationData ")
        .nth(1)
        .and_then(|rest| rest.split("/>").next())
        .ok_or("missing SubjectConfirmationData")?;
    assert!(
        confirmation_data.contains(" Address=\"192.0.2.7\""),
        "{confirmation_data}"
    );
    assert_eq!(xml.matches(" Address=").count(), 1, "{xml}");

    sp.accept_unsolicited_sso(
        &idp_descriptor,
        Inbound::post(response.post_form()?.fields().to_vec()),
        post_validation(&mut Default::default()),
    )?;
    Ok(())
}

#[test]
fn idp_preserves_uppercase_scopes_in_metadata_and_identifiers(
) -> Result<(), Box<dyn std::error::Error>> {
    use saml_rs::{Attribute, Attributes, MetadataScope, PairwiseId, SubjectId};

    let config = IdpConfig::builder(
        EntityId::try_new(IDP_ENTITY_ID)?,
        SsoEndpoint::post(IDP_SSO_POST)?,
    )
    .credentials(signing_credentials())
    .allow_uppercase_scopes()
    .scopes([MetadataScope {
        value: "UGent.be".into(),
        regexp: false,
    }])
    .build()?;
    let idp = IdentityProvider::new(config);
    assert!(idp
        .metadata_xml()
        .contains(r#"<shibmd:Scope regexp="false">UGent.be</shibmd:Scope>"#));
    let sp = sp_with(SpValidationPolicy::default())?;
    let (peer, _) = descriptors(&sp, &idp)?;
    let issue = |subject: &str| {
        let attributes = Attributes::new([
            Attribute::from(SubjectId::try_new(subject)?),
            Attribute::from(PairwiseId::try_new("XYZ@UGent.be")?),
        ]);
        idp.initiate_sso(
            &peer,
            SsoAssertion::new(principal(), SystemTime::now()).attributes(attributes),
            RespondSso::post(),
        )
    };
    let xml = response_xml(&issue("alice@UGent.be")?)?;
    assert!(xml.contains(">alice@UGent.be<"));
    assert!(xml.contains(">XYZ@UGent.be<"));
    assert!(matches!(
        issue("Alice@UGent.be"),
        Err(SamlError::Invalid(_))
    ));
    Ok(())
}

#[test]
fn simple_sign_rejects_characters_forbidden_in_assertions() -> Result<(), Box<dyn std::error::Error>>
{
    use saml_rs::{Attribute, AttributeValue, Attributes};

    let sp = ServiceProvider::new(
        SpConfig::builder(
            EntityId::try_new(SP_ENTITY_ID)?,
            AcsEndpoint::simple_sign(SP_ACS)?,
        )
        .build()?,
    );
    let idp = idp_with(IdpValidationPolicy::default(), false)?;
    let (sp_descriptor, _) = descriptors(&sp, &idp)?;
    let issue = |name_id, attributes| {
        idp.initiate_sso(
            &sp_descriptor,
            SsoAssertion::new(name_id, SystemTime::now()).attributes(attributes),
            RespondSso::simple_sign(),
        )
    };
    issue(
        principal(),
        Attributes::new([Attribute::text("role", ["A&B\t🦀"])]),
    )?;

    for name_id in [
        NameId::new("alice\u{1}"),
        principal().with_name_qualifier("idp\u{fffe}"),
        principal().with_sp_name_qualifier("sp\0"),
        principal().with_sp_provided_id("alice\u{b}"),
    ] {
        let result = issue(name_id.clone(), Attributes::default());
        assert!(matches!(result, Err(SamlError::Invalid(_))), "{name_id:?}");
    }
    for attribute in [
        Attribute::text("role\u{1}", ["admin"]),
        Attribute::text("role", ["admin"]).with_friendly_name("Role\0"),
        Attribute::text("role", ["admin", "staff\u{fffe}"]),
        Attribute::new("owner", [AttributeValue::NameId(NameId::new("bob\0"))]),
    ] {
        let result = issue(principal(), Attributes::new([attribute.clone()]));
        assert!(
            matches!(result, Err(SamlError::Invalid(_))),
            "{attribute:?}"
        );
    }
    Ok(())
}
