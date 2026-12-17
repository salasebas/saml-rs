use super::*;

fn with_last_bearer_deadline(
    xml: &str,
    deadline: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let assertion = xml.rfind("<saml:Assertion").ok_or("missing assertion")?;
    let data = xml[assertion..]
        .find("<saml:SubjectConfirmationData NotOnOrAfter=\"")
        .ok_or("missing bearer confirmation data")?
        + assertion
        + "<saml:SubjectConfirmationData NotOnOrAfter=\"".len();
    let end = xml[data..].find('"').ok_or("unterminated NotOnOrAfter")? + data;
    let mut updated = xml.to_string();
    updated.replace_range(data..end, deadline);
    Ok(updated)
}

#[test]
fn a_live_sibling_assertion_keeps_its_later_replay_deadline(
) -> Result<(), Box<dyn std::error::Error>> {
    use crate::entity::format_saml_utc_date_time;
    use saml_rs::ClockSkew;
    use time::{format_description::well_known::Rfc3339, OffsetDateTime};

    let exchange = exchange_for(SpValidationPolicy::default(), false)?;
    let xml = response_xml(&exchange.response_fields)?;
    let (_, issued) = xml
        .split_once(" IssueInstant=\"")
        .ok_or("missing IssueInstant")?;
    let (issued, _) = issued.split_once('"').ok_or("unterminated IssueInstant")?;
    let now = OffsetDateTime::parse(issued, &Rfc3339)?.replace_nanosecond(0)?
        + time::Duration::seconds(1);
    let selected = now + time::Duration::minutes(1);
    let sibling = now + time::Duration::minutes(2);
    let xml = with_last_bearer_deadline(&xml, &format_saml_utc_date_time(selected))?;
    let xml = duplicate_assertion(&xml, "_second_assertion")?;
    let xml = resigned(&with_last_bearer_deadline(
        &xml,
        &format_saml_utc_date_time(sibling),
    )?)?;
    let mut cache = RecordingReplayCache::default();
    let session = accept_with(
        &exchange,
        &xml,
        SamlValidationContext::new(now.into(), ReplayPolicy::RequireCache(&mut cache))
            .with_clock_skew(ClockSkew::strict()),
    )?;

    let selected_key = ReplayKey::Assertion(session.assertion_id().clone()).cache_key();
    assert!(!format!("{session:?}").contains("_second_assertion"));
    assert_eq!(
        cache.seen.get(&selected_key),
        Some(&SystemTime::from(selected))
    );
    assert_eq!(
        cache.seen.get("assertion_id:_second_assertion"),
        Some(&SystemTime::from(sibling))
    );
    Ok(())
}

#[test]
fn an_expired_sibling_assertion_is_discarded_and_kept_until_the_session_replay_deadline(
) -> Result<(), Box<dyn std::error::Error>> {
    let exchange = exchange_for(SpValidationPolicy::default(), false)?;
    let xml = resigned(&with_last_bearer_deadline(
        &duplicate_assertion(
            &response_xml(&exchange.response_fields)?,
            "_second_assertion",
        )?,
        "2000-01-01T00:00:00Z",
    )?)?;
    let mut cache = RecordingReplayCache::default();

    let session = accept_with(
        &exchange,
        &xml,
        SamlValidationContext::new(SystemTime::now(), ReplayPolicy::RequireCache(&mut cache)),
    )?;

    assert_ne!(session.assertion_id().as_str(), "_second_assertion");
    let session_deadline = cache
        .seen
        .get(&format!("assertion_id:{}", session.assertion_id().as_str()))
        .ok_or("the session assertion was not stored")?;
    assert_eq!(
        cache.seen.get("assertion_id:_second_assertion"),
        Some(session_deadline)
    );
    Ok(())
}

#[test]
fn an_unknown_condition_fails_only_the_session_it_supplies(
) -> Result<(), Box<dyn std::error::Error>> {
    let exchange = exchange_for(SpValidationPolicy::default(), false)?;
    let in_sibling = replace_in_last_assertion(
        &duplicate_assertion(
            &response_xml(&exchange.response_fields)?,
            "_second_assertion",
        )?,
        "</saml:AudienceRestriction>",
        "</saml:AudienceRestriction><saml:Condition/>",
    )?;

    let session = accept(&exchange, &resigned(&in_sibling)?)?;
    assert_ne!(session.assertion_id().as_str(), "_second_assertion");

    expect_unrecognized(accept(
        &exchange,
        &resigned(&move_last_assertion_first(&in_sibling)?)?,
    ))
}

#[test]
fn an_unsolicited_assertion_is_confirmed_by_a_bearer_confirmation_without_in_response_to(
) -> Result<(), Box<dyn std::error::Error>> {
    let exchange = exchange_for(SpValidationPolicy::default(), true)?;
    let xml = response_xml(&exchange.response_fields)?;
    let at = xml
        .find("<saml:SubjectConfirmation ")
        .ok_or("missing bearer confirmation")?;
    let mut altered = xml.clone();
    altered.insert_str(
        at,
        &format!(
            "<saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\"><saml:SubjectConfirmationData NotOnOrAfter=\"2099-01-01T00:00:00Z\" Recipient=\"{SP_ACS_POST}\" InResponseTo=\"_another_request\"/></saml:SubjectConfirmation>"
        ),
    );

    let session = accept(&exchange, &resigned(&altered)?)?;

    assert_eq!(session.in_response_to(), None);
    assert_eq!(
        session.name_id().ok_or("missing NameID")?.value(),
        "alice@example.com"
    );
    Ok(())
}

#[test]
fn assertions_that_share_an_id_are_rejected_without_an_embedded_signature(
) -> Result<(), Box<dyn std::error::Error>> {
    let exchange = exchange_simple_sign(SpValidationPolicy::default())?;
    let xml = strip_embedded_signatures(&response_xml(&exchange.response_fields)?)?;
    let id = assertion_ids(&xml)?
        .into_iter()
        .next()
        .ok_or("missing assertion ID")?;
    let holder_of_key_first = move_last_assertion_first(&replace_in_last_assertion(
        &duplicate_assertion(&xml, &format!(" {id}"))?,
        "urn:oasis:names:tc:SAML:2.0:cm:bearer",
        "urn:oasis:names:tc:SAML:2.0:cm:holder-of-key",
    )?)?;

    expect_error(
        accept_simple_sign(&exchange, &holder_of_key_first),
        |error| matches!(error, SamlError::PotentialWrappingAttack),
    )
}

#[test]
fn assertions_with_distinct_ids_are_accepted_when_each_declares_a_prefix_named_id(
) -> Result<(), Box<dyn std::error::Error>> {
    let exchange = exchange_simple_sign(SpValidationPolicy::default())?;
    let original = strip_embedded_signatures(&response_xml(&exchange.response_fields)?)?;
    let xml = duplicate_assertion(&original, "_second_assertion")?.replace(
        "<saml:Assertion ",
        "<saml:Assertion xmlns:ID=\"urn:example:shared\" ",
    );
    assert_eq!(xml.matches("xmlns:ID=").count(), 2);

    let mut cache = RecordingReplayCache::default();
    let session = exchange.sp.accept_unsolicited_sso(
        &exchange.idp_descriptor,
        Inbound::simple_sign(simple_sign_fields(&exchange.response_fields, &xml)?),
        SamlValidationContext::new(SystemTime::now(), ReplayPolicy::RequireCache(&mut cache)),
    )?;

    let first_id = assertion_ids(&original)?
        .into_iter()
        .next()
        .ok_or("missing assertion ID")?;
    assert_eq!(session.assertion_id().as_str(), first_id);
    let mut stored: Vec<&str> = cache
        .seen
        .keys()
        .filter_map(|key| key.strip_prefix("assertion_id:"))
        .collect();
    stored.sort_unstable();
    let mut expected = vec![first_id.as_str(), "_second_assertion"];
    expected.sort_unstable();
    assert_eq!(stored, expected);
    Ok(())
}

#[test]
fn a_bearer_confirmation_is_found_when_it_declares_a_prefix_named_method(
) -> Result<(), Box<dyn std::error::Error>> {
    let exchange = exchange_simple_sign(SpValidationPolicy::default())?;
    let xml = strip_embedded_signatures(&response_xml(&exchange.response_fields)?)?;
    let declared = xml.replacen(
        "<saml:SubjectConfirmation Method=",
        "<saml:SubjectConfirmation xmlns:Method=\"urn:example:prefix\" Method=",
        1,
    );
    assert_ne!(declared, xml);

    let session = accept_simple_sign(&exchange, &declared)?;

    assert_eq!(
        session.name_id().ok_or("missing NameID")?.value(),
        "alice@example.com"
    );
    Ok(())
}

const SECOND_SUBJECT: &str = r#"</saml:Subject><saml:Subject><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:holder-of-key"/></saml:Subject>"#;

fn second_issuer() -> String {
    format!("</saml:Issuer><saml:Issuer>{IDP_ENTITY_ID}</saml:Issuer>")
}

#[test]
fn the_selected_assertion_has_one_issuer_and_at_most_one_subject(
) -> Result<(), Box<dyn std::error::Error>> {
    let exchange = exchange_for(SpValidationPolicy::default(), false)?;
    let xml = response_xml(&exchange.response_fields)?;

    let two_subjects = replace_in_last_assertion(&xml, "</saml:Subject>", SECOND_SUBJECT)?;
    expect_error(accept(&exchange, &resigned(&two_subjects)?), |error| {
        matches!(error, SamlError::Invalid(_))
    })
    .map_err(|error| format!("second Subject: {error}"))?;

    let two_issuers = replace_in_last_assertion(&xml, "</saml:Issuer>", &second_issuer())?;
    expect_error(accept(&exchange, &resigned(&two_issuers)?), |error| {
        matches!(error, SamlError::ProtocolProfile(message) if message == "Assertion allows at most one Issuer")
    })
    .map_err(|error| format!("second Issuer: {error}"))?;
    Ok(())
}

#[test]
fn another_assertion_may_repeat_its_issuer_or_subject() -> Result<(), Box<dyn std::error::Error>> {
    let exchange = exchange_for(SpValidationPolicy::default(), false)?;
    let pair = duplicate_assertion(
        &response_xml(&exchange.response_fields)?,
        "_second_assertion",
    )?;
    let other_issuer = format!("</saml:Issuer><saml:Issuer>{OTHER_AUDIENCE}</saml:Issuer>");
    for edited in [
        replace_in_last_assertion(&pair, "</saml:Issuer>", &other_issuer)?,
        replace_in_last_assertion(&pair, "</saml:Subject>", SECOND_SUBJECT)?,
    ] {
        let session = accept(&exchange, &resigned(&edited)?)?;
        assert_ne!(session.assertion_id().as_str(), "_second_assertion");
    }
    Ok(())
}

#[test]
fn opensaml_bearer_assertions_supply_only_the_first_session(
) -> Result<(), Box<dyn std::error::Error>> {
    use time::{format_description::well_known::Rfc3339, OffsetDateTime};

    let issued = include_str!("../../../tests/fixtures/interop/spring-security-7.2.0/issued.txt");
    let now = SystemTime::from(OffsetDateTime::parse(issued.trim(), &Rfc3339)?);
    let exchange = exchange_for(SpValidationPolicy::default(), true)?;
    for (xml, role, index) in [
        (
            include_str!("../../../tests/fixtures/interop/spring-security-7.2.0/reader-first.xml"),
            "reader",
            "session-reader",
        ),
        (
            include_str!("../../../tests/fixtures/interop/spring-security-7.2.0/editor-first.xml"),
            "editor",
            "session-editor",
        ),
    ] {
        let mut cache = saml_rs::InMemoryReplayCache::with_clock(move || now);
        let session = accept_with(
            &exchange,
            xml,
            SamlValidationContext::new(now, ReplayPolicy::RequireCache(&mut cache)),
        )?;
        let [attribute] = session.attributes().as_slice() else {
            return Err("expected only the selected assertion's role".into());
        };
        assert_eq!(attribute.name(), "role");
        assert_eq!(attribute.text_values()?, [role]);
        let [statement] = session.authn_statements() else {
            return Err("expected one authentication statement".into());
        };
        assert_eq!(
            statement
                .session_index()
                .ok_or("missing session index")?
                .as_str(),
            index
        );
    }
    Ok(())
}
