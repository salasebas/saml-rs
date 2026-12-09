use saml_rs::{ArtifactRelease, EndpointUrl, IssuedArtifacts, SoapBodyElement, SoapFaultCode};

use super::*;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const TRAILER: &str = r#"<ext:Trace xmlns:ext="urn:example:trace">note</ext:Trace>"#;

fn envelope(children: &str) -> String {
    format!(
        r#"<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">{children}</soap:Envelope>"#
    )
}

fn body() -> String {
    format!(
        r#"<soap:Body><samlp:ArtifactResolve xmlns:samlp="{PROTOCOL}" ID="_in_body"/></soap:Body>"#
    )
}

fn with_trailer(envelope: &str) -> String {
    envelope.replacen("</soap:Body>", &format!("</soap:Body>{TRAILER}"), 1)
}

#[test]
fn an_artifact_resolves_when_each_envelope_carries_a_trailer() -> TestResult {
    let parties = parties()?;
    let mut issued = IssuedArtifacts::expire_after(ARTIFACT_LIFETIME);
    let artifact = issue(&parties, &web_sso_response(), &mut issued)?;
    let resolution = parties.sp.resolve_artifact(
        &parties.idp_metadata,
        &artifact,
        confidential(),
        without_replay_cache(),
    )?;
    let request = with_trailer(resolution.request().envelope());
    assert!(request.contains(TRAILER));
    let answered = parties.idp.answer_artifact_resolve(
        &parties.sp_metadata,
        &request,
        &EndpointUrl::try_new(RESOLUTION_URL)?,
        &mut issued,
        confidential(),
    )?;
    assert_eq!(answered.release(), ArtifactRelease::Returned);
    let response = with_trailer(answered.response().envelope());
    assert!(response.contains(TRAILER));
    let resolved = resolution.finish(&response)?;
    assert!(resolved.xml().contains(WEB_SSO_MARKER));
    Ok(())
}

#[test]
fn elements_in_another_namespace_after_the_body_are_ignored() -> TestResult {
    let body = body();
    let without_trailers = SoapBodyElement::from_envelope(&envelope(&body))?;
    assert_eq!(without_trailers.local_name(), "ArtifactResolve");
    for trailers in [
        TRAILER.to_string(),
        format!(r#"{TRAILER}<Note xmlns="urn:example:note"><Trace>note</Trace></Note>"#),
        format!(
            r#"<other:Body xmlns:other="urn:example:other"><samlp:LogoutRequest xmlns:samlp="{PROTOCOL}" ID="_in_trailer"/></other:Body>"#
        ),
        r#"<ext:Trace xmlns:ext="urn:example:trace" soap:mustUnderstand="1"/>"#.to_string(),
    ] {
        let read = SoapBodyElement::from_envelope(&envelope(&format!("{body}{trailers}")))?;
        assert_eq!(read, without_trailers, "{trailers}");
    }
    Ok(())
}

#[test]
fn an_element_that_soap_does_not_allow_around_the_body_is_refused() {
    let body = body();
    for (case, children, expected) in [
        (
            "an unqualified element after the Body",
            format!("{body}<Trace>note</Trace>"),
            "an element after the SOAP Body must be namespace-qualified",
        ),
        (
            "a SOAP 1.1 element after the Body",
            format!("{body}<soap:Trace/>"),
            "SOAP envelope contains a SOAP 1.1 element other than Header or Body",
        ),
        (
            "an element in another namespace before the Body",
            format!("{TRAILER}{body}"),
            "SOAP Header and Body must use the SOAP 1.1 namespace",
        ),
        (
            "an element in another namespace between the Header and the Body",
            format!("<soap:Header/>{TRAILER}{body}"),
            "SOAP Header and Body must use the SOAP 1.1 namespace",
        ),
    ] {
        let refused = SoapBodyElement::from_envelope(&envelope(&children));
        assert!(
            matches!(
                &refused,
                Err(SamlError::SoapEnvelope {
                    fault: SoapFaultCode::Client,
                    source,
                    ..
                }) if matches!(
                    source.downcast_ref::<SamlError>(),
                    Some(SamlError::Xml { message, .. }) if message == expected
                )
            ),
            "{case}: {refused:?}"
        );
    }
    for (case, children) in [
        ("a second Body", format!("{body}{body}")),
        (
            "a second Body after a trailer",
            format!("{body}{TRAILER}{body}"),
        ),
    ] {
        let refused = SoapBodyElement::from_envelope(&envelope(&children));
        assert!(
            matches!(
                &refused,
                Err(SamlError::SoapEnvelope {
                    fault: SoapFaultCode::Client,
                    source,
                    ..
                }) if matches!(
                    source.downcast_ref::<SamlError>(),
                    Some(SamlError::ProtocolProfile(message))
                        if message == "SOAP envelope must contain an optional Header followed by one Body"
                )
            ),
            "{case}: {refused:?}"
        );
    }
}
