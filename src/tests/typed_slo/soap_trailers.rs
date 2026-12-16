use super::{descriptors, facades, mutual_tls, subject, validation};
use saml_rs::{Inbound, RespondSlo, StartSlo, Status};

const TRAILER: &str = r#"<ext:Trace xmlns:ext="urn:example:trace">note</ext:Trace>"#;

fn with_trailer(envelope: &str) -> String {
    envelope.replacen("</soap:Body>", &format!("</soap:Body>{TRAILER}"), 1)
}

#[test]
fn soap_slo_completes_when_each_envelope_carries_a_trailer(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let started = sp.start_slo(&idp_descriptor, &subject()?, StartSlo::soap())?;
    let request = with_trailer(started.outbound.soap_request()?.envelope());
    assert!(request.contains(TRAILER));

    let received = idp.receive_slo(
        &sp_descriptor,
        Inbound::soap(request, mutual_tls()),
        validation(),
    )?;
    let response = idp.respond_slo(
        &sp_descriptor,
        &received,
        &Status::success(),
        RespondSlo::soap(),
    )?;
    let response = with_trailer(response.soap_response()?.envelope());
    assert!(response.contains(TRAILER));
    sp.finish_slo(
        &idp_descriptor,
        &started.pending,
        Inbound::soap(response, mutual_tls()),
        validation(),
    )?;
    Ok(())
}
