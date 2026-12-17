use super::*;

#[test]
fn sustainsys_artifact_response_requires_the_metadata_issuer(
) -> Result<(), Box<dyn std::error::Error>> {
    let parties = parties()?;
    let mut issued = IssuedArtifacts::expire_after(ARTIFACT_LIFETIME);
    let (pending, xml) = unsigned_response(&parties, &mut issued)?;
    let response = sign_response(&xml)?;
    let artifact = parties
        .idp
        .issue_artifact(&parties.sp_metadata, &response, 0, &mut issued)?;
    let resolution = parties.sp.resolve_artifact(
        &parties.idp_metadata,
        &artifact,
        confidential(),
        validation(),
    )?;
    let request = roxmltree::Document::parse(resolution.request().envelope())?;
    let resolve = request
        .descendants()
        .find(|node| node.has_tag_name("ArtifactResolve"))
        .ok_or("missing ArtifactResolve")?;
    let request_id = resolve.attribute("ID").ok_or("missing ID")?;
    let envelope = include_str!("../../../tests/fixtures/interop/sustainsys-2.12.0/response.xml")
        .replace("{0}", "_outer")
        .replace("{1}", request_id)
        .replace(
            "{2}",
            resolve
                .attribute("IssueInstant")
                .ok_or("missing IssueInstant")?,
        )
        .replace("{3}", &response);
    assert!(matches!(
        resolution.finish(&envelope),
        Err(SamlError::IssuerMismatch { expected, actual: Some(actual) })
            if expected == IDP_ENTITY_ID && actual == "https://idp.example.com"
    ));

    let corrected = envelope.replacen(
        "<Issuer>https://idp.example.com</Issuer>",
        &format!("<Issuer>{IDP_ENTITY_ID}</Issuer>"),
        1,
    );
    let unrelated = corrected.replacen(request_id, "_other", 1);
    assert!(matches!(
        resolution.finish(&unrelated),
        Err(SamlError::InResponseToMismatch { expected: Some(expected), actual: Some(actual) })
            if expected == request_id && actual == "_other"
    ));

    let resolved = resolution.finish(&corrected)?;
    let delivered = DeliveredArtifact::from_form(&[FormField::new("SAMLart", artifact.as_str())])?;
    let session = parties.sp.finish_sso(
        &parties.idp_metadata,
        &pending,
        Inbound::artifact(delivered, resolved),
        validation(),
    )?;
    assert_eq!(session.issuer().as_str(), IDP_ENTITY_ID);
    assert_eq!(session.name_id().ok_or("missing NameID")?.value(), USER);
    Ok(())
}
