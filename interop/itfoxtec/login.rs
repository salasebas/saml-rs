#[test]
fn itfoxtec_artifact_login() -> Result<(), Box<dyn std::error::Error>> {
    let parties = parties()?;
    let (pending, request) = requested(&parties, None)?;
    let mut issued = IssuedArtifacts::expire_after(ARTIFACT_LIFETIME);
    let response = parties.idp.respond_sso_artifact(
        &parties.sp_metadata,
        &request,
        SsoAssertion::new(principal(), SystemTime::now()),
        RespondSso::artifact(ArtifactDelivery::redirect(0)),
        &mut issued,
    )?;
    let delivered = delivered_by(&response)?;
    let resolution = parties.sp.resolve_artifact_with_signed_request(
        &parties.idp_metadata,
        delivered.artifact(),
        soap_signatures::server_only_tls(),
        validation(),
    )?;
    let request = roxmltree::Document::parse(resolution.request().envelope())?;
    let resolve_id = request
        .descendants()
        .find(|node| node.has_tag_name("ArtifactResolve"))
        .and_then(|node| node.attribute("ID"))
        .ok_or("missing ArtifactResolve ID")?;
    for variant in ["plain", "header"] {
        let output = std::process::Command::new("docker")
            .args(["run", "--rm", "--network=none", "-v"])
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/key/sp:/keys:ro"
            ))
            .args([
                "saml-itfoxtec:4.23.1",
                pending.request_id().as_str(),
                resolve_id,
                variant,
            ])
            .stderr(std::process::Stdio::inherit())
            .output()?;
        assert!(output.status.success());
        let envelope = std::str::from_utf8(&output.stdout)?;
        let document = roxmltree::Document::parse(envelope)?;
        let header = document.root_element().children().find(|node| {
            node.has_tag_name(("http://schemas.xmlsoap.org/soap/envelope/", "Header"))
        });
        assert_eq!(header.is_some(), variant == "header");
        let resolved = resolution.finish(envelope)?;
        let session = parties.sp.finish_sso(
            &parties.idp_metadata,
            &pending,
            Inbound::artifact(delivered.clone(), resolved),
            validation(),
        )?;
        let name_id = session.name_id().ok_or("missing NameID")?.value();
        assert_eq!(name_id, USER);
        println!("{variant} {name_id}");
    }
    Ok(())
}
