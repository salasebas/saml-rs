#![cfg(all(crypto, not(feature = "crypto-fips")))]

use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use saml_rs::{
    AcsEndpoint, ArtifactDelivery, ArtifactRelease, ArtifactResolutionService, ArtifactWithheld,
    CertificatePem, Credentials, DeliveredArtifact, EndpointUrl, EntityId, IdentityProvider,
    IdpConfig, IssuedArtifacts, MetadataTrustPolicy, NameId, NameIdFormat, PrivateKeyPem,
    RespondSso, ServiceProvider, SoapChannel, SpConfig, SpDescriptor, SsoAssertion, SsoEndpoint,
    SsoResponseBinding,
};

#[test]
#[ignore = "build the image in interop/shibboleth/README.md"]
fn shibboleth_resolves_the_indexed_artifact_once() -> Result<(), Box<dyn std::error::Error>> {
    let mut peer = Command::new("docker")
        .args(["run", "--rm", "--network=none", "-i", "saml-rs-shib:3.5.0"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut input = peer.stdin.take().ok_or("missing Docker stdin")?;
    let mut lines = BufReader::new(peer.stdout.take().ok_or("missing Docker stdout")?).lines();
    let mut receive = || -> Result<String, Box<dyn std::error::Error>> {
        Ok(String::from_utf8(
            STANDARD.decode(lines.next().ok_or("peer stopped")??)?,
        )?)
    };
    let endpoint = EndpointUrl::try_new("https://localhost:8443/selected")?;
    let idp = IdentityProvider::new(
        IdpConfig::builder(
            EntityId::try_new("https://localhost/idp")?,
            SsoEndpoint::redirect("https://localhost/sso")?,
        )
        .artifact_resolution_service(ArtifactResolutionService::new(
            0,
            EndpointUrl::try_new("https://localhost:8443/first")?,
        ))
        .artifact_resolution_service(ArtifactResolutionService::new(7, endpoint.clone()))
        .credentials(Credentials::signing(
            CertificatePem::new(receive()?),
            PrivateKeyPem::new(receive()?),
        ))
        .build()?,
    );
    let entity = EntityId::try_new("https://localhost/sp")?;
    let sp = ServiceProvider::new(
        SpConfig::builder(
            entity.clone(),
            AcsEndpoint::new(
                SsoResponseBinding::Artifact,
                EndpointUrl::try_new("https://localhost/Shibboleth.sso/SAML2/Artifact")?,
            ),
        )
        .build()?,
    );
    let descriptor = SpDescriptor::from_metadata_xml(
        entity,
        sp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    let mut issued = IssuedArtifacts::expire_after(Duration::from_secs(120));
    let user = NameId::new("alice@example.com").with_format(NameIdFormat::EmailAddress);
    let response = idp.initiate_sso_artifact(
        &descriptor,
        SsoAssertion::new(user, SystemTime::now()),
        RespondSso::artifact(ArtifactDelivery::post_form(7)),
        &mut issued,
    )?;
    let delivered = DeliveredArtifact::from_form(response.post_form()?.fields())?;
    writeln!(input, "{}", STANDARD.encode(idp.metadata_xml()))?;
    writeln!(input, "{}", delivered.artifact().as_str())?;
    for expected in [
        ArtifactRelease::Returned,
        ArtifactRelease::Withheld(ArtifactWithheld::NotOutstanding),
    ] {
        let answer = idp.answer_artifact_resolve(
            &descriptor,
            &receive()?,
            &endpoint,
            &mut issued,
            SoapChannel::mutually_authenticated_confidential(),
        )?;
        assert_eq!(answer.release(), expected, "{:?}", answer.error());
        writeln!(input, "{}", STANDARD.encode(answer.response().envelope()))?;
    }
    drop(input);
    assert!(peer.wait()?.success());
    Ok(())
}
