use saml_rs::{
    AcsEndpoint, CertificatePem, Credentials, EntityId, IdpDescriptor, Inbound,
    MetadataTrustPolicy, PrivateKeyPem, ReplayPolicy, RespondSlo, SamlValidationContext,
    ServiceProvider, SloEndpoint, SoapChannel, SpConfig, Status, X509Credential,
};
use std::{fs::read_to_string, io, time::SystemTime};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let key = X509Credential::new(
        CertificatePem::new(read_to_string("keys/sp-cert.pem")?),
        PrivateKeyPem::new(read_to_string("keys/sp-key.pem")?),
    );
    let sp = ServiceProvider::new(
        SpConfig::builder(
            EntityId::try_new("http://localhost:3000/saml/metadata")?,
            AcsEndpoint::post("http://localhost:3000/saml/acs")?,
        )
        .slo_endpoint(SloEndpoint::soap(
            std::env::args().nth(1).ok_or("missing SOAP URL")?,
        )?)
        .credentials(Credentials::default().with_signing_credential(key))
        .build()?,
    );
    let idp = IdpDescriptor::from_metadata_xml(
        EntityId::try_new("http://127.0.0.1:8080/realms/saml-rs")?,
        &read_to_string("keycloak/idp-metadata.xml")?,
        MetadataTrustPolicy::Unverified,
    )?;
    let received = sp.receive_slo(
        &idp,
        Inbound::soap(io::read_to_string(io::stdin())?, SoapChannel::unattested()),
        SamlValidationContext::new(SystemTime::now(), ReplayPolicy::NoCache),
    )?;
    let request = received.message();
    assert_eq!(
        request.name_id().ok_or("missing NameID")?.value(),
        "alice@example.com"
    );
    let [index] = request.session_indexes() else {
        return Err("expected one session".into());
    };
    let mut session = std::env::args().nth(2);
    assert_eq!(session.take().as_deref(), Some(index.as_str()));
    let response = sp.respond_slo(&idp, &received, &Status::success(), RespondSlo::soap())?;
    print!("{}", response.soap_response()?.envelope());
    Ok(())
}
