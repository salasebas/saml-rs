#![cfg(crypto)]

use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::time::SystemTime;

use saml_rs::{
    constants::CertUse, CertificatePem, Credentials, EntityId, IdentityProvider, IdpConfig,
    Inbound, LogoutSubject, MetadataTrustPolicy, NameId, PrivateKeyPem, ReplayPolicy, RespondSlo,
    SamlError, SamlValidationContext, SignatureVerificationReason, SloEndpoint, SpDescriptor,
    SsoEndpoint, StartSlo, Status,
};

const NEW_CERT: &str = include_str!("fixtures/interop/simplesamlphp-2.5.2/sp-signing-cert.pem");

fn idp(credentials: Credentials) -> Result<IdentityProvider, SamlError> {
    Ok(IdentityProvider::new(
        IdpConfig::builder(
            EntityId::try_new("https://idp.example.com/metadata")?,
            SsoEndpoint::redirect("https://idp.example.com/sso")?,
        )
        .slo_endpoint(SloEndpoint::redirect("https://idp.example.com/slo")?)
        .credentials(credentials)
        .build()?,
    ))
}

fn descriptor(xml: &str) -> Result<SpDescriptor, SamlError> {
    SpDescriptor::from_metadata_xml(
        EntityId::try_new("https://sp.example.com/metadata")?,
        xml,
        MetadataTrustPolicy::Unverified,
    )
}

fn check_after_removal<T>(result: Result<T, SamlError>, new: bool) -> Result<(), SamlError> {
    if new {
        result?;
    } else {
        assert!(matches!(
            result,
            Err(SamlError::SignatureVerification {
                reason: SignatureVerificationReason::BindingSignature,
                ..
            })
        ));
    }
    Ok(())
}

#[test]
#[ignore = "requires a checkout and uv (interop/python_slo/README.md)"]
fn redirect_logout_during_signing_key_rotation() -> Result<(), Box<dyn std::error::Error>> {
    let old = idp(Credentials::signing(
        CertificatePem::new(include_str!("fixtures/key/idp/cert.cer")),
        PrivateKeyPem::new(include_str!(
            "fixtures/key/idp/provider_matrix_privkey.pkcs8.pem"
        )),
    )
    .with_additional_signing_certificate(CertificatePem::new(NEW_CERT)))?;
    let new = idp(Credentials::signing(
        CertificatePem::new(NEW_CERT),
        PrivateKeyPem::new(include_str!(
            "fixtures/interop/simplesamlphp-2.5.2/sp-signing-key.pem"
        )),
    ))?;

    let mut peer = Command::new("uv")
        .env_remove("PYTHONOPTIMIZE")
        .args(["run", "--python", "3.14", "interop/python_slo/peer.py"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut input = peer.stdin.take().ok_or("missing peer stdin")?;
    let mut output = BufReader::new(peer.stdout.take().ok_or("missing peer stdout")?).lines();
    let mut read = || {
        output
            .next()
            .ok_or_else(|| std::io::Error::other("python3-saml exited early"))?
    };
    writeln!(
        input,
        "{}",
        serde_json::json!([old.metadata_xml(), new.metadata_xml()])
    )?;
    let [both, retired]: [String; 2] = serde_json::from_str(&read()?)?;
    let both = descriptor(&both)?;
    let retired = descriptor(&retired)?;
    let certs = both.x509_certificates(CertUse::Signing);
    assert_eq!(&certs[1..], retired.x509_certificates(CertUse::Signing));
    assert_eq!(certs.len(), 2);
    assert_ne!(certs[0], certs[1]);

    let validation = || SamlValidationContext::new(SystemTime::now(), ReplayPolicy::NoCache);
    let subject = LogoutSubject::new(NameId::new("alice@example.com"));
    for (signer, is_new) in [(&old, false), (&new, true)] {
        let url: String = serde_json::from_str(&read()?)?;
        let query = url.split_once('?').ok_or("missing request query")?.1;
        let receive = |sp| signer.receive_slo(sp, Inbound::redirect(query), validation());
        let received = receive(&both)?;
        check_after_removal(receive(&retired), is_new)?;
        let response =
            signer.respond_slo(&both, &received, &Status::success(), RespondSlo::redirect())?;
        let started = signer.start_slo(&both, &subject, StartSlo::redirect())?;
        writeln!(
            input,
            "{}",
            serde_json::json!([started.outbound.redirect_url()?, response.redirect_url()?])
        )?;
        let url: String = serde_json::from_str(&read()?)?;
        let query = url.split_once('?').ok_or("missing response query")?.1;
        let finish =
            |sp| signer.finish_slo(sp, &started.pending, Inbound::redirect(query), validation());
        finish(&both)?;
        check_after_removal(finish(&retired), is_new)?;
    }
    assert!(peer.wait()?.success());
    Ok(())
}

#[test]
fn redirect_logout_verifies_the_original_percent_escapes() -> Result<(), Box<dyn std::error::Error>>
{
    use saml_rs::{AcsEndpoint, MessageAuthentication, RelayState, ServiceProvider, SpConfig};

    let sp = ServiceProvider::new(
        SpConfig::builder(
            EntityId::try_new("https://sp.example.com/metadata")?,
            AcsEndpoint::post("https://sp.example.com/acs")?,
        )
        .credentials(Credentials::signing(
            CertificatePem::new(include_str!("fixtures/key/sp/cert.unencrypted.pkcs8.cer")),
            PrivateKeyPem::new(include_str!(
                "fixtures/key/sp/privkey.unencrypted.pkcs8.pem"
            )),
        ))
        .build()?,
    );
    let signer = descriptor(sp.metadata_xml())?;
    let receiver = idp(Credentials::default())?;
    let receive = |query| {
        receiver.receive_slo(
            &signer,
            Inbound::redirect(query),
            SamlValidationContext::new(
                SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_767_225_600),
                ReplayPolicy::NoCache,
            ),
        )
    };
    let query = include_str!("fixtures/interop/python3-saml-1.16.0/lowercase.query").trim_end();
    let received = receive(query)?;
    assert_eq!(
        received.authentication(),
        MessageAuthentication::Authenticated
    );
    assert_eq!(
        received.relay_state().map(RelayState::as_str),
        Some("/home")
    );

    let changed = query.replace("RelayState=%2fhome", "RelayState=%2Fhome");
    assert!(matches!(
        receive(&changed),
        Err(SamlError::SignatureVerification {
            reason: SignatureVerificationReason::BindingSignature,
            ..
        })
    ));
    Ok(())
}

#[test]
#[ignore = "requires a checkout, uv and xmlsec1 (interop/python_slo/README.md)"]
fn signed_soap_logout_with_pysaml2() -> Result<(), Box<dyn std::error::Error>> {
    use saml_rs::{
        AlgorithmPolicy, MessageAuthentication, SessionIndex, SignatureAlgorithm, SoapChannel,
    };

    let mut algorithms = AlgorithmPolicy::default();
    algorithms.signature = SignatureAlgorithm::RsaSha512;
    let idp = IdentityProvider::new(
        IdpConfig::builder(
            EntityId::try_new("https://idp.example.com/metadata")?,
            SsoEndpoint::redirect("https://idp.example.com/sso")?,
        )
        .slo_endpoint(SloEndpoint::soap("https://idp.example.com/slo")?)
        .algorithms(algorithms)
        .credentials(Credentials::signing(
            CertificatePem::new(include_str!("fixtures/key/idp/cert.cer")),
            PrivateKeyPem::new(include_str!(
                "fixtures/key/idp/provider_matrix_privkey.pkcs8.pem"
            )),
        ))
        .build()?,
    );
    let mut peer = Command::new("uv")
        .env_remove("PYTHONOPTIMIZE")
        .args(["run", "--python", "3.14", "interop/python_slo/soap.py"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut input = peer.stdin.take().ok_or("missing peer stdin")?;
    let mut output = BufReader::new(peer.stdout.take().ok_or("missing peer stdout")?).lines();
    let mut read = || {
        output
            .next()
            .ok_or_else(|| std::io::Error::other("PySAML2 exited early"))?
    };
    writeln!(input, "{}", serde_json::json!(idp.metadata_xml()))?;
    let [metadata, request]: [String; 2] = serde_json::from_str(&read()?)?;
    let sp = descriptor(&metadata)?;
    let validation = || SamlValidationContext::new(SystemTime::now(), ReplayPolicy::NoCache);
    let received = idp.receive_slo(
        &sp,
        Inbound::soap(request, SoapChannel::unattested()),
        validation(),
    )?;
    assert_eq!(
        received.authentication(),
        MessageAuthentication::Authenticated
    );
    let session = SessionIndex::try_new("_session123")?;
    assert_eq!(
        received.message().session_indexes(),
        std::slice::from_ref(&session)
    );
    let reply = idp.respond_slo(&sp, &received, &Status::success(), RespondSlo::soap())?;

    let subject = LogoutSubject::new(NameId::new("alice@example.com")).with_session_index(session);
    let started = idp.start_slo(&sp, &subject, StartSlo::soap())?;
    writeln!(
        input,
        "{}",
        serde_json::json!([
            reply.soap_response()?.envelope(),
            started.outbound.soap_request()?.envelope()
        ])
    )?;
    let response: String = serde_json::from_str(&read()?)?;
    assert!(peer.wait()?.success());
    let completed = idp.finish_slo(
        &sp,
        &started.pending,
        Inbound::soap(response, SoapChannel::unattested()),
        validation(),
    )?;
    assert_eq!(
        completed.response().status().top_level().as_uri(),
        saml_rs::constants::status_code::SUCCESS
    );
    Ok(())
}
