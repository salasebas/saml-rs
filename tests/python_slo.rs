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
#[ignore = "requires uv and python3-saml"]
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
        .args(["run", "--python", "3.14", "tests/python_slo/peer.py"])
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
