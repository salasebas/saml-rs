#![cfg(crypto)]

use saml_rs::constants::signature_algorithm::RSA_SHA256;
use saml_rs::{
    AcsEndpoint, AssertionSignaturePolicy, AuthnRequestValidationPolicy, CertificatePem,
    Credentials, EntityId, FormField, IdentityProvider, IdpConfig, IdpDescriptor,
    IdpValidationPolicy, InMemoryReplayCache, MessageAuthentication, MetadataTrustPolicy, NameId,
    PrivateKeyPem, RelayState, ServiceProvider, SpConfig, SpDescriptor, SpValidationPolicy,
    SsoAssertion, SsoEndpoint, SsoResponseBinding, VerifiedXmlSignatureCoverage,
};
use std::io::Write;
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime};
use url::form_urlencoded;

const STATE: &str = "é +%2F&x=y";
type Error = Box<dyn std::error::Error>;

fn crewjam(
    operation: &str,
    metadata: &str,
    id: &str,
    fields: &[FormField],
) -> Result<String, Error> {
    let input = form_urlencoded::Serializer::new(String::new())
        .extend_pairs([("metadata", metadata), ("id", id), ("state", STATE)])
        .extend_pairs(fields.iter().map(|f| (f.name(), f.value())))
        .finish();
    let mut child = Command::new("go")
        .current_dir("interop/crewjam")
        .args(["run", "-mod=readonly", ".", operation])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    child
        .stdin
        .take()
        .ok_or("missing stdin")?
        .write_all(input.as_bytes())?;
    let output = child.wait_with_output()?;
    assert!(output.status.success(), "crewjam {operation} failed");
    Ok(String::from_utf8(output.stdout)?)
}

fn decode(body: &str) -> Vec<FormField> {
    form_urlencoded::parse(body.as_bytes())
        .map(|(k, v)| FormField::new(k, v))
        .collect()
}

#[test]
#[ignore = "requires Go and interop/crewjam from a checkout"]
fn simple_sign_login_with_each_peer_as_sp() -> Result<(), Error> {
    let sp_id = EntityId::try_new("https://sp.example.org/metadata")?;
    let idp_id = EntityId::try_new("https://idp.example.org/metadata")?;
    let mut validation = SpValidationPolicy::default();
    validation.assertion_signatures = AssertionSignaturePolicy::RequireSigned;
    let sp = ServiceProvider::new(
        SpConfig::builder(
            sp_id.clone(),
            AcsEndpoint::simple_sign("https://sp.example.org/acs")?,
        )
        .validation(validation)
        .credentials(Credentials::signing(
            CertificatePem::new(include_str!(
                "fixtures/key/sp/cert.unencrypted.pkcs8.reissued.cer"
            )),
            PrivateKeyPem::new(include_str!(
                "fixtures/key/sp/privkey.unencrypted.pkcs8.pem"
            )),
        ))
        .build()?,
    );
    let mut validation = IdpValidationPolicy::default();
    validation.authn_request_signatures = AuthnRequestValidationPolicy::RequireSigned;
    let idp = IdentityProvider::new(
        IdpConfig::builder(
            idp_id.clone(),
            SsoEndpoint::simple_sign("https://idp.example.org/sso")?,
        )
        .validation(validation)
        .credentials(Credentials::signing(
            CertificatePem::new(include_str!("fixtures/key/idp/cert.cer")),
            PrivateKeyPem::new(include_str!(
                "fixtures/key/idp/provider_matrix_privkey.pkcs8.pem"
            )),
        ))
        .build()?,
    );
    let sp_desc =
        SpDescriptor::from_metadata_xml(sp_id, sp.metadata_xml(), MetadataTrustPolicy::Unverified)?;
    let idp_desc = IdpDescriptor::from_metadata_xml(
        idp_id,
        idp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    let state = RelayState::try_new(STATE)?;
    let provider = sp.identity_provider(&idp_desc);
    let started = provider
        .login()
        .relay_state(state.clone())
        .response_binding(SsoResponseBinding::SimpleSign)
        .simple_sign()?;
    let response = crewjam(
        "answer",
        sp.metadata_xml(),
        started.pending.request_id().as_str(),
        started.outbound.post_form()?.fields(),
    )?;
    let session = provider
        .finish_login(&started.pending)
        .simple_sign(decode(&response), &mut InMemoryReplayCache::new())?;
    assert_eq!(session.in_response_to(), Some(started.pending.request_id()));
    assert_eq!(session.relay_state(), Some(&state));
    assert_eq!(session.name_id().ok_or("missing NameID")?.value(), "alice");
    assert_eq!(session.binding_signature_algorithm_uri(), Some(RSA_SHA256));
    for coverage in [
        VerifiedXmlSignatureCoverage::ResponseRoot,
        VerifiedXmlSignatureCoverage::ConsumedAssertion,
    ] {
        assert!(session
            .verified_xml_signatures()
            .iter()
            .any(|s| s.coverage() == coverage));
    }

    let start = crewjam("start", idp.metadata_xml(), "", &[])?;
    let (id, body) = start.split_once('\n').ok_or("missing request")?;
    let fields = decode(body);
    assert!(fields
        .iter()
        .any(|f| f.name() == "Signature" && !f.value().is_empty()));
    let app = idp.service_provider(&sp_desc);
    let request = app
        .receive_login(Duration::from_secs(120))
        .simple_sign(fields, &mut InMemoryReplayCache::new())?;
    assert_eq!(
        request.authentication(),
        MessageAuthentication::Authenticated
    );
    assert_eq!(request.relay_state(), Some(&state));
    assert_eq!(request.message().id().as_str(), id);
    let reply = app
        .respond_login(
            &request,
            SsoAssertion::new(
                NameId::new("alice").with_format(saml_rs::NameIdFormat::Transient),
                SystemTime::now(),
            ),
        )
        .simple_sign()?;
    crewjam(
        "finish",
        idp.metadata_xml(),
        id,
        reply.post_form()?.fields(),
    )?;
    Ok(())
}
