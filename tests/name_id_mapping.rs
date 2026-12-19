#![cfg(any(feature = "crypto-rustcrypto", feature = "crypto-aws-lc"))]

use base64::{engine::general_purpose::STANDARD, Engine};
use saml_rs::{
    EndpointUrl, EntityId, IdentityProvider, IdpDescriptor, MetadataTrustPolicy, ReplayPolicy,
    SamlError, SamlValidationContext, ServiceProvider, SoapChannel, SpDescriptor, Status,
    SubordinateStatusCode,
};
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::time::SystemTime;

const SHOP: &str = "https://shop.example.org";
const IDP: &str = "https://idp.example.org";
const CARRIER: &str = "https://carrier.example.org";

#[test]
#[ignore = "requires Python, OpenSSL, xmlsec1 and the SAML schemas"]
fn persistent_handoff_over_mutual_tls() -> Result<(), Box<dyn std::error::Error>> {
    let mut transport = Command::new("python3")
        .arg("interop/name_id_mapping.py")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut input = transport.stdin.take().ok_or("missing stdin")?;
    let mut lines = BufReader::new(transport.stdout.take().ok_or("missing stdout")?).lines();
    let mut receive = || -> Result<String, Box<dyn std::error::Error>> {
        Ok(String::from_utf8(
            STANDARD.decode(lines.next().ok_or("transport closed")??)?,
        )?)
    };
    let endpoint = EndpointUrl::try_new(receive()?)?;
    let target = SpDescriptor::from_metadata_xml(
        EntityId::try_new(CARRIER)?,
        &receive()?,
        MetadataTrustPolicy::Unverified,
    )?;
    let shop = ServiceProvider::builder(SHOP)
        .acs_post("https://shop.example.org/acs")
        .build()?;
    let requester = SpDescriptor::from_metadata_xml(
        EntityId::try_new(SHOP)?,
        shop.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    let idp = IdentityProvider::builder(IDP)
        .sso_post("https://idp.example.org/sso")
        .name_id_mapping_service(endpoint.clone())
        .build()?;
    let descriptor = IdpDescriptor::from_metadata_xml(
        EntityId::try_new(IDP)?,
        idp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    let channel = SoapChannel::mutually_authenticated_confidential();
    for source in ["shop-alice", "shop-bob"] {
        let pending = shop
            .identity_provider(&descriptor)
            .start_name_id_mapping(source, target.entity_id())?;
        assert_eq!(pending.request().endpoint(), &endpoint);
        writeln!(input, "{}", STANDARD.encode(pending.request().envelope()))?;
        let request = receive()?;
        let mut requested_source = None;
        let reply = idp.service_provider(&requester).answer_name_id_mapping(
            &target,
            &request,
            channel,
            SamlValidationContext::new(SystemTime::now(), ReplayPolicy::NoCache)
                .with_recipient_endpoint(endpoint.clone()),
            |mapping| {
                requested_source = Some(mapping.source_id.to_owned());
                (mapping.requester.as_str() == SHOP
                    && mapping.source_id == "shop-alice"
                    && mapping.target.as_str() == CARRIER)
                    .then(|| "carrier-alice".to_owned())
            },
        )?;
        assert_eq!(requested_source.as_deref(), Some(source));
        writeln!(input, "{}", STANDARD.encode(reply.envelope()))?;
        let response = receive()?;
        assert!(!response.contains("carrier-alice"));
        let result = pending.finish(&response, channel);
        if source == "shop-alice" {
            writeln!(input, "{}", STANDARD.encode(result?))?;
        } else {
            assert!(
                matches!(result, Err(SamlError::StatusNotSuccess { status, .. }) if status == Status::responder().with_subordinate(SubordinateStatusCode::invalid_name_id_policy()))
            );
            assert!(!response.contains(source));
            assert!(!roxmltree::Document::parse(&response)?
                .descendants()
                .any(|n| matches!(n.tag_name().name(), "NameID" | "EncryptedID")));
        }
    }
    drop(input);
    assert!(transport.wait()?.success());
    Ok(())
}
