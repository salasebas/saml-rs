use super::*;

fn exchange(
    first: Option<&str>,
    second: &str,
    policy: AlgorithmPolicy,
) -> Result<Exchange, Box<dyn std::error::Error>> {
    let mut peers = peers(
        rsa(AlgorithmPolicy::default()),
        rsa(policy),
        encrypted_assertions(),
    )?;
    let other = include_str!("../fixtures/interop/keycloak-26.8.3/sp-cert.pem")
        .lines()
        .filter(|line| !line.starts_with("---"))
        .collect::<String>();
    let xml = peers.sp.metadata_xml();
    let start = xml
        .find(r#"<KeyDescriptor use="encryption">"#)
        .ok_or("missing encryption key")?;
    let first_key = first.map_or_else(String::new, |first| format!(
        r#"<KeyDescriptor use="encryption"><ds:KeyInfo xmlns:ds="{DSIG}"><ds:X509Data><ds:X509Certificate>{other}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>{first}</KeyDescriptor>"#
    ));
    let metadata = format!(
        "{}{first_key}{}",
        &xml[..start],
        xml[start..].replacen("</KeyDescriptor>", &format!("{second}</KeyDescriptor>"), 1)
    );
    peers.sp_descriptor = SpDescriptor::from_metadata_xml(
        EntityId::try_new(SP_ENTITY_ID)?,
        &metadata,
        MetadataTrustPolicy::Unverified,
    )?;
    signed_redirect_request_then_post_response(&peers, alice())
}

const CBC: &str = r#"<EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#aes256-cbc"/>"#;
const GCM: &str = r#"<EncryptionMethod Algorithm="http://www.w3.org/2009/xmlenc11#aes256-gcm"/>"#;
const RSA15: &str = r#"<EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#rsa-1_5"/>"#;

#[test]
fn peer_methods_select_the_key_for_the_configured_cipher() -> Result<(), Box<dyn std::error::Error>>
{
    let mut policy = AlgorithmPolicy::default();
    policy.data_encryption = DataEncryptionAlgorithm::Aes256Gcm;
    exchange(None, CBC, policy.clone())?;
    policy.peer_encryption_methods = saml_rs::PeerEncryptionMethods::RequireCompatible;
    let result = exchange(Some(CBC), GCM, policy.clone())?;
    assert!(result.response_xml.contains("xmlenc11#aes256-gcm"));
    let transport = format!(
        r#"<EncryptionMethod Algorithm="{}"/>"#,
        policy.key_encryption.as_uri()
    );
    exchange(Some(RSA15), &format!("{GCM}{transport}"), policy.clone())?;
    exchange(Some(RSA15), "", policy)?;
    Ok(())
}

#[test]
fn peer_methods_cannot_be_combined_across_keys() -> Result<(), Box<dyn std::error::Error>> {
    let mut policy = AlgorithmPolicy::default();
    policy.peer_encryption_methods = saml_rs::PeerEncryptionMethods::RequireCompatible;
    let transport = policy.key_encryption.as_uri();
    let wrong_data = format!(r#"{GCM}<EncryptionMethod Algorithm="{transport}"/>"#);
    for second in [
        format!("{CBC}{RSA15}"),
        "<EncryptionMethod/>".into(),
        r#"<EncryptionMethod Algorithm="urn:unknown"/>"#.into(),
        r#"<EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#aes256-cbc"><KeySize>128</KeySize></EncryptionMethod>"#.into(),
    ] {
        let Err(error) = exchange(Some(&wrong_data), &second, policy.clone()) else {
            return Err("encrypted with incompatible declarations".into());
        };
        assert!(matches!(error.downcast_ref::<SamlError>(), Some(SamlError::Crypto { message, .. }) if message == "no peer encryption key supports the configured algorithms"), "{error}");
    }
    Ok(())
}
