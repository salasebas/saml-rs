use super::{encryption_methods, method, peers, rsa, signed_with, DSIG, XENC11};
use base64::{engine::general_purpose::STANDARD, Engine};
use saml_rs::{
    AlgorithmPolicy, FormField, InMemoryReplayCache, Inbound, ReplayPolicy, SamlValidationContext,
    XmlPolicy,
};
use std::time::{Duration, UNIX_EPOCH};

#[test]
fn encrypted_post_preserves_both_affiliations() -> Result<(), Box<dyn std::error::Error>> {
    let xml = include_str!("../fixtures/interop/crewjam-0.6.3/response.xml");
    assert_eq!(
        encryption_methods(xml)?,
        [
            method("http://www.w3.org/2009/xmlenc11#aes256-gcm", &[]),
            method(
                "http://www.w3.org/2009/xmlenc11#rsa-oaep",
                &[
                    (
                        DSIG,
                        "DigestMethod",
                        "http://www.w3.org/2001/04/xmlenc#sha256"
                    ),
                    (XENC11, "MGF", "http://www.w3.org/2009/xmlenc11#mgf1sha256"),
                ],
            ),
        ]
    );
    let peers = peers(
        rsa(AlgorithmPolicy::default()),
        signed_with(
            AlgorithmPolicy::default(),
            include_str!("../fixtures/key/idp/provider_matrix_privkey.pkcs8.pem"),
            include_str!("../fixtures/key/idp/cert.cer"),
        ),
        XmlPolicy::default(),
    )?;
    let now = UNIX_EPOCH + Duration::from_secs(1_797_465_880);
    let mut cache = InMemoryReplayCache::with_clock(move || now);
    let session = peers.sp.accept_unsolicited_sso(
        &peers.idp_descriptor,
        Inbound::post(vec![FormField::new("SAMLResponse", STANDARD.encode(xml))]),
        SamlValidationContext::new(now, ReplayPolicy::RequireCache(&mut cache)),
    )?;
    assert_eq!(
        session.name_id().ok_or("missing NameID")?.value(),
        "alice-42"
    );
    assert_eq!(
        session
            .attributes()
            .by_name("urn:oid:1.3.6.1.4.1.5923.1.1.1.1")
            .next()
            .ok_or("missing eduPersonAffiliation")?
            .text_values()?,
        ["member", "staff"]
    );
    Ok(())
}
