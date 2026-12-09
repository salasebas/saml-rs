use super::*;
use saml_rs::MessageAuthentication;

#[test]
fn a_simplesign_logout_request_without_signature_is_verified_as_http_post(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let key = read_private_key(PRIVKEY, None)?;
    for receiver_role in LOCAL_SLO_ROLES {
        let xml = logout_request_xml(
            &format!("_xml_signed_simplesign_{receiver_role:?}"),
            sender_entity_id(receiver_role),
            Some(receiver_role.endpoint(LogoutBinding::SimpleSign)),
        );
        let signed = sign_saml_xml(&xml, true, &key, CERT, RSA_SHA256, &[], None)?;
        let receive = |xml: &str| {
            let input = Inbound::simple_sign(vec![FormField::new(
                "SAMLRequest",
                STANDARD.encode(xml.as_bytes()),
            )]);
            match receiver_role {
                LocalSloRole::Idp => idp.receive_slo(&sp_descriptor, input, validation()),
                LocalSloRole::Sp => sp.receive_slo(&idp_descriptor, input, validation()),
            }
        };

        let received = receive(&signed)?;
        assert_eq!(
            received.authentication(),
            MessageAuthentication::Authenticated,
            "{receiver_role:?}"
        );
        match receive(&signed.replace("alice@example.com", "mallory@example.com")) {
            Err(SamlError::SignatureVerification { reason }) => {
                assert_eq!(
                    reason,
                    SignatureVerificationReason::ReferenceDigest,
                    "{receiver_role:?}"
                );
            }
            other => {
                return Err(format!(
                    "expected SignatureVerification at the {receiver_role:?}, got {other:?}"
                )
                .into());
            }
        }
    }
    Ok(())
}
