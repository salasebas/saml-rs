use super::*;

const OTHER_PRIVKEY: &str =
    include_str!("../../../tests/fixtures/key/idp/provider_matrix_privkey.pkcs8.pem");
const OTHER_CERT: &str = include_str!("../../../tests/fixtures/key/idp/cert.cer");

#[test]
fn signed_post_preserves_confirmation_xml_with_or_without_a_document_prolog(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = unsigned_request_facades()?;
    let (peer, target) = descriptors(&sp, &idp)?;
    let started = sp.start_sso(&target, StartSso::post())?;
    let confirmation =
        r#"<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"/>"#;
    let xml = authn_request_xml(&started.outbound)?.replacen(
        "<samlp:NameIDPolicy",
        &format!(
            "<saml:Subject><saml:NameID>alice</saml:NameID>{confirmation}</saml:Subject><samlp:NameIDPolicy"
        ),
        1,
    );
    let key = read_private_key(PRIVKEY, None)?;
    let signed = sign_saml_xml(&xml, true, &key, CERT, RSA_SHA256, &[], None)?;
    let document = format!(r#"<?xml version="1.0"?><!-- before -->{signed}<!-- after -->"#);
    for input in [&signed, &document] {
        let received = idp.receive_sso(
            &peer,
            post_authn_request_input_with_xml(input),
            validation(),
        )?;
        let subject = received
            .message()
            .requested_subject()
            .ok_or("missing Subject")?;
        let [actual] = subject.confirmations() else {
            return Err("expected one SubjectConfirmation".into());
        };
        assert_eq!(actual.raw_xml(), confirmation);
    }
    Ok(())
}

#[test]
fn simplesign_checks_the_xml_signing_key_during_rollover() -> Result<(), Box<dyn std::error::Error>>
{
    let (sp, idp) = facades()?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let started = sp.start_sso(&idp_descriptor, StartSso::simple_sign())?;
    let xml = authn_request_xml(&started.outbound)?;
    let current = read_private_key(PRIVKEY, None)?;
    let next = read_private_key(OTHER_PRIVKEY, None)?;
    let receive = |xml_key, cert| -> Result<_, SamlError> {
        let signed = sign_saml_xml(&xml, true, xml_key, cert, RSA_SHA256, &[], None)?;
        let octet =
            crate::binding::build_simplesign_octet("SAMLRequest", &signed, None, RSA_SHA256);
        let fields = vec![
            FormField::new("SAMLRequest", STANDARD.encode(&signed)),
            FormField::new("SigAlg", RSA_SHA256),
            FormField::new(
                "Signature",
                sign_octet_string(&octet, &current, RSA_SHA256)?,
            ),
        ];
        idp.receive_sso(&sp_descriptor, Inbound::simple_sign(fields), validation())
    };
    assert_eq!(
        receive(&current, CERT)?.message().id(),
        started.pending.request_id()
    );
    assert!(matches!(
        receive(&next, OTHER_CERT),
        Err(SamlError::SignatureVerification {
            reason: SignatureVerificationReason::XmlSignature
        })
    ));
    Ok(())
}

#[test]
fn simplesign_does_not_trust_the_key_in_a_key_info_field() -> Result<(), Box<dyn std::error::Error>>
{
    let (sp, idp) = facades()?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let started = sp.start_sso(&idp_descriptor, StartSso::simple_sign())?;
    let xml = authn_request_xml(&started.outbound)?;
    let octet = crate::binding::build_simplesign_octet("SAMLRequest", &xml, None, RSA_SHA256);
    let receive = |key: &str, cert: &str| -> Result<_, Box<dyn std::error::Error>> {
        let key_info = format!(
            "<ds:KeyInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>",
            crate::util::normalize_cert_string(cert)
        );
        let fields = vec![
            FormField::new("SAMLRequest", STANDARD.encode(&xml)),
            FormField::new("SigAlg", RSA_SHA256),
            FormField::new(
                "Signature",
                sign_octet_string(&octet, &read_private_key(key, None)?, RSA_SHA256)?,
            ),
            FormField::new("KeyInfo", STANDARD.encode(key_info)),
        ];
        Ok(idp.receive_sso(&sp_descriptor, Inbound::simple_sign(fields), validation()))
    };

    assert_eq!(
        receive(PRIVKEY, CERT)??.message().id(),
        started.pending.request_id()
    );
    let other_key = receive(OTHER_PRIVKEY, OTHER_CERT)?;
    assert!(
        matches!(
            other_key,
            Err(SamlError::SignatureVerification {
                reason: SignatureVerificationReason::BindingSignature
            })
        ),
        "{other_key:?}"
    );
    Ok(())
}

#[test]
fn spid_issuer_is_scoped_to_one_login() -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (_, target) = descriptors(&sp, &idp)?;
    for (options, qualifier) in [
        (StartSso::post().spid_issuer(), Some(SP_ENTITY_ID)),
        (StartSso::post(), None),
    ] {
        let xml = authn_request_xml(&sp.start_sso(&target, options)?.outbound)?;
        let document = roxmltree::Document::parse(&xml)?;
        let issuer = document
            .root_element()
            .children()
            .find(|node| node.has_tag_name(("urn:oasis:names:tc:SAML:2.0:assertion", "Issuer")))
            .ok_or("missing Issuer")?;
        assert_eq!(issuer.text(), Some(SP_ENTITY_ID));
        assert_eq!(issuer.attribute("NameQualifier"), qualifier);
        assert_eq!(
            issuer.attribute("Format"),
            qualifier.map(|_| "urn:oasis:names:tc:SAML:2.0:nameid-format:entity")
        );
    }
    Ok(())
}

#[test]
fn simplesign_signature_over_empty_relay_state_requires_the_field(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (peer, target) = descriptors(&sp, &idp)?;
    let started = sp.start_sso(&target, StartSso::simple_sign())?;
    let xml = authn_request_xml(&started.outbound)?;
    let octet = format!("SAMLRequest={xml}&RelayState=&SigAlg={RSA_SHA256}");
    let key = read_private_key(PRIVKEY, None)?;
    let mut fields = vec![
        FormField::new("SAMLRequest", STANDARD.encode(xml)),
        FormField::new("SigAlg", RSA_SHA256),
        FormField::new("Signature", sign_octet_string(&octet, &key, RSA_SHA256)?),
    ];
    assert!(matches!(
        idp.receive_sso(&peer, Inbound::simple_sign(fields.clone()), validation()),
        Err(SamlError::SignatureVerification {
            reason: SignatureVerificationReason::BindingSignature
        })
    ));
    fields.push(FormField::new("RelayState", ""));
    let received = idp.receive_sso(&peer, Inbound::simple_sign(fields), validation())?;
    assert_eq!(received.message().id(), started.pending.request_id());
    Ok(())
}
