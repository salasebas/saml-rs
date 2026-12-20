use super::*;
use crate::tests::typed_sso::with_extension_key;
use saml_rs::{CertificatePem, IdentifierEncryptionPolicy, PrivateKeyPem, X509Credential};

#[test]
fn signed_logout_resolves_the_identifier_key_in_extensions(
) -> Result<(), Box<dyn std::error::Error>> {
    let sp = ServiceProvider::new(sp_config()?);
    let idp = IdentityProvider::new(
        idp_config_builder(signed_authn_request_idp_validation())?
            .credentials(
                signing_credentials().with_decryption_credential(X509Credential::new(
                    CertificatePem::new(CERT),
                    PrivateKeyPem::new(PRIVKEY),
                )),
            )
            .build()?,
    );
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let started = sp.start_slo(
        &idp_descriptor,
        &subject()?,
        StartSlo::redirect().identifier_encryption(IdentifierEncryptionPolicy::EncryptIdentifiers),
    )?;
    let (key, xml) = with_extension_key(&outbound_xml(&started.outbound, "SAMLRequest")?)?;
    let request = xml.replacen(
        "<saml:EncryptedID>",
        &format!("<samlp:Extensions>{key}</samlp:Extensions><saml:EncryptedID>"),
        1,
    );
    let received = idp.receive_slo(
        &sp_descriptor,
        signed_logout_request_input(&request, LogoutBinding::Redirect)?,
        validation(),
    )?;
    assert_eq!(
        received.message().name_id(),
        Some(&NameId::new("alice@example.com"))
    );
    Ok(())
}
