use std::time::{Duration, SystemTime};

use bergshamra::{DsigContext, KeysManager};
use saml_rs::constants::signature_algorithm::RSA_SHA256;
use saml_rs::constants::transform_algorithm::{C14N, ENVELOPED_SIGNATURE};
use saml_rs::crypto::{keys::read_private_key, sign_saml_xml};
use saml_rs::error::SignatureVerificationReason;
use saml_rs::tests::signature_relocation::{relocate_signature, Relocation};
use saml_rs::{
    AcsEndpoint, CertificatePem, Credentials, EndpointUrl, EntityId, IdentifierEncryptionPolicy,
    IdentityProvider, IdpConfig, InMemoryReplayCache, ManageNameIdService, MessageConfidentiality,
    MessageIntegrity, MetadataTrustPolicy, NameId, NameIdChange, NameIdManagementReceipt,
    NameIdManagementRefusal, PartyAuthentication, PrivateKeyPem, ReplayPolicy, SamlError,
    SamlValidationContext, ServiceProvider, SoapBodyElement, SoapChannel, SoapRequest,
    SoapResponse, SpConfig, SpDescriptor, SsoEndpoint, Status, X509Credential, XmlLimits,
    XmlSignatureProfile,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const IDP: &str = "https://idp.example.com/metadata";
const SP: &str = "https://sp.example.com/metadata";
const IDP_MANAGE: &str = "https://idp.example.com/manage";
const SP_MANAGE: &str = "https://sp.example.com/manage";
const SP_KEY: &str = include_str!("../../tests/fixtures/key/sp/privkey.unencrypted.pkcs8.pem");
const SP_CERT: &str = include_str!("../../tests/fixtures/key/sp/cert.unencrypted.pkcs8.cer");
const PRIOR_KEY: &str =
    include_str!("../../tests/fixtures/key/idp/provider_matrix_privkey.pkcs8.pem");
const PRIOR_CERT: &str = include_str!("../../tests/fixtures/key/idp/cert.cer");

fn providers() -> Result<(IdentityProvider, SpDescriptor, SpDescriptor), Box<dyn std::error::Error>>
{
    let idp = IdentityProvider::new(
        IdpConfig::builder(
            EntityId::try_new(IDP)?,
            SsoEndpoint::redirect("https://idp.example.com/sso")?,
        )
        .manage_name_id_service(ManageNameIdService::soap(EndpointUrl::try_new(IDP_MANAGE)?))
        .build()?,
    );
    let sp = SpConfig::builder(
        EntityId::try_new(SP)?,
        AcsEndpoint::post("https://sp.example.com/acs")?,
    );
    let descriptor = |key, cert| -> Result<SpDescriptor, SamlError> {
        let credentials = Credentials::default().with_signing_credential(X509Credential::new(
            CertificatePem::new(cert),
            PrivateKeyPem::new(key),
        ));
        let metadata = ServiceProvider::new(sp.clone().credentials(credentials).build()?)
            .metadata_xml()
            .replacen("<AssertionConsumerService", &format!(r#"<ManageNameIDService Binding="urn:oasis:names:tc:SAML:2.0:bindings:SOAP" Location="{SP_MANAGE}"/><AssertionConsumerService"#), 1);
        SpDescriptor::from_metadata_xml(
            EntityId::try_new(SP)?,
            &metadata,
            MetadataTrustPolicy::Unverified,
        )
    };
    Ok((
        idp,
        descriptor(SP_KEY, SP_CERT)?,
        descriptor(PRIOR_KEY, PRIOR_CERT)?,
    ))
}

fn signing_identity_provider() -> Result<IdentityProvider, SamlError> {
    Ok(IdentityProvider::new(
        IdpConfig::builder(
            EntityId::try_new(IDP)?,
            SsoEndpoint::redirect("https://idp.example.com/sso")?,
        )
        .manage_name_id_service(ManageNameIdService::soap(EndpointUrl::try_new(IDP_MANAGE)?))
        .credentials(
            Credentials::default().with_signing_credential(X509Credential::new(
                CertificatePem::new(PRIOR_CERT),
                PrivateKeyPem::new(PRIOR_KEY),
            )),
        )
        .build()?,
    ))
}

fn server_only_tls() -> SoapChannel {
    SoapChannel::new(
        PartyAuthentication::Unattested,
        MessageIntegrity::Protected,
        MessageConfidentiality::Protected,
    )
}

fn verify_identity_provider_signature(envelope: &str) -> TestResult {
    let body = crate::soap::read_soap_body(envelope, XmlLimits::default())?;
    let message = crate::xml::protocol_element::parse_saml(&body.xml)?;
    if !crate::soap::has_signature(&message) {
        return Err(format!("the identity provider sent an unsigned message: {envelope}").into());
    }
    body.verify_signature_if_present(
        envelope,
        &message,
        &[crate::CertificatePem::new(PRIOR_CERT)],
        None,
        XmlSignatureProfile::ExcludeWeakAlgorithms,
    )?;
    Ok(())
}

fn sign(xml: &str) -> Result<String, SamlError> {
    let key = read_private_key(SP_KEY, None)?;
    sign_saml_xml(xml, true, &key, SP_CERT, RSA_SHA256, &[], None)
}

fn sign_in_soap_body(
    message: &str,
    reference_id: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let signature = format!(
        r##"<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
          <ds:SignedInfo>
            <ds:CanonicalizationMethod Algorithm="{C14N}"/>
            <ds:SignatureMethod Algorithm="{RSA_SHA256}"/>
            <ds:Reference URI="#{reference_id}">
              <ds:Transforms>
                <ds:Transform Algorithm="{ENVELOPED_SIGNATURE}"/>
                <ds:Transform Algorithm="{C14N}"/>
              </ds:Transforms>
              <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
              <ds:DigestValue/>
            </ds:Reference>
          </ds:SignedInfo>
          <ds:SignatureValue/>
        </ds:Signature>"##
    );
    let message = message.replacen("</saml:Issuer>", &format!("</saml:Issuer>{signature}"), 1);
    let envelope = format!(
        r#"<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body xml:lang="en">{message}</soap:Body></soap:Envelope>"#
    );
    let mut keys = KeysManager::new();
    keys.add_key(read_private_key(SP_KEY, None)?);
    Ok(bergshamra::sign(&DsigContext::new(keys), &envelope)?)
}

fn assert_denied(receipt: &NameIdManagementReceipt, in_response_to: Option<&str>) -> TestResult {
    let NameIdManagementReceipt::Refused(refused) = receipt else {
        return Err(format!("a request with a bad signature was accepted: {receipt:?}").into());
    };
    assert_eq!(refused.reason(), NameIdManagementRefusal::RequestDenied);
    assert!(std::ptr::eq(
        refused.error().ok_or("missing refusal cause")?,
        refused.signature_error().ok_or("missing signature error")?
    ));
    assert!(refused.content_error().is_none());
    assert!(refused.decryption_error().is_none());
    assert!(
        matches!(
            refused.signature_error(),
            Some(SamlError::SignatureVerification { .. })
        ),
        "{refused:?}"
    );
    let envelope = refused.response().envelope();
    let response =
        crate::xml::protocol_element::parse_saml(SoapBodyElement::from_envelope(envelope)?.xml())?;
    let id = response.required_attr("ID")?;
    let issue_instant = response.required_attr("IssueInstant")?;
    let in_response_to = in_response_to
        .map(|id| format!(r#" InResponseTo="{id}""#))
        .unwrap_or_default();
    assert_eq!(
        envelope,
        format!(
            r#"<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><samlp:ManageNameIDResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{id}" Version="2.0" IssueInstant="{issue_instant}"{in_response_to}><saml:Issuer>{IDP}</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Requester"><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:RequestDenied"/></samlp:StatusCode></samlp:Status></samlp:ManageNameIDResponse></soap:Body></soap:Envelope>"#
        )
    );
    Ok(())
}

#[test]
fn soap_manage_name_id_request_checks_the_unqualified_id() -> TestResult {
    let (idp, sp, _) = providers()?;
    let xml = format!(
        r#"<samlp:ManageNameIDRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_request" Version="2.0" IssueInstant="2026-01-01T00:00:00Z">
              <saml:Issuer>{SP}</saml:Issuer>
              <saml:NameID>current-value</saml:NameID>
              <samlp:Terminate/>
            </samlp:ManageNameIDRequest>"#
    );
    let xml = sign(&xml)?.replacen(" ID=", r#" xmlns:ID="urn:test" ID="#, 1);
    let envelope = saml_rs::SoapRequest::try_new(EndpointUrl::try_new(IDP_MANAGE)?, &xml)?;
    let receipt = idp.receive_name_id_management(
        &sp,
        envelope.envelope(),
        SoapChannel::mutually_authenticated_confidential(),
        SamlValidationContext::new(SystemTime::UNIX_EPOCH, ReplayPolicy::NoCache),
    )?;
    assert!(matches!(receipt, NameIdManagementReceipt::Request(_)));
    Ok(())
}

#[test]
fn soap_manage_name_id_response_verifies_in_the_original_envelope() -> TestResult {
    let (idp, sp, _) = providers()?;
    let started = idp.start_name_id_management(
        &sp,
        &NameId::persistent("current-value")?,
        &NameIdChange::Terminate,
        IdentifierEncryptionPolicy::PlaintextIdentifiers,
        SoapChannel::mutually_authenticated_confidential(),
    )?;
    let request = SoapBodyElement::from_envelope(started.request().envelope())?;
    let request_id =
        crate::xml::protocol_element::parse_saml(request.xml())?.required_attr("ID")?;
    let message = format!(
        r#"<samlp:ManageNameIDResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_response" Version="2.0" IssueInstant="2026-01-01T00:00:00Z" InResponseTo="{request_id}">
              <saml:Issuer>{SP}</saml:Issuer>
              <samlp:Extensions ID="_extra"><ext:Data xmlns:ext="urn:test"/></samlp:Extensions>
              <samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
            </samlp:ManageNameIDResponse>"#
    );
    let signed = sign_in_soap_body(&message, "_response")?;
    started.finish(&signed)?;
    let header = r#"<soap:Header><ext:AttachmentSignature xmlns:ext="urn:test:attachment" soap:actor="https://archive.example.com/soap" soap:mustUnderstand="1">
        <ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo>
            <ds:Reference URI="cid:document@example.com"/>
        </ds:SignedInfo></ds:Signature>
    </ext:AttachmentSignature></soap:Header>"#;
    let with_header = signed.replacen("<soap:Body", &format!("{header}<soap:Body"), 1);
    started.finish(&with_header)?;
    let result = started.finish(&sign_in_soap_body(&message, "_extra")?);
    assert!(
        matches!(result, Err(SamlError::SignedReferenceMismatch)),
        "{result:?}"
    );
    Ok(())
}

#[test]
fn soap_manage_name_id_response_signature_is_checked_on_the_body_message_before_a_trailer(
) -> TestResult {
    let (idp, sp, _) = providers()?;
    let started = idp.start_name_id_management(
        &sp,
        &NameId::persistent("current-value")?,
        &NameIdChange::Terminate,
        IdentifierEncryptionPolicy::PlaintextIdentifiers,
        SoapChannel::mutually_authenticated_confidential(),
    )?;
    let request = SoapBodyElement::from_envelope(started.request().envelope())?;
    let request_id =
        crate::xml::protocol_element::parse_saml(request.xml())?.required_attr("ID")?;
    let message = format!(
        r#"<samlp:ManageNameIDResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_response" Version="2.0" IssueInstant="2026-01-01T00:00:00Z" InResponseTo="{request_id}">
              <saml:Issuer>{SP}</saml:Issuer>
              <samlp:Extensions><ext:Data xmlns:ext="urn:test"/></samlp:Extensions>
              <samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
            </samlp:ManageNameIDResponse>"#
    );
    let signed = sign_in_soap_body(&message, "_response")?;
    let with_trailer = |envelope: &str, trailer: &str| {
        envelope.replacen("</soap:Envelope>", &format!("{trailer}</soap:Envelope>"), 1)
    };

    let unrelated_signature = r#"<ext:Receipt xmlns:ext="urn:test:receipt">
        <ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo>
            <ds:Reference URI="cid:document@example.com"/>
        </ds:SignedInfo></ds:Signature>
    </ext:Receipt>"#;
    started.finish(&with_trailer(&signed, unrelated_signature))?;

    let signed_copy = format!(
        r#"<ext:Receipt xmlns:ext="urn:test:receipt">{}</ext:Receipt>"#,
        SoapBodyElement::from_envelope(&signed)?.xml()
    );
    let forged = signed.replacen(
        r#"<ext:Data xmlns:ext="urn:test"/>"#,
        r#"<ext:Data xmlns:ext="urn:test" Changed="true"/>"#,
        1,
    );
    assert_ne!(forged, signed);
    let result = started.finish(&forged);
    assert!(
        matches!(
            result,
            Err(SamlError::SignatureVerification {
                reason: SignatureVerificationReason::ReferenceDigest
            })
        ),
        "{result:?}"
    );
    let result = started.finish(&with_trailer(&forged, &signed_copy));
    assert!(
        matches!(result, Err(SamlError::PotentialWrappingAttack)),
        "{result:?}"
    );
    Ok(())
}

#[test]
fn soap_manage_name_id_request_verifies_the_sp_signature() -> TestResult {
    let (idp, sp, stale_sp) = providers()?;
    let channel = SoapChannel::mutually_authenticated_confidential();
    let xml = format!(
        r#"<samlp:ManageNameIDRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_request" Version="2.0" IssueInstant="2026-01-01T00:00:00Z" Destination="{IDP_MANAGE}">
            <saml:Issuer>{SP}</saml:Issuer>
            <samlp:Extensions><ext:Data xmlns:ext="urn:test"/></samlp:Extensions>
            <saml:NameID>current-value</saml:NameID>
            <samlp:Terminate/>
        </samlp:ManageNameIDRequest>"#
    );
    let misplaced = relocate_signature(
        &sign(&xml)?,
        &["ManageNameIDRequest", "Extensions"],
        Relocation::After,
    )?;
    let destination = EndpointUrl::try_new(IDP_MANAGE)?;
    let misplaced = saml_rs::SoapRequest::try_new(destination.clone(), &misplaced)?;
    let result = idp.receive_name_id_management(
        &sp,
        misplaced.envelope(),
        channel,
        SamlValidationContext::new(SystemTime::UNIX_EPOCH, ReplayPolicy::NoCache),
    );
    assert!(
        matches!(
            &result,
            Ok(NameIdManagementReceipt::Refused(refused))
                if refused.reason() == NameIdManagementRefusal::MalformedRequest
        ),
        "{result:?}"
    );
    let result = idp.receive_name_id_management(
        &stale_sp,
        misplaced.envelope(),
        channel,
        SamlValidationContext::new(SystemTime::UNIX_EPOCH, ReplayPolicy::NoCache),
    )?;
    assert_denied(&result, Some("_request"))?;
    let request = saml_rs::SoapRequest::try_new(destination.clone(), &sign(&xml)?)?;
    let mut cache = InMemoryReplayCache::with_clock(|| SystemTime::UNIX_EPOCH);
    fn validation(cache: &mut InMemoryReplayCache) -> SamlValidationContext<'_> {
        SamlValidationContext::new(SystemTime::UNIX_EPOCH, ReplayPolicy::RequireCache(cache))
            .with_replay_retention(Duration::from_secs(300))
    }
    let result = idp.receive_name_id_management(
        &stale_sp,
        request.envelope(),
        channel,
        validation(&mut cache),
    )?;
    assert_denied(&result, Some("_request"))?;
    let not_an_ncname = saml_rs::SoapRequest::try_new(
        destination.clone(),
        &sign(&xml.replacen(r#"ID="_request""#, r#"ID="1bad:request""#, 1))?,
    )?;
    let result = idp.receive_name_id_management(
        &stale_sp,
        not_an_ncname.envelope(),
        channel,
        SamlValidationContext::new(SystemTime::UNIX_EPOCH, ReplayPolicy::NoCache),
    )?;
    assert_denied(&result, None)?;
    let without_version = saml_rs::SoapRequest::try_new(
        destination.clone(),
        &sign(&xml.replacen(r#" Version="2.0""#, "", 1))?,
    )?;
    let result = idp.receive_name_id_management(
        &stale_sp,
        without_version.envelope(),
        channel,
        SamlValidationContext::new(SystemTime::UNIX_EPOCH, ReplayPolicy::NoCache),
    )?;
    assert_denied(&result, Some("_request"))?;
    let older = saml_rs::SoapRequest::try_new(
        destination.clone(),
        &sign(&xml.replacen(r#"Version="2.0""#, r#"Version="1.1""#, 1))?,
    )?;
    let result = idp.receive_name_id_management(
        &stale_sp,
        older.envelope(),
        channel,
        SamlValidationContext::new(SystemTime::UNIX_EPOCH, ReplayPolicy::NoCache),
    );
    assert!(
        matches!(result, Err(SamlError::ProtocolProfile(_))),
        "{result:?}"
    );
    let later_major = saml_rs::SoapRequest::try_new(
        destination.clone(),
        &sign(&xml.replacen(r#"Version="2.0""#, r#"Version="3.0""#, 1))?,
    )?;
    let result = idp.receive_name_id_management(
        &stale_sp,
        later_major.envelope(),
        channel,
        validation(&mut cache),
    );
    assert!(
        matches!(result, Err(SamlError::SignatureVerification { .. })),
        "{result:?}"
    );
    let later_minor = saml_rs::SoapRequest::try_new(
        destination,
        &sign(&xml.replacen(r#"Version="2.0""#, r#"Version="2.1""#, 1))?,
    )?;
    let result = idp.receive_name_id_management(
        &stale_sp,
        later_minor.envelope(),
        channel,
        validation(&mut cache),
    )?;
    assert_denied(&result, Some("_request"))?;
    let receipt =
        idp.receive_name_id_management(&sp, request.envelope(), channel, validation(&mut cache))?;
    let NameIdManagementReceipt::Request(request) = receipt else {
        return Err("signed request was refused".into());
    };
    assert_eq!(request.message().change(), &NameIdChange::Terminate);
    Ok(())
}

#[test]
fn soap_manage_name_id_response_verifies_the_sp_signature() -> TestResult {
    let (idp, sp, stale_sp) = providers()?;
    for (peer, trusted) in [(&stale_sp, false), (&sp, true)] {
        let started = idp.start_name_id_management(
            peer,
            &NameId::persistent("current-value")?,
            &NameIdChange::Terminate,
            IdentifierEncryptionPolicy::PlaintextIdentifiers,
            SoapChannel::mutually_authenticated_confidential(),
        )?;
        let request = SoapBodyElement::from_envelope(started.request().envelope())?;
        let request = crate::xml::protocol_element::parse_saml(request.xml())?;
        let request_id = request.required_attr("ID")?;
        let xml = sign(&format!(
            r#"<samlp:ManageNameIDResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_response" Version="2.0" IssueInstant="2026-01-01T00:00:00Z" InResponseTo="{request_id}">
                <saml:Issuer>{SP}</saml:Issuer>
                <samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
            </samlp:ManageNameIDResponse>"#
        ))?;
        let response = SoapResponse::try_new(&xml)?;
        let result = started.finish(response.envelope());
        if trusted {
            result?;
        } else {
            assert!(
                matches!(result, Err(SamlError::SignatureVerification { .. })),
                "{result:?}"
            );
        }
    }
    Ok(())
}

#[test]
fn a_signed_request_over_server_only_tls_gets_a_signed_response() -> TestResult {
    let (_, sp, stale_sp) = providers()?;
    let idp = signing_identity_provider()?;
    let xml = format!(
        r#"<samlp:ManageNameIDRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_request" Version="2.0" IssueInstant="2026-01-01T00:00:00Z" Destination="{IDP_MANAGE}">
            <saml:Issuer>{SP}</saml:Issuer>
            <saml:NameID>current-value</saml:NameID>
            <samlp:Terminate/>
        </samlp:ManageNameIDRequest>"#
    );
    let request = SoapRequest::try_new(EndpointUrl::try_new(IDP_MANAGE)?, &sign(&xml)?)?;
    let validation = || SamlValidationContext::new(SystemTime::UNIX_EPOCH, ReplayPolicy::NoCache);

    let result = idp.receive_name_id_management(
        &stale_sp,
        request.envelope(),
        server_only_tls(),
        validation(),
    );
    assert!(
        matches!(result, Err(SamlError::SignatureVerification { .. })),
        "{result:?}"
    );

    let receipt =
        idp.receive_name_id_management(&sp, request.envelope(), server_only_tls(), validation())?;
    let NameIdManagementReceipt::Request(received) = receipt else {
        return Err(format!("a signed request was refused: {receipt:?}").into());
    };
    assert_eq!(received.message().change(), &NameIdChange::Terminate);
    let response = idp.respond_name_id_management(&sp, &received, &Status::success())?;
    verify_identity_provider_signature(response.envelope())?;

    let later_minor = SoapRequest::try_new(
        EndpointUrl::try_new(IDP_MANAGE)?,
        &sign(&xml.replacen(r#"Version="2.0""#, r#"Version="2.1""#, 1))?,
    )?;
    let receipt = idp.receive_name_id_management(
        &sp,
        later_minor.envelope(),
        server_only_tls(),
        validation(),
    )?;
    let NameIdManagementReceipt::Refused(refused) = receipt else {
        return Err(format!("a later minor version was accepted: {receipt:?}").into());
    };
    assert_eq!(refused.reason(), NameIdManagementRefusal::VersionMismatch);
    verify_identity_provider_signature(refused.response().envelope())?;
    Ok(())
}

#[test]
fn identity_provider_signs_its_request_over_server_only_tls_and_requires_a_signed_response(
) -> TestResult {
    let (_, sp, _) = providers()?;
    let idp = signing_identity_provider()?;
    let started = idp.start_name_id_management(
        &sp,
        &NameId::persistent("current-value")?,
        &NameIdChange::Terminate,
        IdentifierEncryptionPolicy::PlaintextIdentifiers,
        server_only_tls(),
    )?;
    verify_identity_provider_signature(started.request().envelope())?;
    let request = SoapBodyElement::from_envelope(started.request().envelope())?;
    let request_id =
        crate::xml::protocol_element::parse_saml(request.xml())?.required_attr("ID")?;
    let response = format!(
        r#"<samlp:ManageNameIDResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_response" Version="2.0" IssueInstant="2026-01-01T00:00:00Z" InResponseTo="{request_id}">
            <saml:Issuer>{SP}</saml:Issuer>
            <samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
        </samlp:ManageNameIDResponse>"#
    );

    let unsigned = started.finish(SoapResponse::try_new(&response)?.envelope());
    assert!(
        matches!(unsigned, Err(SamlError::SoapChannelProtection)),
        "{unsigned:?}"
    );
    started.finish(SoapResponse::try_new(&sign(&response)?)?.envelope())?;
    Ok(())
}
