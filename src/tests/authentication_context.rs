#![cfg(crypto)]

mod exact_matching;
mod login;

use super::common;
use super::post_validation::post_validation;

use std::time::SystemTime;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use common::signing_credentials;
use saml_rs::binding::{deflate_raw_decode, MAX_DEFLATE_RAW_DECODE_BYTES};
use saml_rs::constants::authn_context_class_ref;
use saml_rs::constants::signature_algorithm::RSA_SHA256;
use saml_rs::crypto::{keys::read_private_key, sign_saml_xml};
use saml_rs::error::SignatureVerificationReason;
use saml_rs::xml::dom::parse_document;
use saml_rs::{
    AcsEndpoint, AuthnContextComparison, AuthnContextReference, AuthnRequest,
    AuthnRequestSigningPolicy, AuthnRequestValidationPolicy, AuthnStatement, EntityId,
    ExtensionElement, FormField, IdentityProvider, IdpConfig, IdpDescriptor, IdpValidationPolicy,
    Inbound, IsPassive, MetadataTrustPolicy, NameId, NameIdFormat, Outbound, OutboundDelivery,
    ReplayPolicy, RequestedAuthnContext, RespondSso, SamlError, SamlValidationContext,
    ServiceProvider, SpConfig, SpDescriptor, SpValidationPolicy, SsoAssertion, SsoEndpoint,
    SsoResponse, StartSso,
};

const SP: &str = "https://sp.example.com";
const IDP: &str = "https://idp.example.com";
const ACS: &str = "https://sp.example.com/acs";
const SSO: &str = "https://idp.example.com/sso";
const MFA: &str = "https://refeds.org/profile/mfa";
const DECLARATION: &str = "https://idp.example.com/context/token?a=1&b=2";
const PROVIDER: &str = "Accounts & \"Services\" <Portal>";
const KEY: &str = include_str!("../../tests/fixtures/key/sp/privkey.unencrypted.pkcs8.pem");
const CERT: &str = include_str!("../../tests/fixtures/key/sp/cert.unencrypted.pkcs8.cer");

type Parties = (
    saml_rs::ServiceProvider,
    saml_rs::IdentityProvider,
    SpDescriptor,
    IdpDescriptor,
);

fn parties() -> Result<Parties, SamlError> {
    parties_with(saml_rs::XmlPolicy::default(), signing_credentials())
}

fn parties_with(
    xml: saml_rs::XmlPolicy,
    credentials: saml_rs::Credentials,
) -> Result<Parties, SamlError> {
    let sp = ServiceProvider::new(
        SpConfig::builder(
            EntityId::try_new(SP)?,
            AcsEndpoint::post(ACS)?.with_default(),
        )
        .credentials(credentials)
        .name_id_format(NameIdFormat::Unspecified)
        .validation(SpValidationPolicy {
            authn_request_signing: AuthnRequestSigningPolicy::Sign,
            ..SpValidationPolicy::default()
        })
        .build()?,
    );
    let idp = IdentityProvider::new(
        IdpConfig::builder(EntityId::try_new(IDP)?, SsoEndpoint::redirect(SSO)?)
            .sso_endpoint(SsoEndpoint::post(SSO)?)
            .sso_endpoint(SsoEndpoint::simple_sign(SSO)?)
            .credentials(signing_credentials())
            .validation(IdpValidationPolicy {
                authn_request_signatures: AuthnRequestValidationPolicy::RequireSigned,
                ..IdpValidationPolicy::default()
            })
            .xml(xml)
            .build()?,
    );
    let sp_descriptor = SpDescriptor::from_metadata_xml(
        EntityId::try_new(SP)?,
        sp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    let idp_descriptor = IdpDescriptor::from_metadata_xml(
        EntityId::try_new(IDP)?,
        idp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    Ok((sp, idp, sp_descriptor, idp_descriptor))
}

fn validation() -> SamlValidationContext<'static> {
    SamlValidationContext::new(SystemTime::now(), ReplayPolicy::NoCache)
}

fn principal() -> NameId {
    NameId::new("alice")
}

fn request_xml(outbound: &Outbound<AuthnRequest>) -> Result<String, Box<dyn std::error::Error>> {
    let bytes = match outbound.delivery() {
        OutboundDelivery::Redirect(url) => {
            let url = url::Url::parse(url)?;
            let value = url
                .query_pairs()
                .find(|(name, _)| name == "SAMLRequest")
                .ok_or("missing request")?
                .1;
            deflate_raw_decode(
                &STANDARD.decode(value.as_bytes())?,
                MAX_DEFLATE_RAW_DECODE_BYTES,
            )?
        }
        OutboundDelivery::PostForm(form) => {
            STANDARD.decode(form.value("SAMLRequest").ok_or("missing request")?)?
        }
        OutboundDelivery::SoapRequest(_) | OutboundDelivery::SoapResponse(_) => {
            return Err("an AuthnRequest is not sent over SOAP".into())
        }
    };
    Ok(String::from_utf8(bytes)?)
}

fn request_input(outbound: &Outbound<AuthnRequest>) -> Result<Inbound<AuthnRequest>, SamlError> {
    match outbound.delivery() {
        OutboundDelivery::Redirect(url) => Ok(Inbound::redirect(
            url.split_once('?')
                .ok_or_else(|| SamlError::Invalid("missing query".into()))?
                .1,
        )),
        OutboundDelivery::PostForm(form) if form.value("SigAlg").is_some() => {
            Ok(Inbound::simple_sign(form.fields().to_vec()))
        }
        OutboundDelivery::PostForm(form) => Ok(Inbound::post(form.fields().to_vec())),
        OutboundDelivery::SoapRequest(_) | OutboundDelivery::SoapResponse(_) => Err(
            SamlError::Invalid("an AuthnRequest is not sent over SOAP".into()),
        ),
    }
}

fn response_input(outbound: &Outbound<SsoResponse>) -> Result<Inbound<SsoResponse>, SamlError> {
    Ok(Inbound::post(outbound.post_form()?.fields().to_vec()))
}

fn resign_response_xml(edited: &str) -> Result<String, Box<dyn std::error::Error>> {
    let document = parse_document(edited, saml_rs::XmlLimits::default())?;
    let mut unsigned = edited.to_string();
    let mut signatures: Vec<_> = document
        .root
        .children
        .iter()
        .filter(|child| child.local_name == "Signature")
        .map(|child| (child.start, child.end))
        .collect();
    for assertion in &document.root.children {
        signatures.extend(
            assertion
                .children
                .iter()
                .filter(|child| child.local_name == "Signature")
                .map(|child| (child.start, child.end)),
        );
    }
    signatures.sort_unstable();
    for (start, end) in signatures.into_iter().rev() {
        unsigned.replace_range(start..end, "");
    }
    Ok(sign_saml_xml(
        &unsigned,
        true,
        &read_private_key(KEY, None)?,
        CERT,
        RSA_SHA256,
        &[],
        None,
    )?)
}

#[test]
fn requested_context_rejects_empty_and_mixed_references() -> Result<(), Box<dyn std::error::Error>>
{
    assert!(matches!(
        RequestedAuthnContext::try_new(AuthnContextComparison::Exact, Vec::new()),
        Err(SamlError::Invalid(_))
    ));
    assert!(matches!(
        RequestedAuthnContext::try_new(
            AuthnContextComparison::Exact,
            vec![
                AuthnContextReference::class(MFA)?,
                AuthnContextReference::declaration(DECLARATION)?
            ]
        ),
        Err(SamlError::Invalid(_))
    ));
    Ok(())
}

#[test]
fn signed_requests_round_trip_context_passive_and_provider_for_all_bindings(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp, sp_descriptor, idp_descriptor) = parties()?;
    for start in [
        StartSso::redirect(),
        StartSso::post(),
        StartSso::simple_sign(),
    ] {
        for comparison in [
            AuthnContextComparison::Exact,
            AuthnContextComparison::Minimum,
            AuthnContextComparison::Maximum,
            AuthnContextComparison::Better,
        ] {
            for references in [
                vec![
                    AuthnContextReference::class(MFA)?,
                    AuthnContextReference::unspecified_class(),
                ],
                vec![
                    AuthnContextReference::declaration(DECLARATION)?,
                    AuthnContextReference::declaration("urn:example:fallback")?,
                ],
            ] {
                for passive in [IsPassive::Required, IsPassive::NotRequired] {
                    let requested = RequestedAuthnContext::try_new(comparison, references.clone())?;
                    let started = sp.start_sso(
                        &idp_descriptor,
                        start
                            .clone()
                            .requested_authn_context(requested.clone())
                            .passive(passive)
                            .provider_name(PROVIDER),
                    )?;
                    let xml = request_xml(&started.outbound)?;
                    let document = parse_document(&xml, saml_rs::XmlLimits::default())?;
                    let children: Vec<_> = document
                        .root
                        .children
                        .iter()
                        .filter(|child| child.local_name != "Signature")
                        .map(|child| child.local_name.as_str())
                        .collect();
                    assert_eq!(
                        children,
                        ["Issuer", "NameIDPolicy", "RequestedAuthnContext"]
                    );
                    let received = idp.receive_sso(
                        &sp_descriptor,
                        request_input(&started.outbound)?,
                        validation(),
                    )?;
                    assert_eq!(
                        received.message().requested_authn_context(),
                        Some(&requested)
                    );
                    assert_eq!(received.message().passive(), Some(passive));
                    assert_eq!(received.message().provider_name(), Some(PROVIDER));
                }
            }
        }
        let started = sp.start_sso(&idp_descriptor, start)?;
        let xml = request_xml(&started.outbound)?;
        assert!(!xml.contains("Scoping"));
        assert!(!xml.contains("RequestedAuthnContext"));
        assert!(!xml.contains("IsPassive="));
        assert!(!xml.contains("ProviderName="));
    }
    Ok(())
}

#[test]
fn signed_requests_write_extensions_in_schema_order_for_all_bindings(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp, sp_descriptor, idp_descriptor) = parties()?;
    let sp_type = ExtensionElement::from_xml(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><!-- before --><eidas:SPType xmlns:eidas="http://eidas.europa.eu/saml-extensions">public</eidas:SPType><!-- after -->"#,
    )?;
    let requested_attributes = ExtensionElement::from_xml(
        r#"<RequestedAttributes xmlns="http://eidas.europa.eu/saml-extensions"><RequestedAttribute Name="http://eidas.europa.eu/attributes/naturalperson/PersonIdentifier" isRequired="true"/></RequestedAttributes>"#,
    )?;

    for (start, signature) in [
        (StartSso::redirect(), None),
        (StartSso::post(), Some("Signature")),
        (StartSso::simple_sign(), None),
    ] {
        let started = sp.start_sso(
            &idp_descriptor,
            start
                .extension(sp_type.clone())
                .extension(requested_attributes.clone()),
        )?;
        let xml = request_xml(&started.outbound)?;
        let document = roxmltree::Document::parse(&xml)?;
        let children: Vec<_> = document
            .root_element()
            .children()
            .filter(roxmltree::Node::is_element)
            .collect();
        assert_eq!(
            children
                .iter()
                .map(|node| node.tag_name().name())
                .collect::<Vec<_>>(),
            ["Issuer"]
                .into_iter()
                .chain(signature)
                .chain(["Extensions", "NameIDPolicy"])
                .collect::<Vec<_>>()
        );
        let extensions = children[children.len() - 2];
        assert!(extensions.has_tag_name((saml_rs::constants::namespace::PROTOCOL, "Extensions")));
        let mut items = extensions.children();
        let sp_type = items.next().ok_or("missing SPType")?;
        assert!(sp_type.has_tag_name(("http://eidas.europa.eu/saml-extensions", "SPType")));
        assert_eq!(sp_type.text(), Some("public"));
        let attributes = items.next().ok_or("missing RequestedAttributes")?;
        assert!(attributes.has_tag_name((
            "http://eidas.europa.eu/saml-extensions",
            "RequestedAttributes"
        )));
        let attribute = attributes
            .first_element_child()
            .ok_or("missing RequestedAttribute")?;
        assert_eq!(
            attribute.attribute("Name"),
            Some("http://eidas.europa.eu/attributes/naturalperson/PersonIdentifier")
        );
        assert_eq!(attribute.attribute("isRequired"), Some("true"));
        assert_eq!(items.next(), None);

        idp.receive_sso(
            &sp_descriptor,
            request_input(&started.outbound)?,
            validation(),
        )?;
    }
    Ok(())
}

#[test]
fn extension_requires_one_xml_element_in_a_foreign_namespace(
) -> Result<(), Box<dyn std::error::Error>> {
    for xml in [
        "<Hint/>",
        r#"<Hint xmlns="urn:oasis:names:tc:SAML:2.0:protocol"/>"#,
        r#"<Hint xmlns="urn:oasis:names:tc:SAML:2.0:assertion"/>"#,
        r#"<Hint xmlns="urn:oasis:names:tc:SAML:2.0:metadata"/>"#,
        r#"<Hint xmlns="urn:oasis:names:tc:SAML:2.0:ac"/>"#,
        r#"<Hint xmlns="urn:oasis:names:tc:SAML:2.0:ac:classes:Password"/>"#,
        r#"<Hint xmlns="urn:oasis:names:tc:SAML:2.0:profiles:SSO:ecp"/>"#,
        r#"<Hint xmlns="urn:oasis:names:tc:SAML:1.0:assertion"/>"#,
    ] {
        assert!(
            matches!(ExtensionElement::from_xml(xml), Err(SamlError::Invalid(_))),
            "{xml}"
        );
    }
    ExtensionElement::from_xml(
        r#"<aslo:Asynchronous xmlns:aslo="urn:oasis:names:tc:SAML:2.0:protocol:ext:async-slo"/>"#,
    )?;
    let malformed = [
        "<undeclared:Hint/>",
        r#"<Hint xmlns="urn:test"/><Hint xmlns="urn:test"/>"#,
        r#"<Hint xmlns="urn:test"><xmlns:Child/></Hint>"#,
        r#"<Hint xmlns="urn:test"><?1instruction?></Hint>"#,
        r#"<Hint xmlns="urn:test"><?example:instruction?></Hint>"#,
        r#"<?xml encoding="UTF-8"?><Hint xmlns="urn:test"/>"#,
        r#"<?xml version="1.0"standalone="yes"?><Hint xmlns="urn:test"/>"#,
        r#"<?xml version="1.0" standalone="yes" encoding="UTF-8"?><Hint xmlns="urn:test"/>"#,
    ];
    let accepted: Vec<_> = malformed
        .into_iter()
        .filter(|xml| !matches!(ExtensionElement::from_xml(xml), Err(SamlError::Xml { .. })))
        .collect();
    assert!(accepted.is_empty(), "{accepted:?}");
    Ok(())
}

#[test]
fn respond_and_finish_sso_preserve_class_and_declaration_references(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp, sp_descriptor, idp_descriptor) = parties()?;
    for reference in [
        AuthnContextReference::class(MFA)?,
        AuthnContextReference::declaration(DECLARATION)?,
    ] {
        let started = sp.start_sso(
            &idp_descriptor,
            StartSso::post().requested_authn_context(RequestedAuthnContext::try_new(
                AuthnContextComparison::Exact,
                vec![reference.clone()],
            )?),
        )?;
        let received = idp.receive_sso(
            &sp_descriptor,
            request_input(&started.outbound)?,
            validation(),
        )?;
        let response = idp.respond_sso(
            &sp_descriptor,
            &received,
            SsoAssertion::new(principal(), SystemTime::now()).authn_context(reference.clone()),
            RespondSso::post(),
        )?;
        let session = sp.finish_sso(
            &idp_descriptor,
            &started.pending,
            response_input(&response)?,
            post_validation(&mut Default::default()),
        )?;
        let statement = session
            .authn_statements()
            .first()
            .ok_or("missing AuthnStatement")?;
        let context = statement.authn_context();
        assert_eq!(
            context
                .class_reference()
                .or(context.declaration_reference()),
            Some(&reference)
        );
        assert!(!context.has_declaration());
        assert!(context.authenticating_authorities().is_empty());
        assert!(statement.subject_locality().is_none());
    }
    Ok(())
}

#[test]
fn unsolicited_sso_exposes_the_asserted_context() -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp, sp_descriptor, idp_descriptor) = parties()?;
    let response = idp.initiate_sso(
        &sp_descriptor,
        SsoAssertion::new(principal(), SystemTime::now())
            .authn_context(AuthnContextReference::class(MFA)?),
        RespondSso::post(),
    )?;
    let session = sp.accept_unsolicited_sso(
        &idp_descriptor,
        response_input(&response)?,
        post_validation(&mut Default::default()),
    )?;
    assert_eq!(
        session
            .authn_statements()
            .first()
            .map(AuthnStatement::authn_context)
            .and_then(|context| context.class_reference())
            .map(AuthnContextReference::uri),
        Some(MFA)
    );
    Ok(())
}

#[test]
fn an_accepted_assertion_exposes_a_relative_or_empty_context_value(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp, sp_descriptor, idp_descriptor) = parties()?;
    for (reference, value, class_uri) in [
        (
            AuthnContextReference::class(MFA)?,
            "local-context",
            Some("local-context"),
        ),
        (
            AuthnContextReference::declaration(MFA)?,
            "local-context",
            None,
        ),
        (AuthnContextReference::class(MFA)?, "", Some("")),
    ] {
        let response = idp.initiate_sso(
            &sp_descriptor,
            SsoAssertion::new(principal(), SystemTime::now()).authn_context(reference.clone()),
            RespondSso::post(),
        )?;
        let xml = String::from_utf8(
            STANDARD.decode(
                response
                    .post_form()?
                    .value("SAMLResponse")
                    .ok_or("missing SAMLResponse")?,
            )?,
        )?;
        let edited = xml.replace(MFA, value).replace(
            "</saml:AuthnContext>",
            &format!(
                "<saml:AuthenticatingAuthority>{value}</saml:AuthenticatingAuthority></saml:AuthnContext>"
            ),
        );
        let signed = resign_response_xml(&edited)?;
        let session = sp.accept_unsolicited_sso(
            &idp_descriptor,
            Inbound::post(vec![FormField::new(
                "SAMLResponse",
                STANDARD.encode(signed.as_bytes()),
            )]),
            post_validation(&mut Default::default()),
        )?;
        let statement = session
            .authn_statements()
            .first()
            .ok_or("missing AuthnStatement")?;
        assert_eq!(statement.authn_context_class_uri(), class_uri);
        let context = statement.authn_context();
        let received = context
            .class_reference()
            .or(context.declaration_reference())
            .ok_or("missing reference")?;
        assert_eq!(received.kind(), reference.kind());
        assert_eq!(received.uri(), value);
        assert_eq!(context.authenticating_authorities(), [value]);
    }
    Ok(())
}

#[test]
fn repeated_statements_keep_their_context_locality_and_session_values(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp, sp_descriptor, idp_descriptor) = parties()?;
    let started = sp.start_sso(&idp_descriptor, StartSso::post())?;
    let received = idp.receive_sso(
        &sp_descriptor,
        request_input(&started.outbound)?,
        validation(),
    )?;
    let response = idp.respond_sso(
        &sp_descriptor,
        &received,
        SsoAssertion::new(principal(), SystemTime::now()),
        RespondSso::post(),
    )?;
    let xml = String::from_utf8(
        STANDARD.decode(
            response
                .post_form()?
                .value("SAMLResponse")
                .ok_or("missing SAMLResponse")?,
        )?,
    )?;
    let document = parse_document(&xml, saml_rs::XmlLimits::default())?;
    let assertion = document
        .root
        .children
        .iter()
        .find(|child| child.local_name == "Assertion")
        .ok_or("missing assertion")?;
    let statement = assertion
        .children
        .iter()
        .find(|child| child.local_name == "AuthnStatement")
        .ok_or("missing statement")?;
    let instant = statement.attr("AuthnInstant").ok_or("missing instant")?;
    let statements = format!(
        r#"<saml:AuthnStatement AuthnInstant="{instant}" SessionIndex="zeta"><saml:SubjectLocality Address="192.0.2.1" DNSName="client.example.com"/><saml:AuthnContext><saml:AuthnContextClassRef>  {MFA}  </saml:AuthnContextClassRef><saml:AuthnContextDeclRef>urn:example:declaration</saml:AuthnContextDeclRef><saml:AuthenticatingAuthority> https://upstream.example.com </saml:AuthenticatingAuthority><saml:AuthenticatingAuthority>urn:example:second</saml:AuthenticatingAuthority><saml:AuthenticatingAuthority>urn:example:second</saml:AuthenticatingAuthority></saml:AuthnContext></saml:AuthnStatement>
        <saml:AuthnStatement AuthnInstant="{instant}"><saml:SubjectLocality/><saml:AuthnContext><saml:AuthnContextDecl><details xmlns="urn:example:declaration"/></saml:AuthnContextDecl></saml:AuthnContext></saml:AuthnStatement>
        <saml:AuthnStatement AuthnInstant="{instant}" SessionIndex="alpha"><saml:AuthnContext><saml:AuthnContextClassRef>urn:example:third</saml:AuthnContextClassRef><other:AuthnContextDeclRef xmlns:other="urn:other">urn:example:forged</other:AuthnContextDeclRef></saml:AuthnContext></saml:AuthnStatement>
        <saml:AuthnStatement AuthnInstant="{instant}" SessionIndex="alpha"><saml:AuthnContext><saml:AuthnContextDeclRef>urn:example:fourth</saml:AuthnContextDeclRef></saml:AuthnContext></saml:AuthnStatement>"#
    );
    let edited = format!(
        "{}{}{}",
        &xml[..statement.start],
        statements,
        &xml[statement.end..]
    );
    let document = parse_document(&edited, saml_rs::XmlLimits::default())?;
    let selected = document
        .root
        .children
        .iter()
        .find(|child| child.local_name == "Assertion")
        .ok_or("missing selected assertion")?;
    let selected_id = selected
        .attr("ID")
        .ok_or("missing assertion ID")?
        .to_string();
    let confirmation = selected
        .children
        .iter()
        .find(|child| child.local_name == "Subject")
        .and_then(|subject| {
            subject
                .children
                .iter()
                .find(|child| child.local_name == "SubjectConfirmation")
        })
        .ok_or("missing bearer confirmation")?;
    let unselected = format!(
        "{}{}",
        &edited[selected.start..confirmation.start],
        &edited[confirmation.end..selected.end],
    )
    .replacen(
        &format!("ID=\"{selected_id}\""),
        "ID=\"_unselected_assertion\"",
        1,
    )
    .replace(MFA, "urn:example:unselected")
    .replace("192.0.2.1", "192.0.2.99");
    let edited = format!(
        "{}{unselected}{}",
        &edited[..selected.start],
        &edited[selected.start..]
    );
    let signed = resign_response_xml(&edited)?;
    let session = sp.finish_sso(
        &idp_descriptor,
        &started.pending,
        Inbound::post(vec![FormField::new(
            "SAMLResponse",
            STANDARD.encode(signed.as_bytes()),
        )]),
        post_validation(&mut Default::default()),
    )?;
    let sessions = session.authn_statements();
    assert_eq!(session.assertion_id().as_str(), selected_id);
    assert_eq!(sessions.len(), 4);
    assert_eq!(
        sessions
            .iter()
            .map(|session| session.session_index().map(saml_rs::SessionIndex::as_str))
            .collect::<Vec<_>>(),
        [Some("zeta"), None, Some("alpha"), Some("alpha")]
    );
    let expected = [
        saml_rs::SessionIndex::try_new("zeta")?,
        saml_rs::SessionIndex::try_new("alpha")?,
        saml_rs::SessionIndex::try_new("alpha")?,
    ];
    assert!(session.session_indexes().eq(&expected));
    assert_eq!(
        session
            .logout_subject()
            .ok_or("missing logout subject")?
            .session_indexes(),
        expected
    );
    assert_eq!(
        sessions
            .iter()
            .map(AuthnStatement::authn_context_class_uri)
            .collect::<Vec<_>>(),
        [Some(MFA), None, Some("urn:example:third"), None]
    );
    let first = sessions[0].authn_context();
    assert_eq!(
        first.class_reference(),
        Some(&AuthnContextReference::class(MFA)?)
    );
    assert_eq!(
        first.declaration_reference(),
        Some(&AuthnContextReference::declaration(
            "urn:example:declaration"
        )?)
    );
    assert!(!first.has_declaration());
    assert_eq!(
        first.authenticating_authorities(),
        [
            "https://upstream.example.com",
            "urn:example:second",
            "urn:example:second"
        ]
    );
    let locality = sessions[0].subject_locality().ok_or("missing locality")?;
    assert_eq!(locality.address(), Some("192.0.2.1"));
    assert_eq!(locality.dns_name(), Some("client.example.com"));
    let second = sessions[1].authn_context();
    assert!(second.class_reference().is_none());
    assert!(second.declaration_reference().is_none());
    assert!(second.has_declaration());
    let locality = sessions[1]
        .subject_locality()
        .ok_or("missing empty locality")?;
    assert!(locality.address().is_none());
    assert!(locality.dns_name().is_none());
    let third = sessions[2].authn_context();
    assert_eq!(
        third.class_reference().map(AuthnContextReference::uri),
        Some("urn:example:third")
    );
    assert!(third.declaration_reference().is_none());
    assert!(sessions[2].subject_locality().is_none());
    Ok(())
}

#[cfg(not(feature = "crypto-fips"))]
#[test]
fn encrypted_assertion_exposes_the_asserted_context() -> Result<(), Box<dyn std::error::Error>> {
    let credentials =
        signing_credentials().with_decryption_credential(saml_rs::X509Credential::new(
            saml_rs::CertificatePem::new(CERT),
            saml_rs::PrivateKeyPem::new(KEY),
        ));
    let (sp, idp, sp_descriptor, idp_descriptor) = parties_with(
        saml_rs::XmlPolicy {
            encryption: saml_rs::XmlEncryptionPolicy {
                assertions: saml_rs::AssertionEncryptionPolicy::EncryptAssertions,
                ..saml_rs::XmlEncryptionPolicy::default()
            },
            ..Default::default()
        },
        credentials,
    )?;
    let started = sp.start_sso(&idp_descriptor, StartSso::post())?;
    let received = idp.receive_sso(
        &sp_descriptor,
        request_input(&started.outbound)?,
        validation(),
    )?;
    let response = idp.respond_sso(
        &sp_descriptor,
        &received,
        SsoAssertion::new(principal(), SystemTime::now())
            .authn_context(AuthnContextReference::class(MFA)?),
        RespondSso::post(),
    )?;
    let xml = String::from_utf8(
        STANDARD.decode(
            response
                .post_form()?
                .value("SAMLResponse")
                .ok_or("missing SAMLResponse")?,
        )?,
    )?;
    assert!(xml.contains("EncryptedAssertion"));
    assert!(!xml.contains(MFA));
    let session = sp.finish_sso(
        &idp_descriptor,
        &started.pending,
        response_input(&response)?,
        post_validation(&mut Default::default()),
    )?;
    assert_eq!(
        session
            .authn_statements()
            .first()
            .map(AuthnStatement::authn_context)
            .and_then(|context| context.class_reference())
            .map(AuthnContextReference::uri),
        Some(MFA)
    );
    Ok(())
}

#[test]
fn provider_name_must_be_xml_text_with_a_non_whitespace_character(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp, sp_descriptor, idp_descriptor) = parties()?;
    for provider_name in ["invalid\0name", "", " \t\r\n"] {
        assert!(
            matches!(
                sp.start_sso(
                    &idp_descriptor,
                    StartSso::post().provider_name(provider_name)
                ),
                Err(SamlError::Invalid(_))
            ),
            "{provider_name:?}"
        );
    }
    let started = sp.start_sso(&idp_descriptor, StartSso::post().provider_name("\u{a0}"))?;
    let received = idp.receive_sso(
        &sp_descriptor,
        request_input(&started.outbound)?,
        validation(),
    )?;
    assert_eq!(received.message().provider_name(), Some("\u{a0}"));
    Ok(())
}

#[test]
fn request_signature_covers_the_requested_context_for_all_bindings(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp, sp_descriptor, idp_descriptor) = parties()?;
    for start in [
        StartSso::redirect(),
        StartSso::post(),
        StartSso::simple_sign(),
    ] {
        let started = sp.start_sso(
            &idp_descriptor,
            start.requested_authn_context(RequestedAuthnContext::try_new(
                AuthnContextComparison::Exact,
                vec![AuthnContextReference::class(MFA)?],
            )?),
        )?;
        let xml = request_xml(&started.outbound)?.replace(MFA, "urn:example:weaker");
        let (input, broken) = match started.outbound.delivery() {
            OutboundDelivery::Redirect(url) => {
                let original = url::Url::parse(url)?;
                let redirected = saml_rs::binding::build_redirect_url(
                    SSO,
                    saml_rs::constants::ParserType::SamlRequest,
                    &xml,
                    None,
                )?;
                let mut redirected = url::Url::parse(&redirected)?;
                for (name, value) in original
                    .query_pairs()
                    .filter(|(name, _)| name == "SigAlg" || name == "Signature")
                {
                    redirected.query_pairs_mut().append_pair(&name, &value);
                }
                (
                    Inbound::redirect(redirected.query().ok_or("missing query")?),
                    SignatureVerificationReason::BindingSignature,
                )
            }
            OutboundDelivery::PostForm(form) => {
                let fields = form
                    .fields()
                    .iter()
                    .map(|field| {
                        if field.name() == "SAMLRequest" {
                            FormField::new("SAMLRequest", STANDARD.encode(xml.as_bytes()))
                        } else {
                            field.clone()
                        }
                    })
                    .collect();
                if form.value("SigAlg").is_some() {
                    (
                        Inbound::simple_sign(fields),
                        SignatureVerificationReason::BindingSignature,
                    )
                } else {
                    (
                        Inbound::post(fields),
                        SignatureVerificationReason::ReferenceDigest,
                    )
                }
            }
            OutboundDelivery::SoapRequest(_) | OutboundDelivery::SoapResponse(_) => {
                return Err("an AuthnRequest is not sent over SOAP".into())
            }
        };
        let result = idp.receive_sso(&sp_descriptor, input, validation());
        assert!(
            matches!(
                result,
                Err(SamlError::SignatureVerification { reason }) if reason == broken
            ),
            "expected {broken:?}, got {result:?}"
        );
    }
    Ok(())
}

#[test]
fn a_received_relative_reference_is_exposed_and_another_reference_answers_the_request(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp, sp_descriptor, idp_descriptor) = parties()?;
    let started = sp.start_sso(
        &idp_descriptor,
        StartSso::post().requested_authn_context(RequestedAuthnContext::try_new(
            AuthnContextComparison::Exact,
            vec![
                AuthnContextReference::class(MFA)?,
                AuthnContextReference::class(
                    authn_context_class_ref::PASSWORD_PROTECTED_TRANSPORT,
                )?,
            ],
        )?),
    )?;
    let xml = request_xml(&started.outbound)?.replace(MFA, "relative-context");
    let document = parse_document(&xml, saml_rs::XmlLimits::default())?;
    let signature = document
        .root
        .children
        .iter()
        .find(|child| child.local_name == "Signature")
        .ok_or("missing request signature")?;
    let unsigned = format!("{}{}", &xml[..signature.start], &xml[signature.end..]);
    let signed = sign_saml_xml(
        &unsigned,
        true,
        &read_private_key(KEY, None)?,
        CERT,
        RSA_SHA256,
        &[],
        None,
    )?;
    let received = idp.receive_sso(
        &sp_descriptor,
        Inbound::post(vec![FormField::new(
            "SAMLRequest",
            STANDARD.encode(signed.as_bytes()),
        )]),
        validation(),
    )?;
    let requested = received
        .message()
        .requested_authn_context()
        .ok_or("missing context")?;
    assert_eq!(requested.references()[0].uri(), "relative-context");
    for options in [
        StartSso::post().requested_authn_context(requested.clone()),
        StartSso::post().require_exact_authn_context(requested.clone()),
    ] {
        assert!(matches!(
            sp.start_sso(&idp_descriptor, options),
            Err(SamlError::Invalid(_))
        ));
    }
    let response = idp.respond_sso(
        &sp_descriptor,
        &received,
        SsoAssertion::new(NameId::new("alice"), SystemTime::now())
            .authn_context(requested.references()[0].clone()),
        RespondSso::post(),
    );
    assert!(
        matches!(response, Err(SamlError::Invalid(_))),
        "{response:?}"
    );
    idp.respond_sso(
        &sp_descriptor,
        &received,
        SsoAssertion::new(NameId::new("alice"), SystemTime::now())
            .authn_context(requested.references()[1].clone()),
        RespondSso::post(),
    )?;
    Ok(())
}

#[test]
fn signed_scoping_preserves_provider_and_requester_order() -> Result<(), Box<dyn std::error::Error>>
{
    use saml_rs::{IdpEntry, Scoping};
    let (sp, idp, sp_descriptor, idp_descriptor) = parties()?;
    let mut first = IdpEntry::new(EntityId::try_new("urn:z")?);
    first.name = Some(PROVIDER.into());
    first.loc = Some(DECLARATION.into());
    let mut scope = Scoping {
        idp_list: vec![first, IdpEntry::new(EntityId::try_new("urn:a")?)],
        get_complete: Some("https://example.org/list".into()),
        requester_ids: vec![EntityId::try_new("urn:y")?, EntityId::try_new("urn:b")?],
        ..Scoping::default()
    };
    for (start, count) in [
        (StartSso::post(), Some(0)),
        (StartSso::redirect(), None),
        (StartSso::simple_sign(), Some(2)),
    ] {
        scope.proxy_count = count;
        let started = sp.start_sso(&idp_descriptor, start.scoping(scope.clone()))?;
        let xml = request_xml(&started.outbound)?;
        assert_eq!(xml.contains("ProxyCount="), count.is_some());
        let received = idp.receive_sso(
            &sp_descriptor,
            request_input(&started.outbound)?,
            validation(),
        )?;
        assert_eq!(received.message().scoping()?, Some(&scope));
    }
    Ok(())
}

#[test]
fn scoping_rejects_incomplete_lists_and_invalid_provider_names() -> Result<(), SamlError> {
    let (sp, _, _, idp) = parties()?;
    let mut scope = saml_rs::Scoping {
        get_complete: Some("https://example.org/list".into()),
        ..saml_rs::Scoping::default()
    };
    assert!(matches!(
        sp.start_sso(&idp, StartSso::post().scoping(scope.clone())),
        Err(SamlError::Invalid(_))
    ));
    for name in ["invalid\0name", " \t"] {
        let mut entry = saml_rs::IdpEntry::new(EntityId::try_new(IDP)?);
        entry.name = Some(name.into());
        scope.idp_list = vec![entry];
        assert!(
            matches!(
                sp.start_sso(&idp, StartSso::post().scoping(scope.clone())),
                Err(SamlError::Invalid(_))
            ),
            "{name:?}"
        );
    }
    Ok(())
}
