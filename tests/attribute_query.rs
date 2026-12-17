#[cfg(not(crypto))]
#[path = "common/policies_without_crypto.rs"]
mod policies_without_crypto;

use saml_rs::{
    AttributeAuthority, AttributeQuery, EntityId, MetadataTrustPolicy, NameId, SamlError,
    ServiceProvider, SoapChannel, SoapRequest, SoapResponse, TimeWindowField,
};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime};

const METADATA: &str = r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://aa.example">
<AttributeAuthorityDescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
<AttributeService Binding="urn:oasis:names:tc:SAML:2.0:bindings:SOAP" Location="https://aa.example:8443/query"/>
</AttributeAuthorityDescriptor></EntityDescriptor>"#;
const MAIL: &str = "urn:oid:0.9.2342.19200300.100.1.3";
const NOW: SystemTime = SystemTime::UNIX_EPOCH;

fn authority(metadata: &str) -> Result<AttributeAuthority, SamlError> {
    AttributeAuthority::from_metadata_xml(
        EntityId::try_new("https://aa.example")?,
        metadata,
        MetadataTrustPolicy::Unverified,
    )
}

fn sp(received_at: SystemTime) -> Result<ServiceProvider, SamlError> {
    let sent = AtomicBool::new(false);
    let builder = ServiceProvider::builder("https://sp.example")
        .acs_post("https://sp.example/acs")
        .into_config_builder()?;
    #[cfg(not(crypto))]
    let builder = builder.validation(policies_without_crypto::sp_validation_without_crypto());
    let sp = ServiceProvider::new(builder.build()?);
    Ok(sp.with_clock(move || {
        if sent.swap(true, Ordering::Relaxed) {
            received_at
        } else {
            NOW
        }
    }))
}

fn subject() -> NameId {
    NameId::new("a&b").with_name_qualifier("school")
}

fn query() -> Result<AttributeQuery, SamlError> {
    authority(METADATA)?.query(
        EntityId::try_new("https://sp.example")?,
        subject(),
        MAIL,
        NOW,
    )
}

fn response(request: &SoapRequest) -> Result<String, Box<dyn std::error::Error>> {
    let doc = roxmltree::Document::parse(request.envelope())?;
    let id = doc
        .descendants()
        .find(|n| n.has_tag_name(("urn:oasis:names:tc:SAML:2.0:protocol", "AttributeQuery")))
        .and_then(|n| n.attribute("ID"))
        .ok_or("missing query ID")?;
    Ok(format!(
        r#"<p:Response xmlns:p="urn:oasis:names:tc:SAML:2.0:protocol" xmlns="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r" Version="2.0" IssueInstant="1970-01-01T00:00:00Z" InResponseTo="{id}">
<Issuer>https://aa.example</Issuer><p:Status><p:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></p:Status>
<Assertion ID="_a" Version="2.0" IssueInstant="1970-01-01T00:00:00Z">
<Issuer>https://aa.example</Issuer><Subject><NameID NameQualifier="school">a&amp;b</NameID></Subject>
<Conditions NotOnOrAfter="1970-01-01T00:01:00Z"><AudienceRestriction><Audience>https://sp.example</Audience></AudienceRestriction></Conditions>
<AttributeStatement><Attribute Name="{MAIL}" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri"><AttributeValue>a@example.org</AttributeValue><AttributeValue>b@example.org</AttributeValue></Attribute></AttributeStatement>
</Assertion></p:Response>"#
    ))
}

#[test]
fn asks_for_one_attribute_and_reads_both_values() -> Result<(), Box<dyn std::error::Error>> {
    let sp = sp(NOW)?;
    let aa = authority(METADATA)?;
    let query = sp.attribute_authority(&aa).query(subject(), MAIL)?;
    assert_eq!(
        query.request().endpoint().as_str(),
        "https://aa.example:8443/query"
    );
    let doc = roxmltree::Document::parse(query.request().envelope())?;
    let message = doc
        .descendants()
        .find(|n| n.has_tag_name("AttributeQuery"))
        .ok_or("missing query")?;
    assert_eq!(
        message.attribute("IssueInstant"),
        Some("1970-01-01T00:00:00Z")
    );
    assert_eq!(
        message
            .children()
            .find(|n| n.has_tag_name("Issuer"))
            .and_then(|n| n.text()),
        Some("https://sp.example")
    );
    let attrs: Vec<_> = doc
        .descendants()
        .filter(|n| n.has_tag_name(("urn:oasis:names:tc:SAML:2.0:assertion", "Attribute")))
        .collect();
    assert_eq!(attrs.len(), 1);
    assert_eq!(attrs[0].attribute("Name"), Some(MAIL));
    assert_eq!(
        doc.descendants()
            .find(|n| n.has_tag_name("NameID"))
            .and_then(|n| n.text()),
        Some("a&b")
    );
    let reply = SoapResponse::try_new(&response(query.request())?)?;
    let mail = query
        .finish(
            reply.envelope(),
            SoapChannel::mutually_authenticated_confidential(),
        )?
        .ok_or("missing mail")?;
    assert_eq!(mail.text_values()?, ["a@example.org", "b@example.org"]);
    Ok(())
}

#[test]
fn requires_authenticated_exchange_and_original_request() -> Result<(), Box<dyn std::error::Error>>
{
    let sp = sp(NOW)?;
    let aa = authority(METADATA)?;
    let original = sp.attribute_authority(&aa).query(subject(), MAIL)?;
    let reply = SoapResponse::try_new(&response(original.request())?)?;
    assert!(matches!(
        original.finish(reply.envelope(), SoapChannel::unattested()),
        Err(SamlError::SoapChannelProtection)
    ));
    assert!(matches!(
        query()?.finish(
            reply.envelope(),
            SoapChannel::mutually_authenticated_confidential(),
            NOW
        ),
        Err(SamlError::InResponseToMismatch { .. })
    ));
    Ok(())
}

#[test]
fn rejects_unrelated_or_expired_attributes() -> Result<(), Box<dyn std::error::Error>> {
    for (field, wrong) in [
        ("a&amp;b", "mallory"),
        ("school", "other"),
        (
            "https://aa.example</Issuer><p:Status>",
            "https://other.example</Issuer><p:Status>",
        ),
        (
            "https://aa.example</Issuer><Subject>",
            "https://other.example</Issuer><Subject>",
        ),
        ("https://sp.example", "https://other.example"),
        ("00:01:00", "00:00:00"),
        (MAIL, "urn:other"),
        ("attrname-format:uri", "attrname-format:basic"),
        (
            r#" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri""#,
            "",
        ),
        ("attrname-format:uri", "attrname-format:unspecified"),
        (
            "</Subject>",
            r#"<SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><SubjectConfirmationData Recipient="https://sp.example" InResponseTo="_other"/></SubjectConfirmation></Subject>"#,
        ),
    ] {
        let query = query()?;
        let reply = SoapResponse::try_new(&response(query.request())?.replace(field, wrong))?;
        assert!(
            matches!(
                query.finish(
                    reply.envelope(),
                    SoapChannel::mutually_authenticated_confidential(),
                    NOW
                ),
                Err(SamlError::ProtocolProfile(_))
            ),
            "{field}"
        );
    }
    Ok(())
}

#[test]
fn requires_trusted_metadata_and_a_saml2_authority_service() -> Result<(), SamlError> {
    let entity = EntityId::try_new("https://aa.example")?;
    for xml in [
        METADATA.replace("AttributeAuthorityDescriptor", "IDPSSODescriptor"),
        METADATA.replace("2.0:protocol", "1.0:protocol"),
        METADATA.replace("https://aa.example:8443", "http://aa.example:8443"),
        METADATA.replace("bindings:SOAP", "bindings:HTTP-POST"),
    ] {
        assert!(matches!(
            AttributeAuthority::from_metadata_xml(
                entity.clone(),
                &xml,
                MetadataTrustPolicy::Unverified
            ),
            Err(SamlError::MissingMetadata(_))
        ));
    }
    #[cfg(crypto)]
    assert!(matches!(
        AttributeAuthority::from_metadata_xml(
            entity,
            METADATA,
            MetadataTrustPolicy::RequireSignature {
                trusted_certificates: &[]
            }
        ),
        Err(SamlError::SignatureMissing)
    ));
    Ok(())
}

#[test]
fn accepts_authority_confirmation_and_distinguishes_no_release(
) -> Result<(), Box<dyn std::error::Error>> {
    let channel = SoapChannel::mutually_authenticated_confidential();
    let shib = query()?;
    let xml = response(shib.request())?.replace("</Subject>",r#"<SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:sender-vouches"/></Subject>"#);
    let soap = SoapResponse::try_new(&xml)?;
    assert!(shib.finish(soap.envelope(), channel, NOW)?.is_some());
    let sp = sp(NOW)?;
    let aa = authority(METADATA)?;
    let withheld = sp.attribute_authority(&aa).query(subject(), MAIL)?;
    let soap = empty_response(withheld.request())?;
    assert_eq!(withheld.finish(soap.envelope(), channel)?, None);
    Ok(())
}

fn empty_response(request: &SoapRequest) -> Result<SoapResponse, Box<dyn std::error::Error>> {
    let xml = response(request)?;
    let (status, _) = xml.split_once("<Assertion ").ok_or("no assertion")?;
    Ok(SoapResponse::try_new(&format!("{status}</p:Response>"))?)
}

#[test]
fn authority_metadata_can_expire_while_the_query_is_in_flight(
) -> Result<(), Box<dyn std::error::Error>> {
    let aa = authority(&METADATA.replace(
        "entityID=",
        r#"validUntil="1970-01-01T00:00:01Z" entityID="#,
    ))?;
    let sp = sp(NOW + Duration::from_secs(1))?;
    let peer = sp.attribute_authority(&aa);
    let query = peer.query(subject(), MAIL)?;
    let reply = SoapResponse::try_new(&response(query.request())?)?;
    assert!(matches!(
        query.finish(
            reply.envelope(),
            SoapChannel::mutually_authenticated_confidential()
        ),
        Err(SamlError::TimeWindowInvalid {
            field: TimeWindowField::MetadataValidUntil,
            ..
        })
    ));
    assert!(matches!(
        peer.query(subject(), MAIL),
        Err(SamlError::TimeWindowInvalid {
            field: TimeWindowField::MetadataValidUntil,
            ..
        })
    ));
    Ok(())
}

#[test]
fn an_empty_query_response_still_requires_a_valid_provider_clock(
) -> Result<(), Box<dyn std::error::Error>> {
    let before_year_one = NOW - Duration::from_secs(62_200_000_000);
    let sp = sp(before_year_one)?;
    let aa = authority(METADATA)?;
    let query = sp.attribute_authority(&aa).query(subject(), MAIL)?;
    let soap = empty_response(query.request())?;
    assert!(matches!(
        query.finish(soap.envelope(), SoapChannel::mutually_authenticated_confidential()),
        Err(SamlError::Invalid(message)) if message.contains("provider clock")
    ));
    Ok(())
}

#[test]
fn rejects_reserved_name_id_format_after_whitespace_collapse() -> Result<(), SamlError> {
    let aa = authority(METADATA)?;
    let subject = NameId::new("alice").with_format(saml_rs::NameIdFormat::Custom(
        " urn:oasis:names:tc:SAML:2.0:nameid-format:encrypted ".into(),
    ));
    assert!(matches!(
        aa.query(EntityId::try_new("https://sp.example")?, subject, MAIL, NOW),
        Err(SamlError::Invalid(_))
    ));
    Ok(())
}
