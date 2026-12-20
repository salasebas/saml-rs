#[cfg(not(crypto))]
#[path = "common/policies_without_crypto.rs"]
mod policies_without_crypto;

use saml_rs::{
    AttributeAuthority, AttributeQuery, AttributeQueryOutcome, EntityId, MetadataTrustPolicy,
    NameId, ResourceLimit, SamlError, ServiceProvider, SoapChannel, SoapFault, SoapFaultCode,
    SoapRequest, SoapResponse, TimeWindowField, XmlLimits,
};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime};

const METADATA: &str = r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://aa.example">
<AttributeAuthorityDescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
<AttributeService Binding="urn:oasis:names:tc:SAML:2.0:bindings:SOAP" Location="https://aa.example:8443/query"/>
</AttributeAuthorityDescriptor></EntityDescriptor>"#;
const MAIL: &str = "urn:oid:0.9.2342.19200300.100.1.3";
const GIVEN: &str = "urn:oid:2.5.4.42";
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
fn query_many_matches_by_name_and_rejects_ambiguous_releases(
) -> Result<(), Box<dyn std::error::Error>> {
    let aa = authority(METADATA)?;
    let requester = EntityId::try_new("https://sp.example")?;
    let build = |names: &[&str]| aa.query_many(requester.clone(), subject(), names, NOW);
    for names in [
        &[][..],
        &[MAIL, MAIL],
        &[MAIL, "relative"],
        &[MAIL, "urn:a\tb"],
    ] {
        assert!(matches!(build(names), Err(SamlError::Invalid(_))));
    }
    let names = [MAIL, GIVEN];
    let channel = SoapChannel::mutually_authenticated_confidential();
    let given = format!(
        r#"<Attribute Name="{GIVEN}" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri"><AttributeValue>Alice</AttributeValue></Attribute>"#
    );
    let query = build(&names)?;
    let xml = response(query.request())?.replace(
        "<AttributeStatement>",
        &format!("<AttributeStatement>{given}"),
    );
    let reply = SoapResponse::try_new(&xml)?;
    let attrs = query.finish(reply.envelope(), channel, NOW)?;
    assert_eq!(
        attrs
            .iter()
            .map(saml_rs::Attribute::name)
            .collect::<Vec<_>>(),
        names
    );
    assert_eq!(
        attrs.as_slice()[0].text_values()?,
        ["a@example.org", "b@example.org"]
    );
    for extra in [
        given.replace(GIVEN, MAIL),
        given.replace(GIVEN, "urn:other"),
        given.replace("attrname-format:uri", "attrname-format:basic"),
        given.replace(
            r#" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri""#,
            "",
        ),
        given.repeat(2),
    ] {
        let query = build(&names)?;
        let xml = response(query.request())?.replace(
            "</AttributeStatement>",
            &format!("{extra}</AttributeStatement>"),
        );
        let reply = SoapResponse::try_new(&xml)?;
        assert!(matches!(
            query.finish(reply.envelope(), channel, NOW),
            Err(SamlError::ProtocolProfile(_))
        ));
    }
    let query = build(&names)?;
    let xml = response(query.request())?;
    let (before, rest) = xml
        .split_once("<AttributeStatement>")
        .ok_or("missing statement")?;
    let (_, after) = rest
        .split_once("</AttributeStatement>")
        .ok_or("missing statement end")?;
    let reply = SoapResponse::try_new(&format!("{before}<AttributeStatement/>{after}"))?;
    assert!(matches!(
        query.finish(reply.envelope(), channel, NOW),
        Err(SamlError::ProtocolProfile(_))
    ));
    Ok(())
}

#[test]
fn generated_query_preserves_xml_limits_and_character_checks(
) -> Result<(), Box<dyn std::error::Error>> {
    let aa = authority(METADATA)?;
    let requester = EntityId::try_new("https://sp.example")?;
    let build = |subject| aa.query(requester.clone(), subject, MAIL, NOW);
    let maximum = XmlLimits::default().max_attribute_value_bytes;
    let oversized = format!("urn:{}", "x".repeat(maximum - 3));
    assert!(matches!(
        aa.query_many(requester.clone(), subject(), &[MAIL, &oversized], NOW),
        Err(SamlError::LimitExceeded {
            limit: ResourceLimit::XmlAttributeValueBytes,
            ..
        })
    ));
    let escaped: Vec<_> = (0..16)
        .map(|i| format!("urn:{i}:{}", "&".repeat(maximum - 8)))
        .collect();
    let names: Vec<_> = escaped.iter().map(String::as_str).collect();
    assert!(matches!(
        aa.query_many(requester.clone(), subject(), &names, NOW),
        Err(SamlError::LimitExceeded {
            limit: ResourceLimit::XmlBytes,
            ..
        })
    ));
    build(NameId::new("alice").with_name_qualifier("&".repeat(maximum)))?;
    assert!(matches!(
        build(NameId::new("alice").with_name_qualifier("x".repeat(maximum + 1))),
        Err(SamlError::LimitExceeded {
            limit: ResourceLimit::XmlAttributeValueBytes,
            maximum: actual,
            ..
        }) if actual == maximum
    ));
    assert!(matches!(
        build(NameId::new("alice\0")),
        Err(SamlError::Xml { message, .. }) if message.contains("U+0000")
    ));
    Ok(())
}

#[test]
fn soap_fault_is_not_a_query_response() -> Result<(), Box<dyn std::error::Error>> {
    let fault = SoapFault::new(SoapFaultCode::Server);
    assert!(matches!(
        query()?.finish(fault.envelope(), SoapChannel::mutually_authenticated_confidential(), NOW),
        Err(SamlError::ProtocolProfile(message)) if message == "expected an AttributeQuery Response"
    ));
    Ok(())
}

#[test]
fn distinguishes_received_faults_from_invalid_replies() -> Result<(), Box<dyn std::error::Error>> {
    use saml_rs::ReceivedSoapFaultCode;
    let channel = SoapChannel::mutually_authenticated_confidential();
    let fault = SoapFault::new(SoapFaultCode::Server);
    let xml = fault.envelope();
    assert!(matches!(
        query()?.finish_with_fault(xml, SoapChannel::unattested(), NOW),
        Err(SamlError::SoapChannelProtection)
    ));
    assert!(matches!(
        query()?.finish_with_fault(xml, channel, NOW)?,
        AttributeQueryOutcome::Fault(ReceivedSoapFaultCode::Standard(SoapFaultCode::Server))
    ));
    let aa = authority(METADATA)?;
    let sp = sp(NOW)?;
    let peer = sp.attribute_authority(&aa);
    let many = || peer.query_many(subject(), &[MAIL, GIVEN]);
    assert!(matches!(
        many()?.finish_with_fault(xml, SoapChannel::unattested()),
        Err(SamlError::SoapChannelProtection)
    ));
    assert!(matches!(
        many()?.finish_with_fault(xml, channel)?,
        saml_rs::MultiAttributeQueryOutcome::Fault(ReceivedSoapFaultCode::Standard(
            SoapFaultCode::Server
        ))
    ));
    let vendor = xml
        .replace("<soap:Envelope ", r#"<soap:Envelope xmlns:v="urn:vendor" "#)
        .replace("soap:Server", "v:Busy");
    assert!(matches!(
        query()?.finish_with_fault(&vendor, channel, NOW)?,
        AttributeQueryOutcome::Fault(ReceivedSoapFaultCode::Extension { namespace, local_name, .. })
            if namespace == "urn:vendor" && local_name == "Busy"
    ));
    let malformed = xml.replace("soap:Server", "unknown:Busy");
    assert!(matches!(
        query()?.finish_with_fault(&malformed, channel, NOW),
        Err(SamlError::Xml { .. })
    ));
    assert!(matches!(
        query()?.finish(&malformed, channel, NOW),
        Err(SamlError::ProtocolProfile(_))
    ));
    let mixed = xml.replace(
        "</soap:Body>",
        r#"<Response xmlns="urn:oasis:names:tc:SAML:2.0:protocol"/></soap:Body>"#,
    );
    assert!(matches!(
        query()?.finish_with_fault(&mixed, channel, NOW),
        Err(SamlError::SoapEnvelope {
            fault: SoapFaultCode::Client,
            ..
        })
    ));
    Ok(())
}

#[test]
fn typed_completion_checks_the_response_before_returning_attributes(
) -> Result<(), Box<dyn std::error::Error>> {
    let channel = SoapChannel::mutually_authenticated_confidential();
    let original = query()?;
    let reply = SoapResponse::try_new(&response(original.request())?)?;
    assert!(matches!(
        query()?.finish_with_fault(reply.envelope(), channel, NOW),
        Err(SamlError::InResponseToMismatch { .. })
    ));
    let AttributeQueryOutcome::Response(Some(mail)) =
        original.finish_with_fault(reply.envelope(), channel, NOW)?
    else {
        return Err("expected mail".into());
    };
    assert_eq!(mail.text_values()?, ["a@example.org", "b@example.org"]);
    let empty = query()?;
    let reply = empty_response(empty.request())?;
    assert!(matches!(
        empty.finish_with_fault(reply.envelope(), channel, NOW)?,
        AttributeQueryOutcome::Response(None)
    ));
    let denied = query()?;
    let reply = SoapResponse::try_new(
        &response(denied.request())?.replace("status:Success", "status:Responder"),
    )?;
    assert!(matches!(
        denied.finish_with_fault(reply.envelope(), channel, NOW),
        Err(SamlError::StatusNotSuccess { .. })
    ));
    Ok(())
}

#[test]
fn query_requires_a_protocol_status() -> Result<(), Box<dyn std::error::Error>> {
    let query = query()?;
    let xml = response(query.request())?.replace("p:Status", "Status");
    let reply = SoapResponse::try_new(&xml)?;
    assert!(matches!(
        query.finish(
            reply.envelope(),
            SoapChannel::mutually_authenticated_confidential(),
            NOW
        ),
        Err(SamlError::StatusMissing)
    ));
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
    let fault_sp = sp(NOW + Duration::from_secs(1))?;
    let pending = fault_sp.attribute_authority(&aa).query(subject(), MAIL)?;
    let fault = SoapFault::new(SoapFaultCode::Server);
    assert!(matches!(
        pending.finish_with_fault(
            fault.envelope(),
            SoapChannel::mutually_authenticated_confidential()
        ),
        Err(SamlError::TimeWindowInvalid {
            field: TimeWindowField::MetadataValidUntil,
            ..
        })
    ));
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

#[cfg(crypto)]
#[test]
#[ignore = "run uv run --python 3.12 interop/attribute_query.py"]
fn pysaml2_over_mutual_tls() -> Result<(), Box<dyn std::error::Error>> {
    use std::{env, fs};
    let dir = env::var("AA_DIR")?;
    let endpoint = env::var("AA_ENDPOINT")?;
    let cert = fs::read_to_string(format!("{dir}/signing.pem"))?;
    let base64 = cert
        .lines()
        .filter(|s| !s.starts_with('-'))
        .collect::<String>();
    let metadata = METADATA.replace("https://aa.example:8443/query", &endpoint)
        .replace("<AttributeService", &format!(r##"<KeyDescriptor use="signing"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data><X509Certificate>{base64}</X509Certificate></X509Data></KeyInfo></KeyDescriptor><AttributeService"##));
    let aa = authority(&metadata)?;
    let sp = ServiceProvider::builder("https://sp.example")
        .acs_post("https://sp.example/acs")
        .build()?;
    let query = sp
        .attribute_authority(&aa)
        .query(NameId::new("alice"), MAIL)?;
    let xml = post(&dir, query.request())?;
    let channel = SoapChannel::mutually_authenticated_confidential();
    let other = sp
        .attribute_authority(&aa)
        .query(NameId::new("alice"), MAIL)?;
    assert!(matches!(
        other.finish(&xml, channel),
        Err(SamlError::InResponseToMismatch { .. })
    ));
    let mail = query.finish(&xml, channel)?.ok_or("missing mail")?;
    assert_eq!(mail.text_values()?, ["a@example.org", "b@example.org"]);

    let empty = sp
        .attribute_authority(&aa)
        .query(NameId::new("bob"), MAIL)?;
    let reply = post(&dir, empty.request())?;
    assert!(empty.finish(&reply, channel)?.is_none());

    let denied = sp
        .attribute_authority(&aa)
        .query(NameId::new("denied"), MAIL)?;
    let reply = post(&dir, denied.request())?;
    assert!(
        matches!(denied.finish(&reply, channel), Err(SamlError::StatusNotSuccess { status, .. }) if status.top_level().as_uri() == "urn:oasis:names:tc:SAML:2.0:status:Responder")
    );

    let peer = sp.attribute_authority(&aa);
    let names = [MAIL, GIVEN];
    let mail = (MAIL, &["a@example.org", "b@example.org"][..]);
    let given = (GIVEN, &["Alice"][..]);
    for (subject, expected) in [
        ("both", &[mail, given][..]),
        ("mail-only", &[mail]),
        ("given-only", &[given]),
        ("neither", &[]),
    ] {
        let query = peer.query_many(NameId::new(subject), &names)?;
        let reply = post(&dir, query.request())?;
        let released = query.finish(&reply, channel)?;
        assert_eq!(released.as_slice().len(), expected.len(), "{subject}");
        for (attribute, (name, values)) in released.iter().zip(expected) {
            assert_eq!(attribute.name(), *name, "{subject}");
            assert_eq!(attribute.text_values()?, *values, "{subject}");
        }
    }

    let denied = peer.query_many(NameId::new("both-denied"), &names)?;
    let reply = post(&dir, denied.request())?;
    assert!(
        matches!(denied.finish(&reply, channel), Err(SamlError::StatusNotSuccess { status, .. }) if status.top_level().as_uri() == "urn:oasis:names:tc:SAML:2.0:status:Responder")
    );

    let query = aa.query_many(
        EntityId::try_new("https://sp.example")?,
        NameId::new("both"),
        &names,
        SystemTime::now(),
    )?;
    let reply = post(&dir, query.request())?.replace("Alice", "Eve");
    assert!(matches!(
        query.finish(&reply, channel, SystemTime::now()),
        Err(SamlError::SignatureVerification {
            reason: saml_rs::SignatureVerificationReason::ReferenceDigest,
            ..
        })
    ));

    let now = SystemTime::now();
    let late = aa.query(
        EntityId::try_new("https://sp.example")?,
        NameId::new("alice"),
        MAIL,
        now,
    )?;
    let reply = post(&dir, late.request())?;
    assert!(
        matches!(late.finish(&reply, channel, now + Duration::from_secs(7200)), Err(SamlError::ProtocolProfile(reason)) if reason == "query assertion outside its time window")
    );
    Ok(())
}

#[cfg(crypto)]
fn post(dir: &str, request: &SoapRequest) -> Result<String, Box<dyn std::error::Error>> {
    use std::process::Command;

    let mut curl = Command::new("curl");
    curl.current_dir(dir).args([
        "-q",
        "--noproxy",
        "*",
        "--fail",
        "--silent",
        "--show-error",
        "--max-time",
        "10",
        "--cacert",
        "server.pem",
        "--cert",
        "client.pem",
        "--key",
        "client.key",
    ]);
    for header in request.headers() {
        curl.arg("-H")
            .arg(format!("{}: {}", header.name(), header.value()));
    }
    let output = curl
        .args([
            "--data-binary",
            request.envelope(),
            request.endpoint().as_str(),
        ])
        .output()?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let xml = String::from_utf8(output.stdout)?;
    let doc = roxmltree::Document::parse(&xml)?;
    let response = doc
        .descendants()
        .find(|n| n.has_tag_name(("urn:oasis:names:tc:SAML:2.0:protocol", "Response")))
        .ok_or("missing response")?;
    assert!(response
        .children()
        .any(|n| n.has_tag_name(("http://www.w3.org/2000/09/xmldsig#", "Signature"))));
    Ok(xml)
}

#[cfg(not(crypto))]
#[test]
fn refuses_a_signature_without_crypto() -> Result<(), Box<dyn std::error::Error>> {
    let query = query()?;
    let xml = response(query.request())?.replace(
        "<Subject>",
        r##"<Signature xmlns="http://www.w3.org/2000/09/xmldsig#"/><Subject>"##,
    );
    let reply = SoapResponse::try_new(&xml)?;
    assert!(
        matches!(query.finish(reply.envelope(), SoapChannel::mutually_authenticated_confidential(), NOW), Err(SamlError::Unsupported(reason)) if reason.contains("crypto provider"))
    );
    Ok(())
}
