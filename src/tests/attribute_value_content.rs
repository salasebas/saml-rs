//! SAML Core §2.7.3.1.1: an `AttributeValue` is `xs:anyType`, so it holds
//! text, element content, or, with `xsi:nil`, a null value. XML Schema Part 1
//! §3.3.4 requires a nilled element to be empty.
#![cfg(crypto)]

use std::time::SystemTime;

use super::identifier_formats::{accept_peer_attribute_statement, alice, exchange, respond};
use crate::xml::dom::{parse_standalone_element, XmlLimits};
use saml_rs::metadata::{generate_sp_metadata, Endpoint, SpMetadataInput};
use saml_rs::{
    Attribute, AttributeNameFormat, AttributeScopePolicy, AttributeValue, Attributes, EntityId,
    NameId, NameIdFormat, RespondSso, SamlError, SsoAssertion, SsoSession,
};

const IDP_ENTITY_ID: &str = "https://idp.example.com/metadata";
const SP_ENTITY_ID: &str = "https://sp.example.com/metadata";
const EPTID: &str = "urn:oid:1.3.6.1.4.1.5923.1.1.1.10";
const URI: &str = "urn:oasis:names:tc:SAML:2.0:attrname-format:uri";
const PERSISTENT: &str = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent";
const XSI: &str = "http://www.w3.org/2001/XMLSchema-instance";
const SUBJECT_ID: &str = "urn:oasis:names:tc:SAML:attribute:subject-id";
const PAIRWISE_ID: &str = "urn:oasis:names:tc:SAML:attribute:pairwise-id";

fn statement(attributes: &str) -> String {
    format!("<saml:AttributeStatement>{attributes}</saml:AttributeStatement>")
}

fn attribute(name: &str, values: &[&str]) -> String {
    format!(
        "<saml:Attribute Name=\"{name}\" NameFormat=\"{URI}\">{}</saml:Attribute>",
        values.concat()
    )
}

fn accept_values(values: &[&str]) -> Result<SsoSession, Box<dyn std::error::Error>> {
    accept_peer_attribute_statement(&statement(&attribute("role", values)))
}

fn values(session: &SsoSession, name: &str) -> Result<Vec<AttributeValue>, String> {
    Ok(session
        .attributes()
        .by_name(name)
        .next()
        .ok_or_else(|| format!("missing attribute {name}"))?
        .values()
        .to_vec())
}

fn targeted_id(value: &str) -> String {
    statement(&attribute(
        EPTID,
        &[&format!(
            "<saml:AttributeValue>\n  <saml:NameID Format=\"{PERSISTENT}\" \
             NameQualifier=\"{IDP_ENTITY_ID}\" SPNameQualifier=\"{SP_ENTITY_ID}\">{value}\
             </saml:NameID>\n</saml:AttributeValue>"
        )],
    ))
}

fn pseudonym(value: &str) -> NameId {
    NameId::new(value)
        .with_format(NameIdFormat::Persistent)
        .with_name_qualifier(IDP_ENTITY_ID)
        .with_sp_name_qualifier(SP_ENTITY_ID)
}

#[test]
fn text_lookups_enforce_cardinality_for_the_requested_name_and_format(
) -> Result<(), Box<dyn std::error::Error>> {
    let session = accept_peer_attribute_statement(&statement(
        r#"<saml:Attribute Name="mail" NameFormat="urn:example:other">
             <saml:AttributeValue>other@example.org</saml:AttributeValue>
           </saml:Attribute>
           <saml:Attribute Name="mail"><saml:AttributeValue>alice@example.org</saml:AttributeValue></saml:Attribute>
           <saml:Attribute Name="empty"><saml:AttributeValue/></saml:Attribute>
           <saml:Attribute Name="no-values"/>
           <saml:Attribute Name="nil"><saml:AttributeValue xsi:nil="true"/></saml:Attribute>
           <saml:Attribute Name="id"><saml:AttributeValue><saml:NameID>alice</saml:NameID></saml:AttributeValue></saml:Attribute>
           <saml:Attribute Name="xml"><saml:AttributeValue><x:Role xmlns:x="urn:example">admin</x:Role></saml:AttributeValue></saml:Attribute>
           <saml:Attribute Name="role"><saml:AttributeValue>staff</saml:AttributeValue></saml:Attribute>
           <saml:Attribute Name="role"><saml:AttributeValue>admin</saml:AttributeValue></saml:Attribute>"#,
    ))?;
    let attributes = session.attributes();
    let fields = attributes.in_format(&AttributeNameFormat::Unspecified);
    assert_eq!(fields.single_text("mail")?, Some("alice@example.org"));
    assert_eq!(fields.require_text("mail")?, "alice@example.org");
    assert_eq!(fields.require_text("empty")?, "");
    assert_eq!(fields.single_text("missing")?, None);
    assert!(matches!(
        fields.require_text("missing"),
        Err(SamlError::MissingAttribute { name, name_format: AttributeNameFormat::Unspecified, .. })
            if name == "missing"
    ));
    assert_eq!(
        attributes.single_text("mail", &AttributeNameFormat::Basic)?,
        None
    );
    assert_eq!(fields.single_text("empty")?, Some(""));
    assert_eq!(fields.text_values("mail")?, Some(vec!["alice@example.org"]));
    assert_eq!(fields.text_values("missing")?, None);
    assert_eq!(fields.text_values("no-values")?, Some(vec![]));
    assert_eq!(fields.text_values("empty")?, Some(vec![""]));
    assert_eq!(fields.text_values("role")?, Some(vec!["staff", "admin"]));
    assert!(
        matches!(fields.text_values("nil"), Err(SamlError::Invalid(message)) if message.contains("nil"))
    );
    for name in ["no-values", "nil", "id", "xml", "role"] {
        let result = fields.require_text(name);
        assert!(
            matches!(result, Err(SamlError::Invalid(ref message)) if message.contains(name)),
            "{name}: {result:?}"
        );
    }
    Ok(())
}

#[test]
fn text_lookups_reject_duplicate_attributes_in_a_local_collection() {
    let attributes = Attributes::new([
        Attribute::new("mail", [AttributeValue::new("alice@example.org")]),
        Attribute::new("mail", [AttributeValue::new("bob@example.org")])
            .with_name_format(AttributeNameFormat::Unspecified),
    ]);
    assert!(matches!(
        attributes.text_values("mail", &AttributeNameFormat::Unspecified),
        Err(SamlError::Invalid(message)) if message.contains("mail")
    ));
    let result = attributes.single_text("mail", &AttributeNameFormat::Unspecified);
    assert!(
        matches!(result, Err(SamlError::Invalid(ref message)) if message.contains("mail")),
        "{result:?}"
    );
    let fields = attributes.in_format(&AttributeNameFormat::Unspecified);
    assert!(matches!(
        fields.get("mail"),
        Err(SamlError::Invalid(message)) if message.contains("mail")
    ));
    assert!(matches!(
        fields.require_text("mail"),
        Err(SamlError::Invalid(message)) if message.contains("multiple attributes")
    ));
}

#[test]
fn lookups_keep_all_matches_in_order_and_separate_names_from_labels() {
    let attributes = Attributes::new([
        Attribute::new("uid", []).with_friendly_name("mail"),
        Attribute::new("mail", []),
        Attribute::new("mail", [AttributeValue::new("second")])
            .with_name_format(AttributeNameFormat::Basic)
            .with_friendly_name("mail"),
    ]);
    let all = attributes.as_slice();
    let named: Vec<_> = attributes.by_name("mail").collect();
    let labelled: Vec<_> = attributes.by_friendly_name("mail").collect();
    assert_eq!(named, [&all[1], &all[2]]);
    assert_eq!(labelled, [&all[0], &all[2]]);
    assert_eq!(attributes.first_value("mail"), None);
}

#[test]
fn service_provider_reads_a_name_id_value_as_that_name_id() -> Result<(), Box<dyn std::error::Error>>
{
    let alice = accept_peer_attribute_statement(&targeted_id("alice-pseudonym"))?;
    let bob = accept_peer_attribute_statement(&targeted_id("bob-pseudonym"))?;

    assert_eq!(
        values(&alice, EPTID)?,
        [AttributeValue::NameId(pseudonym("alice-pseudonym"))]
    );
    assert_eq!(
        values(&bob, EPTID)?,
        [AttributeValue::NameId(pseudonym("bob-pseudonym"))]
    );
    assert_eq!(
        alice
            .attributes()
            .first_value(EPTID)
            .map(AttributeValue::as_str),
        Some(None)
    );
    Ok(())
}

#[test]
fn service_provider_reads_a_null_value_apart_from_the_empty_string(
) -> Result<(), Box<dyn std::error::Error>> {
    let session = accept_values(&[
        "<saml:AttributeValue xsi:nil=\"true\"/>",
        "<saml:AttributeValue xsi:nil=\" 1 \"></saml:AttributeValue>",
        &format!("<saml:AttributeValue xmlns:i=\"{XSI}\" i:nil=\"true\"/>"),
        "<saml:AttributeValue/>",
        "<saml:AttributeValue xsi:nil=\"false\">staff</saml:AttributeValue>",
        "<saml:AttributeValue xmlns:x=\"urn:example\" x:nil=\"true\"/>",
        "<saml:AttributeValue xsi:type=\"xs:string\">admin</saml:AttributeValue>",
        "<saml:AttributeValue xmlns:i=\"http://www.w3.org/2001/XMLSchema-&#105;nstance\" i:nil=\"true\"/>",
        "<saml:AttributeValue xmlns:nil=\"true\" nil=\"true\"/>",
        "<saml:AttributeValue xsi:nil=\"&#9;true&#10;\"/>",
    ])?;

    assert_eq!(
        values(&session, "role")?,
        [
            AttributeValue::Null,
            AttributeValue::Null,
            AttributeValue::Null,
            AttributeValue::new(""),
            AttributeValue::new("staff"),
            AttributeValue::new(""),
            AttributeValue::new("admin"),
            AttributeValue::Null,
            AttributeValue::new(""),
            AttributeValue::Null,
        ]
    );
    Ok(())
}

#[test]
fn service_provider_reports_other_element_content_as_standalone_xml(
) -> Result<(), Box<dyn std::error::Error>> {
    let contents = [
        "a<b>b</b>c",
        "<x:Group xmlns:x=\"urn:example\">staff</x:Group>",
        "staff<saml:NameID>alice</saml:NameID>",
        "<saml:NameID>alice</saml:NameID><saml:NameID>bob</saml:NameID>",
        "<x:NameID xmlns:x=\"urn:example\">alice</x:NameID>",
        "<saml:NameID>alice<x:Part xmlns:x=\"urn:example\"/></saml:NameID>",
    ];
    let elements: Vec<String> = contents
        .iter()
        .map(|content| format!("<saml:AttributeValue>{content}</saml:AttributeValue>"))
        .collect();
    let elements: Vec<&str> = elements.iter().map(String::as_str).collect();
    let session = accept_values(&elements)?;
    let read = values(&session, "role")?;

    assert_eq!(read.len(), contents.len());
    for (value, content) in read.iter().zip(contents) {
        let AttributeValue::Structured(structured) = value else {
            return Err(format!("{content} read as {value:?}").into());
        };
        let cloned = structured.clone();
        let xml = structured.xml();
        assert!(std::ptr::eq(xml, cloned.xml()));
        assert!(xml.starts_with("<saml:AttributeValue "), "{xml}");
        assert!(
            xml.ends_with(&format!(">{content}</saml:AttributeValue>")),
            "{xml}"
        );
        for declaration in [
            "xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\"",
            "xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\"",
            "xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\"",
            "xmlns:xs=\"http://www.w3.org/2001/XMLSchema\"",
        ] {
            assert!(xml.contains(declaration), "{declaration} in {xml}");
        }
        parse_standalone_element(xml, XmlLimits::default())?;
    }
    assert_ne!(read[0], read[1]);
    Ok(())
}

#[test]
fn service_provider_refuses_a_null_value_that_is_not_empty_or_not_a_boolean(
) -> Result<(), Box<dyn std::error::Error>> {
    for value in [
        "<saml:AttributeValue xsi:nil=\"true\">admin</saml:AttributeValue>",
        "<saml:AttributeValue xsi:nil=\"1\"> </saml:AttributeValue>",
        "<saml:AttributeValue xsi:nil=\"true\"><saml:NameID>alice</saml:NameID></saml:AttributeValue>",
        "<saml:AttributeValue xsi:nil=\"yes\"/>",
    ] {
        let error = accept_values(&[value])
            .err()
            .ok_or_else(|| format!("{value} was accepted"))?;
        assert!(
            matches!(
                error.downcast_ref::<SamlError>(),
                Some(SamlError::ProtocolProfile(message)) if message.contains("xsi:nil")
            ),
            "{value}: {error:?}"
        );
    }
    accept_values(&["<saml:AttributeValue xsi:nil=\"true\"><!-- null --></saml:AttributeValue>"])?;
    Ok(())
}

#[test]
fn subject_identifiers_are_read_only_from_text_values() -> Result<(), Box<dyn std::error::Error>> {
    let session = accept_peer_attribute_statement(&statement(&format!(
        "{}{}",
        attribute(
            SUBJECT_ID,
            &["<saml:AttributeValue>alice<x:Part xmlns:x=\"urn:example\">-admin</x:Part>@example.org</saml:AttributeValue>"],
        ),
        attribute(PAIRWISE_ID, &["<saml:AttributeValue xsi:nil=\"true\"/>"]),
    )))?;
    for result in [
        session.subject_id().map(|id| id.map(|id| id.to_string())),
        session.pairwise_id().map(|id| id.map(|id| id.to_string())),
    ] {
        assert!(
            matches!(result, Err(SamlError::ProtocolProfile(ref message)) if message.contains("not text")),
            "{result:?}"
        );
    }

    let session = accept_peer_attribute_statement(&statement(&attribute(
        SUBJECT_ID,
        &["<saml:AttributeValue xsi:type=\"xs:token\"> alice@example.org </saml:AttributeValue>"],
    )))?;
    assert_eq!(
        session.subject_id()?.map(|id| id.to_string()),
        Some("alice@example.org".to_string())
    );
    Ok(())
}

#[test]
fn strict_scope_check_covers_all_formats_without_requiring_presence(
) -> Result<(), Box<dyn std::error::Error>> {
    let session = accept_peer_attribute_statement(&statement(
        r#"<saml:Attribute Name="role"><saml:AttributeValue>staff@example.org</saml:AttributeValue></saml:Attribute>
           <saml:Attribute Name="role" NameFormat="urn:example:other"><saml:AttributeValue>admin@other.org</saml:AttributeValue></saml:Attribute>"#,
    ))?;
    let issuer = EntityId::try_new(IDP_ENTITY_ID)?;
    let policy = AttributeScopePolicy::Explicit {
        issuer: &issuer,
        scopes: &["example.org"],
    };
    session.check_attribute_scopes(&["missing"], policy)?;
    assert!(matches!(
        session.check_attribute_scopes(&["role"], policy),
        Err(SamlError::AttributeScopeViolation { name, .. }) if name == "role"
    ));
    session.check_attribute_scopes(
        &["role", "missing"],
        AttributeScopePolicy::Explicit {
            issuer: &issuer,
            scopes: &["example.org", "other.org"],
        },
    )?;
    let other = EntityId::try_new(SP_ENTITY_ID)?;
    assert!(matches!(
        session.check_attribute_scopes(&["missing"], AttributeScopePolicy::Explicit {
            issuer: &other, scopes: &[],
        }),
        Err(SamlError::Invalid(message)) if message.contains("issuer")
    ));
    Ok(())
}

#[test]
fn scope_check_reports_a_value_that_is_not_text() -> Result<(), Box<dyn std::error::Error>> {
    let affiliation = "urn:oid:1.3.6.1.4.1.5923.1.1.1.9";
    let session = accept_peer_attribute_statement(&statement(&attribute(
        affiliation,
        &[
            "<saml:AttributeValue>staff@example.com</saml:AttributeValue>",
            "<saml:AttributeValue>staff<x:Part xmlns:x=\"urn:example\"/>@example.com</saml:AttributeValue>",
            "<saml:AttributeValue xsi:nil=\"true\"/>",
        ],
    )))?;
    let issuer = EntityId::try_new(IDP_ENTITY_ID)?;
    let violations = session.scoped_attribute_violations(
        &[affiliation],
        AttributeScopePolicy::Explicit {
            issuer: &issuer,
            scopes: &["example.com"],
        },
    )?;

    let reported: Vec<_> = violations
        .iter()
        .map(|violation| (violation.value, violation.scope))
        .collect();
    let read = values(&session, affiliation)?;
    assert_eq!(reported, [(&read[1], None), (&AttributeValue::Null, None)]);
    Ok(())
}

#[test]
fn signed_assertion_preserves_text_and_email_like_explicit_construction(
) -> Result<(), Box<dyn std::error::Error>> {
    let email = "alice@example.org";
    let roles = ["staff & <support>", "", "staff & <support>", "admin"];
    let addresses = [email, "alice@example.net"];
    let attributes = Attributes::new([
        Attribute::text("role", roles.into_iter().map(String::from)),
        Attribute::from_inet_org_person_text("mail", addresses).ok_or("missing mail mapping")?,
    ]);
    let issued = exchange(
        SsoAssertion::new(NameId::email_address(email), SystemTime::now()).attributes(attributes),
        RespondSso::post(),
    )?;
    let expected = Attributes::new([
        Attribute::new("role", roles.map(AttributeValue::new)),
        Attribute::from_inet_org_person("mail", addresses.map(AttributeValue::new))
            .ok_or("missing mail mapping")?,
    ]);
    assert_eq!(issued.session.attributes(), &expected);
    assert_eq!(
        issued.session.name_id(),
        Some(&NameId::new(email).with_format(NameIdFormat::EmailAddress))
    );
    Ok(())
}

#[test]
fn signed_assertion_preserves_null_empty_and_absent_values(
) -> Result<(), Box<dyn std::error::Error>> {
    let attributes = Attributes::new([
        Attribute::new(
            "role",
            [
                AttributeValue::new("staff"),
                AttributeValue::Null,
                AttributeValue::new(""),
            ],
        )
        .with_name_format(AttributeNameFormat::Basic),
        Attribute::new("flag", []),
        Attribute::new(
            "alias",
            [
                AttributeValue::Null,
                AttributeValue::NameId(pseudonym("alice")),
            ],
        ),
    ]);
    let issued = exchange(
        SsoAssertion::new(alice(), SystemTime::now())
            .allow_null_attribute_values()
            .attributes(attributes.clone()),
        RespondSso::post(),
    )?;
    assert_eq!(issued.session.attributes(), &attributes);
    let doc = roxmltree::Document::parse(&issued.xml)?;
    let types: Vec<_> = doc
        .descendants()
        .filter(|node| node.has_tag_name("AttributeValue"))
        .map(|node| node.attribute((XSI, "type")))
        .collect();
    assert_eq!(
        types,
        [
            Some("xs:string"),
            Some("xs:string"),
            Some("xs:string"),
            None,
            None
        ]
    );
    Ok(())
}

#[test]
fn allowing_nulls_still_refuses_structured_values_and_null_subject_identifiers(
) -> Result<(), Box<dyn std::error::Error>> {
    let session = accept_values(&["<saml:AttributeValue><role/></saml:AttributeValue>"])?;
    for attribute in [
        Attribute::new("role", values(&session, "role")?),
        Attribute::new(SUBJECT_ID, [AttributeValue::Null])
            .with_name_format(AttributeNameFormat::Uri),
    ] {
        let issued = respond(
            SsoAssertion::new(alice(), SystemTime::now())
                .attributes(Attributes::new([attribute.clone()]))
                .allow_null_attribute_values(),
            RespondSso::post(),
        );
        assert!(
            matches!(issued, Err(SamlError::Invalid(message)) if message.contains(attribute.name()))
        );
    }
    Ok(())
}

#[test]
fn writers_refuse_a_value_they_do_not_write() -> Result<(), Box<dyn std::error::Error>> {
    let structured = accept_values(&["<saml:AttributeValue>a<b/>c</saml:AttributeValue>"])?;
    let not_text = [
        AttributeValue::Null,
        AttributeValue::NameId(pseudonym("alice-pseudonym")),
        values(&structured, "role")?.remove(0),
    ];
    for value in not_text {
        let attribute = Attribute::new("role", [AttributeValue::new("staff"), value.clone()]);

        let issued = respond(
            SsoAssertion::new(alice(), SystemTime::now())
                .attributes(Attributes::new([attribute.clone()])),
            RespondSso::post(),
        );
        let identity_provider_writes = matches!(value, AttributeValue::NameId(_));
        assert_eq!(
            issued.as_ref().map(|_| ()).map_err(|error| matches!(
                error,
                SamlError::Invalid(message) if message.contains("not text or a NameID")
            )),
            if identity_provider_writes {
                Ok(())
            } else {
                Err(true)
            },
            "{value:?}"
        );

        let published = generate_sp_metadata(&SpMetadataInput {
            entity_id: SP_ENTITY_ID.into(),
            assertion_consumer_services: vec![Endpoint::new(
                saml_rs::constants::Binding::Post,
                "https://sp.example.com/acs",
            )],
            entity_attributes: vec![attribute],
            ..SpMetadataInput::default()
        });
        assert!(
            matches!(published, Err(SamlError::Invalid(ref message)) if message.contains("not text")),
            "{value:?}: {:?}",
            published.map(|_| "published")
        );
    }
    Ok(())
}

#[test]
fn declared_types_distinguish_equal_text_after_attributes_merge(
) -> Result<(), Box<dyn std::error::Error>> {
    let schema = "http://www.w3.org/2001/XMLSchema";
    let custom =
        format!(r#"<saml:AttributeValue xmlns:i="{XSI}" xmlns:t="urn:custom" i:type="t:integer">"#);
    let session = accept_peer_attribute_statement(&format!(
        r#"
        <saml:AttributeStatement xmlns:t="{schema}" xmlns:i="{XSI}">
          <saml:Attribute Name="code"><saml:AttributeValue i:type=" t:integer ">42</saml:AttributeValue></saml:Attribute>
          <saml:Attribute Name="code"><saml:AttributeValue i:type="t:string">42</saml:AttributeValue></saml:Attribute>
          <saml:Attribute Name="flag"><saml:AttributeValue i:nil="true" i:type="t:boolean"/><saml:AttributeValue xmlns="{schema}" i:type="boolean"> 1 </saml:AttributeValue></saml:Attribute>
          <saml:Attribute Name="custom">
            <saml:AttributeValue i:type="t:integer">41</saml:AttributeValue>{custom}42</saml:AttributeValue>{custom}43</saml:AttributeValue><saml:AttributeValue i:type="t:integer">44</saml:AttributeValue>
          </saml:Attribute>
        </saml:AttributeStatement>"#
    ))?;
    let fields = session
        .attributes()
        .in_format(&AttributeNameFormat::Unspecified);
    let code = fields.get("code")?.ok_or("missing code")?;
    assert_eq!(
        code.values(),
        [AttributeValue::new("42"), AttributeValue::new("42")]
    );
    assert_eq!(code.declared_type(0), Some((Some(schema), "integer")));
    assert_eq!(code.declared_type(1), Some((Some(schema), "string")));
    assert_eq!(code.declared_type(2), None);
    let local = Attribute::new("code", [AttributeValue::new("42")]);
    assert_eq!(
        local.values_with_types().collect::<Vec<_>>(),
        [(&AttributeValue::new("42"), None)]
    );
    assert!(!format!("{code:?}").contains(schema));
    let flag = fields.get("flag")?.ok_or("missing flag")?;
    assert_eq!(flag.declared_type(0), None);
    assert_eq!(flag.declared_type(1), Some((Some(schema), "boolean")));
    assert_eq!(flag.values()[1].as_str(), Some(" 1 "));
    assert_eq!(
        flag.values_with_types().next(),
        Some((&AttributeValue::Null, None))
    );
    let typed_text: Vec<_> = flag
        .values_with_types()
        .filter_map(|(value, hint)| Some((value.as_str()?, hint)))
        .collect();
    assert_eq!(typed_text, [(" 1 ", Some((Some(schema), "boolean")))]);
    let custom = fields.get("custom")?.ok_or("missing custom")?;
    assert_eq!(custom.declared_type(0), Some((Some(schema), "integer")));
    assert_eq!(
        custom.declared_type(1),
        Some((Some("urn:custom"), "integer"))
    );
    assert_eq!(
        custom.declared_type(2),
        Some((Some("urn:custom"), "integer"))
    );
    assert_eq!(custom.declared_type(3), Some((Some(schema), "integer")));
    Ok(())
}

#[test]
fn ldap_directory_values_survive_signed_sso() -> Result<(), Box<dyn std::error::Error>> {
    let given = Attribute::ldap_text("urn:oid:2.5.4.42", ["Steven"])?;
    let photo = Attribute::ldap_binary(
        "urn:oid:0.9.2342.19200300.100.1.60",
        [[0xff, 0xd8, 0xff, 0xe0, 0]],
    )?;
    let issued = exchange(
        SsoAssertion::new(alice(), SystemTime::now()).attributes(Attributes::new([given, photo])),
        RespondSso::post(),
    )?;
    assert_eq!(issued.xml.matches("x500:Encoding=\"LDAP\"").count(), 2);
    assert!(issued.xml.contains("xsi:type=\"xs:base64Binary\">/9j/4AA="));
    let fields = issued
        .session
        .attributes()
        .in_format(&AttributeNameFormat::Uri);
    let given = fields.get("urn:oid:2.5.4.42")?.ok_or("missing givenName")?;
    assert_eq!(given.ldap_text_values()?, ["Steven"]);
    let photo = fields
        .get("urn:oid:0.9.2342.19200300.100.1.60")?
        .ok_or("missing photo")?;
    assert_eq!(photo.ldap_binary_values()?, [[0xff, 0xd8, 0xff, 0xe0, 0]]);
    Ok(())
}

#[test]
fn ldap_reads_the_profile_example_and_raw_photo_octets() -> Result<(), Box<dyn std::error::Error>> {
    let session = accept_peer_attribute_statement(&format!(
        r#"
        <saml:AttributeStatement xmlns:d="urn:oasis:names:tc:SAML:2.0:profiles:attribute:X500"
            xmlns:i="{XSI}" xmlns:t="http://www.w3.org/2001/XMLSchema">
          <saml:Attribute NameFormat="{URI}" Name="urn:oid:2.5.4.42" FriendlyName="givenName" d:Encoding="LDAP">
            <saml:AttributeValue i:type="t:string">Steven</saml:AttributeValue>
          </saml:Attribute>
          <saml:Attribute NameFormat="{URI}" Name="urn:oid:0.9.2342.19200300.100.1.60" d:Encoding="LDAP">
            <saml:AttributeValue i:type="t:base64Binary">/9j/
            4AA=</saml:AttributeValue>
          </saml:Attribute>
        </saml:AttributeStatement>"#
    ))?;
    let fields = session.attributes().in_format(&AttributeNameFormat::Uri);
    let given = fields.get("urn:oid:2.5.4.42")?.ok_or("missing givenName")?;
    assert_eq!(given.ldap_text_values()?, ["Steven"]);
    let photo = fields
        .get("urn:oid:0.9.2342.19200300.100.1.60")?
        .ok_or("missing photo")?;
    assert_eq!(photo.ldap_binary_values()?, [[0xff, 0xd8, 0xff, 0xe0, 0]]);
    assert!(matches!(
        photo.ldap_text_values(),
        Err(SamlError::Invalid(_))
    ));
    Ok(())
}

#[test]
fn ldap_checks_do_not_change_generic_receipt() -> Result<(), Box<dyn std::error::Error>> {
    let session = accept_peer_attribute_statement(&format!(
        r#"
        <saml:AttributeStatement xmlns:d="urn:oasis:names:tc:SAML:2.0:profiles:attribute:X500"
            xmlns:i="{XSI}" xmlns:t="http://www.w3.org/2001/XMLSchema">
          <saml:Attribute NameFormat="{URI}" Name="urn:oid:2.5.4.3" d:Encoding="BER">
            <saml:AttributeValue i:type="t:string">Alice</saml:AttributeValue>
          </saml:Attribute>
          <saml:Attribute NameFormat="{URI}" Name="urn:oid:2.5.4.4">
            <saml:AttributeValue d:Encoding="LDAP" i:type="t:string">Smith</saml:AttributeValue>
          </saml:Attribute>
          <saml:Attribute NameFormat="{URI}" Name="urn:oid:2.5.4.42" d:Encoding="LDAP">
            <saml:AttributeValue i:type="t:string">Alice</saml:AttributeValue>
          </saml:Attribute>
          <saml:Attribute NameFormat="{URI}" Name="urn:oid:2.5.4.42"/>
          <saml:Attribute NameFormat="{URI}" Name="urn:oid:2.5.4.7" d:Encoding="LDAP">
            <saml:AttributeValue>Paris</saml:AttributeValue>
          </saml:Attribute>
          <saml:Attribute NameFormat="{URI}" Name="urn:oid:0.9.2342.19200300.100.1.60" d:Encoding="LDAP">
            <saml:AttributeValue i:type="t:base64Binary">AA!</saml:AttributeValue>
          </saml:Attribute>
        </saml:AttributeStatement>"#
    ))?;
    let fields = session.attributes().in_format(&AttributeNameFormat::Uri);
    for name in [
        "urn:oid:2.5.4.3",
        "urn:oid:2.5.4.4",
        "urn:oid:2.5.4.42",
        "urn:oid:2.5.4.7",
    ] {
        let attribute = fields.get(name)?.ok_or("missing attribute")?;
        assert!(
            matches!(attribute.ldap_text_values(), Err(SamlError::Invalid(_))),
            "{name}"
        );
    }
    let photo = fields
        .get("urn:oid:0.9.2342.19200300.100.1.60")?
        .ok_or("missing photo")?;
    assert!(photo.has_ldap_encoding());
    assert_eq!(photo.text_values()?, ["AA!"]);
    assert!(
        matches!(photo.ldap_binary_values(), Err(SamlError::Invalid(message)) if message.contains("index 0"))
    );
    Ok(())
}

#[test]
fn ldap_metadata_preserves_syntax_and_checks_names() -> Result<(), Box<dyn std::error::Error>> {
    for name in [
        "urn:mace:mail",
        "urn:oid:1.40",
        "urn:oid:2.05.4",
        "urn:oid:2.5.",
        "urn:oid:2.5;lang-en",
    ] {
        assert!(
            matches!(
                Attribute::ldap_text(name, ["Alice"]),
                Err(SamlError::Invalid(_))
            ),
            "{name}"
        );
    }
    let photo = Attribute::ldap_binary("urn:oid:0.9.2342.19200300.100.1.60", [[0xff, 0]])?;
    assert!(matches!(
        Attribute::ldap_text("urn:oid:2.5.4.42", ["a\rb"]),
        Err(SamlError::Invalid(_))
    ));
    let mut input = SpMetadataInput {
        entity_id: SP_ENTITY_ID.into(),
        assertion_consumer_services: vec![Endpoint::new(
            saml_rs::constants::Binding::Post,
            "https://sp.example.com/acs",
        )],
        entity_attributes: vec![photo.clone()],
        ..SpMetadataInput::default()
    };
    let xml = generate_sp_metadata(&input)?;
    let attributes = saml_rs::metadata::Metadata::parse(&xml)?.entity_attributes()?;
    assert_eq!(attributes.as_slice()[0].ldap_binary_values()?, [[0xff, 0]]);
    input.entity_attributes = vec![photo.with_name_format(AttributeNameFormat::Unspecified)];
    assert!(
        matches!(generate_sp_metadata(&input), Err(SamlError::Invalid(message)) if message.contains("URI name format"))
    );
    Ok(())
}
