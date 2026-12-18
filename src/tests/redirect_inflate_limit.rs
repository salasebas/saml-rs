use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use flate2::{write::DeflateEncoder, Compression};
use saml_rs::binding::{deflate_raw_encode, MAX_DEFLATE_RAW_DECODE_BYTES};
use saml_rs::constants::{Binding, ParserType};
use saml_rs::entity::EntitySetting;
use saml_rs::flow::{FlowOptions, HttpRequest};
use saml_rs::idp;
use saml_rs::metadata::{Endpoint, IdpMetadataInput, SpMetadataInput};
use saml_rs::sp;
use saml_rs::sp::LoginRequestOptions;
use saml_rs::tests::engine::flow;
use saml_rs::tests::engine::parse_logout_request;
use saml_rs::tests::engine::redirect_query;
use saml_rs::tests::engine::test_flow_options;
use saml_rs::tests::engine::{IdpMessages, SpMessages};
use saml_rs::{EntityId, ResourceLimit, SamlError};
use std::io::Write as _;
use url::Url;

const SP_ENTITY_ID: &str = "https://sp.example.com/metadata";

fn oversized_deflate_payload() -> Result<Vec<u8>, SamlError> {
    let oversized = vec![b'A'; MAX_DEFLATE_RAW_DECODE_BYTES + 1];
    deflate_raw_encode(&oversized)
}

fn redirect_request(url: &str) -> Result<HttpRequest, SamlError> {
    let parsed = Url::parse(url).map_err(|e| SamlError::Invalid(e.to_string()))?;
    Ok(redirect_query(
        parsed
            .query_pairs()
            .map(|(key, value)| (key.into_owned(), value.into_owned()))
            .collect(),
    ))
}

fn unsigned_sp() -> Result<sp::Engine, SamlError> {
    let config = SpMetadataInput {
        entity_id: "https://sp.example.com/metadata".into(),
        assertion_consumer_services: vec![Endpoint::new(Binding::Post, "https://sp/acs")],
        ..SpMetadataInput::default()
    };
    sp::Engine::from_config(&config, EntitySetting::default())
}

fn unsigned_idp(setting: EntitySetting) -> Result<idp::Engine, SamlError> {
    let config = IdpMetadataInput {
        entity_id: "https://idp.example.com/metadata".into(),
        single_sign_on_services: vec![Endpoint::new(Binding::Redirect, "https://idp/sso")],
        ..IdpMetadataInput::default()
    };
    idp::Engine::from_config(&config, setting)
}

#[test]
fn redirect_flow_rejects_oversized_compressed_input_before_inflate(
) -> Result<(), Box<dyn std::error::Error>> {
    let request = redirect_query(vec![("SAMLRequest".to_string(), STANDARD.encode([0u8; 9]))]);
    let sp = EntityId::try_new(SP_ENTITY_ID)?;
    let opts = FlowOptions {
        redirect_inflate_max_bytes: 8,
        ..test_flow_options(Binding::Redirect, ParserType::SamlRequest, &sp)
    };

    let err = flow(&opts, &request)
        .err()
        .ok_or("redirect flow unexpectedly succeeded")?;

    assert!(matches!(
        err,
        SamlError::LimitExceeded {
            limit: ResourceLimit::Base64DecodedBytes,
            ..
        }
    ));
    Ok(())
}

#[test]
fn flow_options_custom_redirect_inflate_limit_is_enforced() -> Result<(), Box<dyn std::error::Error>>
{
    let inflated = vec![b'A'; 64];
    let compressed = deflate_raw_encode(&inflated)?;
    if compressed.len() >= inflated.len() {
        return Err("test payload did not compress below inflated size".into());
    }
    let request = redirect_query(vec![(
        "SAMLRequest".to_string(),
        STANDARD.encode(&compressed),
    )]);
    let sp = EntityId::try_new(SP_ENTITY_ID)?;
    let opts = FlowOptions {
        redirect_inflate_max_bytes: compressed.len(),
        ..test_flow_options(Binding::Redirect, ParserType::SamlRequest, &sp)
    };

    let err = flow(&opts, &request)
        .err()
        .ok_or("redirect flow unexpectedly succeeded")?;

    assert!(matches!(
        err,
        SamlError::LimitExceeded {
            limit: ResourceLimit::InflatedBytes,
            ..
        }
    ));
    Ok(())
}

#[test]
fn redirect_reports_the_output_limit_before_a_corrupt_later_block(
) -> Result<(), Box<dyn std::error::Error>> {
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&[b'A'; 1024])?;
    encoder.flush()?;
    let mut compressed = encoder.get_ref().clone();

    // RFC 1951 §3.2.4 gives a stored block a five-byte header at a byte boundary.
    let stored_len = u16::try_from(32 * 1024 - compressed.len() - 5)?;
    compressed.push(0);
    compressed.extend_from_slice(&stored_len.to_le_bytes());
    compressed.extend_from_slice(&(!stored_len).to_le_bytes());
    compressed.resize(32 * 1024, b'B');
    compressed.extend_from_slice(&[0b111, 0xff, 0xff, 0xff]);

    let request = redirect_query(vec![("SAMLRequest".into(), STANDARD.encode(&compressed))]);
    let sp = EntityId::try_new(SP_ENTITY_ID)?;
    let mut opts = test_flow_options(Binding::Redirect, ParserType::SamlRequest, &sp);
    assert!(matches!(
        flow(&opts, &request),
        Err(SamlError::Deflate { .. })
    ));
    opts.redirect_inflate_max_bytes = compressed.len();
    assert!(matches!(
        flow(&opts, &request),
        Err(SamlError::LimitExceeded {
            limit: ResourceLimit::InflatedBytes,
            maximum,
        }) if maximum == compressed.len()
    ));
    Ok(())
}

#[test]
fn entity_setting_custom_redirect_compressed_limit_is_enforced(
) -> Result<(), Box<dyn std::error::Error>> {
    let sp = unsigned_sp()?;
    let mut idp = unsigned_idp(EntitySetting::default())?;
    let ctx = sp.create_login_request(&idp, Binding::Redirect, &LoginRequestOptions::default())?;
    let request = redirect_request(&ctx.context)?;
    idp.setting.redirect_inflate_max_bytes = 8;

    let err = idp
        .parse_login_request(&sp, Binding::Redirect, &request)
        .err()
        .ok_or("redirect parse unexpectedly succeeded")?;

    assert!(matches!(
        err,
        SamlError::LimitExceeded {
            limit: ResourceLimit::Base64DecodedBytes,
            ..
        }
    ));
    Ok(())
}

#[test]
fn entity_setting_custom_redirect_compressed_limit_is_enforced_for_a_logout_request(
) -> Result<(), Box<dyn std::error::Error>> {
    let sp = unsigned_sp()?;
    let setting = EntitySetting {
        redirect_inflate_max_bytes: 8,
        ..EntitySetting::default()
    };
    let request = redirect_query(vec![("SAMLRequest".to_string(), STANDARD.encode([0u8; 9]))]);

    let err = parse_logout_request(
        &setting,
        sp.metadata.as_metadata(),
        Binding::Redirect,
        &request,
    )
    .err()
    .ok_or("redirect parse unexpectedly succeeded")?;

    assert!(matches!(
        err,
        SamlError::LimitExceeded {
            limit: ResourceLimit::Base64DecodedBytes,
            ..
        }
    ));
    Ok(())
}

#[test]
fn redirect_flow_rejects_oversized_inflated_message() -> Result<(), Box<dyn std::error::Error>> {
    let compressed = oversized_deflate_payload()?;
    let request = redirect_query(vec![(
        "SAMLRequest".to_string(),
        STANDARD.encode(&compressed),
    )]);
    let sp = EntityId::try_new(SP_ENTITY_ID)?;
    let opts = test_flow_options(Binding::Redirect, ParserType::SamlRequest, &sp);

    let err = flow(&opts, &request)
        .err()
        .ok_or("redirect flow unexpectedly succeeded")?;

    assert!(matches!(
        err,
        SamlError::LimitExceeded {
            limit: ResourceLimit::InflatedBytes,
            ..
        }
    ));
    Ok(())
}

#[test]
fn post_flow_rejects_decoded_xml_byte_limit() -> Result<(), Box<dyn std::error::Error>> {
    let request = HttpRequest::post(vec![(
        "SAMLRequest".to_string(),
        STANDARD.encode(b"<AuthnRequest/>"),
    )]);
    let sp = EntityId::try_new(SP_ENTITY_ID)?;
    let mut opts = test_flow_options(Binding::Post, ParserType::SamlRequest, &sp);
    opts.xml_limits.max_bytes = 8;

    let err = flow(&opts, &request)
        .err()
        .ok_or("POST flow unexpectedly succeeded")?;

    assert!(matches!(
        err,
        SamlError::LimitExceeded {
            limit: ResourceLimit::Base64DecodedBytes,
            ..
        }
    ));
    Ok(())
}

#[test]
fn simplesign_flow_rejects_decoded_xml_byte_limit() -> Result<(), Box<dyn std::error::Error>> {
    let request = HttpRequest::post(vec![(
        "SAMLRequest".to_string(),
        STANDARD.encode(b"<AuthnRequest/>"),
    )]);
    let sp = EntityId::try_new(SP_ENTITY_ID)?;
    let mut opts = test_flow_options(Binding::SimpleSign, ParserType::SamlRequest, &sp);
    opts.xml_limits.max_bytes = 8;

    let err = flow(&opts, &request)
        .err()
        .ok_or("SimpleSign flow unexpectedly succeeded")?;

    assert!(matches!(
        err,
        SamlError::LimitExceeded {
            limit: ResourceLimit::Base64DecodedBytes,
            ..
        }
    ));
    Ok(())
}

#[test]
fn post_flow_rejects_dom_element_limit_before_authentication(
) -> Result<(), Box<dyn std::error::Error>> {
    let xml = format!("<AuthnRequest>{}</AuthnRequest>", "<Extra/>".repeat(4));
    let request = HttpRequest::post(vec![(
        "SAMLRequest".to_string(),
        STANDARD.encode(xml.as_bytes()),
    )]);
    let sp = EntityId::try_new(SP_ENTITY_ID)?;
    let mut opts = test_flow_options(Binding::Post, ParserType::SamlRequest, &sp);
    opts.xml_limits.max_elements = 3;

    let err = flow(&opts, &request)
        .err()
        .ok_or("POST flow unexpectedly succeeded")?;

    assert!(matches!(
        err,
        SamlError::LimitExceeded {
            limit: ResourceLimit::XmlElements,
            ..
        }
    ));
    Ok(())
}
