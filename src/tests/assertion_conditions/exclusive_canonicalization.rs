use super::*;
use saml_rs::constants::digest_algorithm::SHA256;
use saml_rs::constants::namespace::DSIG;
use saml_rs::constants::transform_algorithm::{ENVELOPED_SIGNATURE, EXC_C14N_WITH_COMMENTS};

fn strict_rsa_sha2_exchange() -> Result<Exchange, Box<dyn std::error::Error>> {
    exchange_for(
        SpValidationPolicy {
            xml_signatures: XmlSignatureProfile::StrictRsaSha2,
            ..SpValidationPolicy::default()
        },
        false,
    )
}

fn response_id(xml: &str) -> Result<&str, Box<dyn std::error::Error>> {
    let (_, response) = xml
        .split_once("<samlp:Response")
        .ok_or("missing Response")?;
    let (_, value) = response.split_once("ID=\"").ok_or("missing Response ID")?;
    let (id, _) = value.split_once('"').ok_or("unterminated Response ID")?;
    Ok(id)
}

const NAME_ID_COMMENT: &str = "<!--comment-->";

fn unsigned_response(exchange: &Exchange) -> Result<String, Box<dyn std::error::Error>> {
    strip_embedded_signatures(&response_xml(&exchange.response_fields)?)
}

fn with_name_id_comment(xml: &str) -> Result<String, Box<dyn std::error::Error>> {
    if !xml.contains(">alice@example.com<") {
        return Err("missing NameID value".into());
    }
    Ok(xml.replacen(
        ">alice@example.com<",
        &format!(">alice@{NAME_ID_COMMENT}example.com<"),
        1,
    ))
}

fn without_name_id_comment(xml: &str) -> Result<String, Box<dyn std::error::Error>> {
    if !xml.contains(NAME_ID_COMMENT) {
        return Err("missing NameID comment".into());
    }
    Ok(xml.replacen(NAME_ID_COMMENT, "", 1))
}

fn signed_with_comments_canonicalization(
    unsigned: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let signature = format!(
        "<ds:Signature xmlns:ds=\"{DSIG}\"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm=\"{EXC_C14N_WITH_COMMENTS}\"/><ds:SignatureMethod Algorithm=\"{RSA_SHA256}\"/><ds:Reference URI=\"#{id}\"><ds:Transforms><ds:Transform Algorithm=\"{ENVELOPED_SIGNATURE}\"/><ds:Transform Algorithm=\"{EXC_C14N_WITH_COMMENTS}\"/></ds:Transforms><ds:DigestMethod Algorithm=\"{SHA256}\"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/></ds:Signature>",
        id = response_id(unsigned)?,
    );
    let template = unsigned.replacen("</saml:Issuer>", &format!("</saml:Issuer>{signature}"), 1);
    let mut keys = bergshamra::KeysManager::new();
    keys.add_key(read_private_key(PRIVKEY, None)?);
    Ok(bergshamra::sign(
        &bergshamra::DsigContext::new(keys),
        &template,
    )?)
}

#[test]
fn the_rsa_sha2_profile_accepts_exclusive_canonicalization_with_comments(
) -> Result<(), Box<dyn std::error::Error>> {
    let exchange = strict_rsa_sha2_exchange()?;
    let signed = signed_with_comments_canonicalization(&unsigned_response(&exchange)?)?;

    let session = accept(&exchange, &signed)?;

    let [signature] = session.verified_xml_signatures() else {
        return Err(format!(
            "expected only the Response signature, got {:?}",
            session.verified_xml_signatures()
        )
        .into());
    };
    assert_eq!(
        (signature.algorithm_uri(), signature.coverage()),
        (RSA_SHA256, VerifiedXmlSignatureCoverage::ResponseRoot)
    );
    Ok(())
}

#[test]
fn the_rsa_sha2_profile_rejects_content_changed_after_signing_with_comments_canonicalization(
) -> Result<(), Box<dyn std::error::Error>> {
    let exchange = strict_rsa_sha2_exchange()?;
    let signed = signed_with_comments_canonicalization(&unsigned_response(&exchange)?)?;

    expect_error(
        accept(&exchange, &with_name_id_changed(&signed)?),
        is_reference_digest_failure,
    )
}

#[test]
fn the_rsa_sha2_profile_leaves_a_name_id_comment_out_of_the_reference_digest_with_comments_canonicalization(
) -> Result<(), Box<dyn std::error::Error>> {
    let exchange = strict_rsa_sha2_exchange()?;
    let signed = signed_with_comments_canonicalization(&with_name_id_comment(
        &unsigned_response(&exchange)?,
    )?)?;

    let session = accept(&exchange, &without_name_id_comment(&signed)?)?;

    assert_eq!(
        session.name_id().ok_or("missing NameID")?.value(),
        "alice@example.com"
    );
    Ok(())
}
