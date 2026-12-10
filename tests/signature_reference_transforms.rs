//! The shape and transforms of an XML signature reference.
//!
//! Core §5.4.2 gives a SAML signature one reference to the element that holds
//! it. Core §5.4.4 lets a verifier reject a signature whose reference carries a
//! transform other than the enveloped signature and canonicalization
//! transforms, and otherwise requires it to ensure that no content of the
//! message is excluded from the signature.
#![cfg(crypto)]

mod common;

use std::time::SystemTime;

use saml_rs::binding::base64_encode;
use saml_rs::constants::namespace::{ASSERTION, PROTOCOL};
use saml_rs::crypto::keys::load_private_key;
use saml_rs::error::ReferenceResolutionReason;
use saml_rs::{
    AcsEndpoint, AssertionSignaturePolicy, AuthnRequest, BrowserInput, EntityId, FormField,
    IdpConfig, IdpDescriptor, IdpValidationPolicy, MetadataTrustPolicy, ReplayPolicy, Saml,
    SamlError, SamlValidationContext, SpConfig, SpDescriptor, SpValidationPolicy, SsoEndpoint,
    SsoResponse, XmlSignatureProfile,
};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const SP: &str = "https://sp.example.com/metadata";
const IDP: &str = "https://idp.example.com/metadata";
const ACS: &str = "https://sp.example.com/acs";
const SSO: &str = "https://idp.example.com/sso";
const KEY: &str = include_str!("fixtures/key/sp/privkey.unencrypted.pkcs8.pem");
const OTHER_KEY: &str = include_str!("fixtures/key/idp/provider_matrix_privkey.pkcs8.pem");

const DSIG: &str = "http://www.w3.org/2000/09/xmldsig#";
const ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
const EXC_C14N: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const EXC_C14N_WITH_COMMENTS: &str = "http://www.w3.org/2001/10/xml-exc-c14n#WithComments";
const C14N: &str = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
const XPATH: &str = "http://www.w3.org/TR/1999/REC-xpath-19991116";
const XSLT: &str = "http://www.w3.org/TR/1999/REC-xslt-19991116";

const PROFILES: [XmlSignatureProfile; 3] = [
    XmlSignatureProfile::AllowProviderSupportedForCompatibility,
    XmlSignatureProfile::ExcludeWeakAlgorithms,
    XmlSignatureProfile::StrictRsaSha2,
];

fn transform(algorithm: &str) -> String {
    format!(r#"<ds:Transform Algorithm="{algorithm}"/>"#)
}

fn xpath_filter(expression: &str) -> String {
    format!(
        r#"<ds:Transform Algorithm="{XPATH}"><ds:XPath xmlns:a="{ASSERTION}" xmlns:p="{PROTOCOL}">{expression}</ds:XPath></ds:Transform>"#
    )
}

fn saml_transforms() -> String {
    format!("{}{}", transform(ENVELOPED), transform(EXC_C14N))
}

fn reference(uri: &str, transforms: &str) -> String {
    format!(
        r#"<ds:Reference URI="{uri}"><ds:Transforms>{transforms}</ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue></ds:DigestValue></ds:Reference>"#
    )
}

/// An unsigned `ds:Signature` template with `canonicalization` and
/// `references` in its `SignedInfo`.
fn signature_with(canonicalization: &str, references: &str) -> String {
    format!(
        r#"<ds:Signature xmlns:ds="{DSIG}"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="{canonicalization}"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>{references}</ds:SignedInfo><ds:SignatureValue></ds:SignatureValue></ds:Signature>"#
    )
}

/// An unsigned `ds:Signature` template whose one reference names `id` and
/// carries `transforms`.
fn signature(id: &str, transforms: &str) -> String {
    signature_with(EXC_C14N, &reference(&format!("#{id}"), transforms))
}

fn sign(template: &str, key: &str) -> TestResult<String> {
    let mut keys = bergshamra::KeysManager::new();
    keys.add_key(load_private_key(key, None)?);
    Ok(bergshamra::sign(
        &bergshamra::DsigContext::new(keys).with_insecure(true),
        template,
    )?)
}

fn response(assertion_signature: &str) -> String {
    response_with("", assertion_signature)
}

fn response_with(response_signature: &str, assertion_signature: &str) -> String {
    format!(
        r#"<p:Response xmlns:p="{PROTOCOL}" xmlns:a="{ASSERTION}" ID="_response" Version="2.0" IssueInstant="2026-07-15T12:00:00Z" Destination="{ACS}"><a:Issuer>{IDP}</a:Issuer>{response_signature}<p:Status><p:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></p:Status><a:Assertion ID="_assertion" Version="2.0" IssueInstant="2026-07-15T12:00:00Z"><a:Issuer>{IDP}</a:Issuer>{assertion_signature}<a:Subject><a:NameID>alice@example.com</a:NameID><a:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><a:SubjectConfirmationData Recipient="{ACS}" NotOnOrAfter="2026-07-15T12:10:00Z"/></a:SubjectConfirmation></a:Subject><a:Conditions NotBefore="2026-07-15T11:59:00Z" NotOnOrAfter="2026-07-15T12:30:00Z"><a:AudienceRestriction><a:Audience>{SP}</a:Audience></a:AudienceRestriction></a:Conditions><a:AuthnStatement AuthnInstant="2026-07-15T11:58:00Z" SessionIndex="_session"><a:AuthnContext><a:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</a:AuthnContextClassRef></a:AuthnContext></a:AuthnStatement></a:Assertion></p:Response>"#
    )
}

fn authn_request(signature: &str) -> String {
    format!(
        r#"<p:AuthnRequest xmlns:p="{PROTOCOL}" xmlns:a="{ASSERTION}" ID="_login" Version="2.0" IssueInstant="2026-07-15T12:00:00Z" Destination="{SSO}" AssertionConsumerServiceURL="{ACS}" ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"><a:Issuer>{SP}</a:Issuer>{signature}<p:NameIDPolicy Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress" AllowCreate="false"/></p:AuthnRequest>"#
    )
}

fn now() -> TestResult<SamlValidationContext<'static>> {
    Ok(SamlValidationContext::new(
        SystemTime::from(OffsetDateTime::parse("2026-07-15T12:01:00Z", &Rfc3339)?),
        ReplayPolicy::DisabledForCompatibility,
    ))
}

/// The NameID the service provider reads from `xml` under `profile`, with the
/// assertion signature required.
fn accepted_name_id(
    xml: &str,
    profile: XmlSignatureProfile,
) -> TestResult<Result<String, SamlError>> {
    let sp = Saml::sp(
        SpConfig::builder(EntityId::try_new(SP)?)
            .acs_endpoint(AcsEndpoint::post(ACS)?.mark_default())
            .validation(SpValidationPolicy {
                assertions: AssertionSignaturePolicy::RequireSigned,
                xml_signatures: profile,
                ..SpValidationPolicy::recommended()
            })
            .build()?,
    )?;
    let idp = Saml::idp(
        IdpConfig::builder(EntityId::try_new(IDP)?)
            .sso_endpoint(SsoEndpoint::post(SSO)?)
            .credentials(common::signing_credentials())
            .build()?,
    )?;
    let peer = IdpDescriptor::from_metadata_xml_for(
        EntityId::try_new(IDP)?,
        idp.metadata_xml(),
        MetadataTrustPolicy::UnsignedForCompatibility,
    )?;
    Ok(sp
        .accept_unsolicited_sso(
            &peer,
            BrowserInput::<SsoResponse>::post(vec![FormField::new(
                "SAMLResponse",
                base64_encode(xml.as_bytes()),
            )]),
            now()?,
        )
        .map(|session| session.name_id().value().to_string()))
}

/// The `NameIDPolicy` format the identity provider reads from `xml` under
/// `profile`.
fn received_name_id_format(
    xml: &str,
    profile: XmlSignatureProfile,
) -> TestResult<Result<String, SamlError>> {
    let sp = Saml::sp(
        SpConfig::builder(EntityId::try_new(SP)?)
            .acs_endpoint(AcsEndpoint::post(ACS)?.mark_default())
            .credentials(common::signing_credentials())
            .build()?,
    )?;
    let idp = Saml::idp(
        IdpConfig::builder(EntityId::try_new(IDP)?)
            .sso_endpoint(SsoEndpoint::post(SSO)?)
            .validation(IdpValidationPolicy {
                xml_signatures: profile,
                ..IdpValidationPolicy::recommended()
            })
            .build()?,
    )?;
    let peer = SpDescriptor::from_metadata_xml_for(
        EntityId::try_new(SP)?,
        sp.metadata_xml(),
        MetadataTrustPolicy::UnsignedForCompatibility,
    )?;
    Ok(idp
        .receive_sso(
            &peer,
            BrowserInput::<AuthnRequest>::post(vec![FormField::new(
                "SAMLRequest",
                base64_encode(xml.as_bytes()),
            )]),
            now()?,
        )
        .map(|received| format!("{:?}", received.message().name_id_policy())))
}

type Refusal = fn(&SamlError) -> bool;

fn algorithm_unsupported(error: &SamlError) -> bool {
    matches!(error, SamlError::AlgorithmUnsupported)
}

fn reference_mismatch(error: &SamlError) -> bool {
    matches!(error, SamlError::SignedReferenceMismatch)
}

fn unsupported_reference_uri(error: &SamlError) -> bool {
    matches!(
        error,
        SamlError::ReferenceResolution {
            reason: ReferenceResolutionReason::UnsupportedReferenceUri
        }
    )
}

fn unrefused(case: &str, result: &Result<String, SamlError>, expected: Refusal) -> Option<String> {
    match result {
        Err(error) if expected(error) => None,
        other => Some(format!("{case}: {other:?}")),
    }
}

/// `xml` with a copy of the first `ds:{element}` right after it.
fn duplicate_first(xml: &str, element: &str) -> TestResult<String> {
    let start = xml
        .find(&format!("<ds:{element}"))
        .ok_or("missing element")?;
    let close = format!("</ds:{element}>");
    let end = xml[start..].find(&close).ok_or("unterminated element")? + start + close.len();
    let mut duplicated = xml.to_string();
    duplicated.insert_str(end, &xml[start..end]);
    Ok(duplicated)
}

#[test]
fn a_signature_that_filters_out_the_name_id_does_not_authenticate_the_assertion() -> TestResult {
    let transforms = format!(
        "{}{}{}",
        transform(ENVELOPED),
        xpath_filter("not(ancestor-or-self::a:NameID)"),
        transform(EXC_C14N)
    );
    let signed = sign(&response(&signature("_assertion", &transforms)), KEY)?;
    let altered = signed.replacen(
        ">alice@example.com</a:NameID>",
        ">mallory@example.com</a:NameID>",
        1,
    );
    assert_ne!(signed, altered);
    let failures: Vec<String> = PROFILES
        .into_iter()
        .map(|profile| {
            Ok(unrefused(
                &format!("{profile:?}"),
                &accepted_name_id(&altered, profile)?,
                algorithm_unsupported,
            ))
        })
        .collect::<TestResult<Vec<_>>>()?
        .into_iter()
        .flatten()
        .collect();
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    Ok(())
}

#[test]
fn a_signature_that_filters_out_the_name_id_policy_does_not_authenticate_the_authn_request(
) -> TestResult {
    let transforms = format!(
        "{}{}{}",
        transform(ENVELOPED),
        xpath_filter("not(ancestor-or-self::p:NameIDPolicy)"),
        transform(EXC_C14N)
    );
    let signed = sign(&authn_request(&signature("_login", &transforms)), KEY)?;
    let altered = signed.replacen("nameid-format:emailAddress", "nameid-format:unspecified", 1);
    assert_ne!(signed, altered);
    let failures: Vec<String> = PROFILES
        .into_iter()
        .map(|profile| {
            Ok(unrefused(
                &format!("{profile:?}"),
                &received_name_id_format(&altered, profile)?,
                algorithm_unsupported,
            ))
        })
        .collect::<TestResult<Vec<_>>>()?
        .into_iter()
        .flatten()
        .collect();
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    Ok(())
}

#[test]
fn a_transform_in_an_untrusted_signature_is_refused_before_it_runs() -> TestResult {
    let stylesheet = format!(
        r#"<ds:Transform Algorithm="{XSLT}"><xsl:stylesheet xmlns:xsl="http://www.w3.org/1999/XSL/Transform" version="1.0"><xsl:template match="/"><xsl:apply-templates/></xsl:template></xsl:stylesheet></ds:Transform>"#
    );
    let transforms = saml_transforms();
    let untrusted = sign(&response(&signature("_assertion", &transforms)), OTHER_KEY)?;
    let mut failures = Vec::new();
    let rows: [(String, Refusal); 3] = [
        (
            format!(
                "{}{stylesheet}{}",
                transform(ENVELOPED),
                transform(EXC_C14N)
            ),
            algorithm_unsupported,
        ),
        (
            format!(
                "{}{}{}",
                transform(ENVELOPED),
                transform(EXC_C14N),
                transform(EXC_C14N)
            ),
            reference_mismatch,
        ),
        (
            format!("{}{}", transform(EXC_C14N), transform(ENVELOPED)),
            reference_mismatch,
        ),
    ];
    for (forged_transforms, expected) in rows {
        let forged = untrusted.replacen(&transforms, &forged_transforms, 1);
        assert_ne!(untrusted, forged);
        for profile in PROFILES {
            failures.extend(unrefused(
                &format!("{forged_transforms} {profile:?}"),
                &accepted_name_id(&forged, profile)?,
                expected,
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    Ok(())
}

#[test]
fn inclusive_canonicalization_and_comments_are_refused_only_by_the_strict_profile() -> TestResult {
    for canonicalization in [C14N, EXC_C14N_WITH_COMMENTS] {
        let transforms = format!("{}{}", transform(ENVELOPED), transform(canonicalization));
        let signed = sign(&response(&signature("_assertion", &transforms)), KEY)?;
        for profile in [
            XmlSignatureProfile::AllowProviderSupportedForCompatibility,
            XmlSignatureProfile::ExcludeWeakAlgorithms,
        ] {
            assert_eq!(
                accepted_name_id(&signed, profile)??,
                "alice@example.com",
                "{canonicalization} {profile:?}"
            );
        }
        let strict = accepted_name_id(&signed, XmlSignatureProfile::StrictRsaSha2)?;
        assert!(
            matches!(strict, Err(SamlError::AlgorithmUnsupported)),
            "{canonicalization}: {strict:?}"
        );
    }
    Ok(())
}

#[test]
fn a_signature_with_only_the_enveloped_signature_transform_is_accepted() -> TestResult {
    let signed = sign(
        &response(&signature("_assertion", &transform(ENVELOPED))),
        KEY,
    )?;
    for profile in PROFILES {
        assert_eq!(
            accepted_name_id(&signed, profile)??,
            "alice@example.com",
            "{profile:?}"
        );
    }
    Ok(())
}

#[test]
fn a_signature_outside_the_saml_signature_shape_is_refused() -> TestResult {
    let assertion_signature = response(&signature("_assertion", &saml_transforms()));
    let both = format!(
        "{}{}",
        reference("#_response", &saml_transforms()),
        reference("#_assertion", &saml_transforms())
    );
    let with_comments = sign(
        &response(&signature_with(
            EXC_C14N_WITH_COMMENTS,
            &reference("#_assertion", &saml_transforms()),
        )),
        KEY,
    )?;
    let rows: [(&str, String, Refusal); 7] = [
        (
            "whole-document URI",
            sign(
                &response_with(
                    &signature_with(EXC_C14N, &reference("", &saml_transforms())),
                    "",
                ),
                KEY,
            )?,
            unsupported_reference_uri,
        ),
        (
            "two references",
            sign(&response_with(&signature_with(EXC_C14N, &both), ""), KEY)?,
            reference_mismatch,
        ),
        (
            "Response signature over the assertion",
            sign(
                &response_with(&signature("_assertion", &saml_transforms()), ""),
                KEY,
            )?,
            reference_mismatch,
        ),
        (
            "assertion signature over the Response",
            sign(&response(&signature("_response", &saml_transforms())), KEY)?,
            reference_mismatch,
        ),
        (
            "second DigestValue",
            sign(&duplicate_first(&assertion_signature, "DigestValue")?, KEY)?,
            reference_mismatch,
        ),
        (
            "second SignedInfo",
            duplicate_first(&sign(&assertion_signature, KEY)?, "SignedInfo")?,
            reference_mismatch,
        ),
        (
            "comment in a SignedInfo canonicalized with comments",
            with_comments.replacen("<ds:SignedInfo>", "<ds:SignedInfo><!---->", 1),
            reference_mismatch,
        ),
    ];
    let mut failures = Vec::new();
    for (case, signed, expected) in rows {
        for profile in PROFILES {
            failures.extend(unrefused(
                &format!("{case} {profile:?}"),
                &accepted_name_id(&signed, profile)?,
                expected,
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    Ok(())
}
