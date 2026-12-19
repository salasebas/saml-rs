use saml_rs::{
    CertificatePem, Credentials, EntityId, IdentityProvider, IdpDescriptor, MetadataTrustPolicy,
    NameId, PrivateKeyPem, SpDescriptor, SsoAssertion, SsoEndpoint,
};
use saml_rs_warp::{LoginOptions, Sp};
use std::{sync::Arc, time::SystemTime};
use url::form_urlencoded;
use warp::test::request;

pub(super) type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
pub(super) const BASE: &str = "https://app.example/org/auth";
pub(super) const ISSUER: &str = "https://issuer.example/company";

fn credentials() -> Credentials {
    Credentials::signing(
        CertificatePem::new(include_str!(
            "../../../../examples/axum-sp/keys/sp-cert.pem"
        )),
        PrivateKeyPem::new(include_str!("../../../../examples/axum-sp/keys/sp-key.pem")),
    )
}

pub(super) fn provider() -> TestResult<saml_rs::IdpConfig> {
    let mut policy = saml_rs::IdpValidationPolicy::default();
    policy.authn_request_signatures = saml_rs::AuthnRequestValidationPolicy::RequireSigned;
    Ok(IdentityProvider::builder(format!("{ISSUER}/metadata"))
        .validation(policy)
        .sso_redirect(format!("{ISSUER}/sso"))
        .sso_post(format!("{ISSUER}/post"))
        .sso_endpoint(SsoEndpoint::simple_sign(format!("{ISSUER}/simple"))?)
        .credentials(Credentials::signing(
            CertificatePem::new(include_str!("../../../../tests/fixtures/key/idp/cert.cer")),
            PrivateKeyPem::new(include_str!(
                "../../../../tests/fixtures/key/idp/provider_matrix_privkey.pkcs8.pem"
            )),
        ))
        .build_config()?)
}

pub(super) fn service(options: LoginOptions) -> TestResult<Arc<Sp>> {
    let idp = IdentityProvider::new(provider()?);
    let peer = IdpDescriptor::from_metadata_xml(
        EntityId::try_new(format!("{ISSUER}/metadata"))?,
        idp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    Ok(Arc::new(Sp::with_login_options(
        BASE.parse()?,
        peer,
        credentials(),
        options,
    )?))
}

pub(super) fn trusted(xml: &str) -> TestResult<SpDescriptor> {
    Ok(SpDescriptor::from_metadata_xml(
        EntityId::try_new(format!("{BASE}/metadata"))?,
        xml,
        MetadataTrustPolicy::Unverified,
    )?)
}

pub(super) fn form(html: &[u8], action: &str) -> TestResult<String> {
    let doc = roxmltree::Document::parse_with_options(
        std::str::from_utf8(html)?,
        roxmltree::ParsingOptions {
            allow_dtd: true,
            ..Default::default()
        },
    )?;
    let form = doc
        .descendants()
        .find(|n| n.has_tag_name("form"))
        .ok_or("no form")?;
    assert_eq!(form.attribute("action"), Some(action));
    Ok(form_urlencoded::Serializer::new(String::new())
        .extend_pairs(
            form.descendants()
                .filter(|n| n.has_tag_name("input"))
                .filter_map(|n| Some((n.attribute("name")?, n.attribute("value")?))),
        )
        .finish())
}

pub(super) fn post(path: &str, body: &str) -> warp::test::RequestBuilder {
    request()
        .method("POST")
        .path(path)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(body)
}

pub(super) fn alice() -> SsoAssertion {
    SsoAssertion::new(
        NameId::email_address("alice@example.org"),
        SystemTime::now(),
    )
}
