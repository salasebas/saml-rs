//! Local test IdP for `examples/axum-idp/check-nextcloud`.
//! The runner supplies trusted SP metadata and reads the test session from stdout.

use std::{
    env,
    error::Error,
    io::{self, Read},
    sync::{Arc, Mutex},
    time::SystemTime,
};

use axum::{
    extract::State,
    http::{header::AUTHORIZATION, HeaderMap, HeaderValue},
    response::Response,
};
use saml_rs::{
    Attribute, Attributes, AuthnRequestValidationPolicy, CertificatePem, Credentials, EntityId,
    IdentityProvider, IdpValidationPolicy, InMemoryReplayCache, MetadataTrustPolicy, NameId,
    PrivateKeyPem, SpDescriptor, SsoAssertion,
};
use saml_rs_axum::{Idp, IdpLogin};

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let mut args = env::args().skip(1);
    let sp_url = args.next().ok_or("missing Nextcloud URL")?;
    let idp_url = args.next().ok_or("missing IdP URL")?;
    let mut xml = String::new();
    io::stdin().read_to_string(&mut xml)?;
    let sp = SpDescriptor::from_metadata_xml(
        EntityId::try_new(format!("{sp_url}/metadata"))?,
        &xml,
        MetadataTrustPolicy::Unverified,
    )?;
    let mut policy = IdpValidationPolicy::default();
    policy.authn_request_signatures = AuthnRequestValidationPolicy::RequireSigned;
    let config = IdentityProvider::builder(format!("{idp_url}/metadata"))
        .sso_redirect(format!("{idp_url}/sso"))
        .credentials(Credentials::signing(
            CertificatePem::new(include_str!("../../../tests/fixtures/key/idp/cert.cer")),
            PrivateKeyPem::new(include_str!(
                "../../../tests/fixtures/key/idp/provider_matrix_privkey.pkcs8.pem"
            )),
        ))
        .validation(policy)
        .build_config()?;
    let replay = Arc::new(Mutex::new(InMemoryReplayCache::new().with_max_entries(64)));
    let idp = Idp::new(&idp_url, config, sp, replay)?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:3101").await?;
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(|_| "cannot create a test session")?;
    let token = format!("Bearer {:032x}", u128::from_be_bytes(bytes));
    let app = idp
        .routes(sign_in)
        .with_state(HeaderValue::from_str(&token)?);
    println!("Authorization: {token}");
    axum::serve(listener, app).await?;
    Ok(())
}

async fn sign_in(
    State(session): State<HeaderValue>,
    headers: HeaderMap,
    login: IdpLogin,
) -> Result<Response, saml_rs_axum::Error> {
    if headers.get(AUTHORIZATION) != Some(&session) {
        return Err(saml_rs_axum::Error::Forbidden);
    }
    let assertion = SsoAssertion::new(
        NameId::email_address("carol@example.com"),
        SystemTime::now(),
    )
    .attributes(Attributes::new([Attribute::text(
        "mail",
        ["carol.work@example.com"],
    )]));
    login.accept(assertion).await
}
