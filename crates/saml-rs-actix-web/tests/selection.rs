//! Callback selection across browser bindings.
#![cfg(any(
    feature = "crypto-bergshamra",
    feature = "crypto-rustcrypto",
    feature = "crypto-aws-lc",
    feature = "crypto-fips"
))]
use saml_rs::{
    Credentials, EntityId, IdentityProvider, IdpDescriptor, MetadataTrustPolicy, RelayState,
    SamlError, StartSso,
};
use saml_rs_actix_web::LoginOptions;
#[test]
fn solicited_login_cannot_select_the_unsolicited_index() -> Result<(), Box<dyn std::error::Error>> {
    let base = "https://sp.example/mount";
    let options = LoginOptions::default().allow_unsolicited_login();
    let sp = options.provider(base, Credentials::default())?;
    let idp = IdentityProvider::builder("https://idp.example")
        .sso_redirect("https://idp.example/login")
        .build()?;
    let peer = IdpDescriptor::from_metadata_xml(
        EntityId::try_new("https://idp.example")?,
        idp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    let request = StartSso::redirect().acs_index(1);
    let selected = sp.start_sso(&peer, request.clone())?;
    assert_eq!(
        selected.pending.acs().location().as_str(),
        "https://sp.example/mount/unsolicited"
    );
    assert!(matches!(
        options.start(base, &sp, &peer, request, RelayState::try_new("token")?),
        Err(SamlError::Invalid(_))
    ));
    Ok(())
}
