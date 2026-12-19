//! Callback selection across browser bindings.
#![cfg(any(
    feature = "crypto-bergshamra",
    feature = "crypto-rustcrypto",
    feature = "crypto-aws-lc",
    feature = "crypto-fips"
))]
use saml_rs::{
    Artifact, ArtifactDelivery, EndpointUrl, IssuedRequestArtifact, IssuedRequestArtifacts,
    RequestArtifactStore, SsoEndpoint,
};
use saml_rs::{
    Credentials, EntityId, IdentityProvider, IdpDescriptor, MetadataTrustPolicy, RelayState,
    SamlError, StartSso,
};
use saml_rs_actix_web::{LoginOptions, SpArtifacts};
use std::{
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};

struct Writes(Arc<AtomicUsize>);
impl RequestArtifactStore for Writes {
    fn store(
        &mut self,
        _: &EntityId,
        _: &Artifact,
        _: IssuedRequestArtifact,
    ) -> Result<(), SamlError> {
        self.0.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
    fn lookup(
        &mut self,
        _: &EntityId,
        _: &Artifact,
    ) -> Result<Option<IssuedRequestArtifact>, SamlError> {
        Ok(None)
    }
    fn consume(
        &mut self,
        _: &EntityId,
        _: &Artifact,
        _: &IssuedRequestArtifact,
    ) -> Result<bool, SamlError> {
        Ok(false)
    }
}

#[test]
fn solicited_login_cannot_select_the_unsolicited_index() -> Result<(), Box<dyn std::error::Error>> {
    let base = "https://sp.example/mount";
    let options = LoginOptions::default().allow_unsolicited_login();
    let sp = options.provider(base, Credentials::default())?;
    let idp = IdentityProvider::builder("https://idp.example")
        .sso_endpoint(SsoEndpoint::artifact("https://idp.example/artifact")?)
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
    let writes = Arc::new(AtomicUsize::new(0));
    let artifacts = SpArtifacts::default().with_request_store(
        7,
        EndpointUrl::try_new(format!("{base}/resolve"))?,
        IssuedRequestArtifacts::with_store(Duration::from_secs(60), Writes(writes.clone())),
    );
    let sp = artifacts.provider(options, base, Credentials::default())?;
    let request = StartSso::artifact(ArtifactDelivery::redirect(7));
    let start = |request| {
        artifacts.start(
            options,
            base,
            &sp,
            &peer,
            request,
            RelayState::try_new("token")?,
        )
    };
    assert!(matches!(
        start(request.clone().acs_index(1)),
        Err(SamlError::Invalid(_))
    ));
    assert_eq!(writes.load(Ordering::Relaxed), 0);
    start(request)?;
    assert_eq!(writes.load(Ordering::Relaxed), 1);
    Ok(())
}
