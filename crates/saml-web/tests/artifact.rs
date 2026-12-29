//! Artifact reception with an explicitly configured resolver.
use saml_rs::{
    EntityId, IdentityProvider, InMemoryReplayCache, MetadataTrustPolicy, SamlError, SpDescriptor,
    SsoEndpoint,
};
use saml_web::{artifact_query, idp_login, IdpArtifacts, LoginInput};
use std::{
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::{Duration, UNIX_EPOCH},
};

type TestResult = Result<(), Box<dyn std::error::Error>>;
const ARTIFACT: &str = "AAQAAAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJyg=";

#[test]
fn artifact_needs_a_dedicated_get_and_post_path() -> Result<(), Box<dyn std::error::Error>> {
    let url = "https://idp.example/login";
    let config = |other: &str| {
        IdentityProvider::builder("https://idp.example")
            .sso_redirect(other)
            .sso_endpoint(SsoEndpoint::artifact(url)?)
            .build_config()
    };
    let enabled =
        IdpArtifacts::default().resolve_requests(|_| Err(SamlError::SoapChannelProtection));
    enabled.sso_endpoints(&config("https://idp.example/redirect")?)?;
    assert!(matches!(
        enabled.sso_endpoints(&config(url)?),
        Err(SamlError::Invalid(_))
    ));
    Ok(())
}

#[test]
fn mixed_browser_bindings_are_rejected_before_resolution() -> Result<(), SamlError> {
    use saml_rs::FormField;
    use saml_web::artifact_form;

    let query = format!("SAMLart={ARTIFACT}");
    artifact_query(&query)?;
    assert!(matches!(
        artifact_query(&format!("{query}&SAML%52equest=message")),
        Err(SamlError::Invalid(_))
    ));
    let fields = [
        FormField::new("SAMLart", ARTIFACT),
        FormField::new("SAMLResponse", "message"),
    ];
    assert!(matches!(artifact_form(&fields), Err(SamlError::Invalid(_))));
    Ok(())
}

const FROM_SP: &str = "AAQABwgEB2JeqgLUwR6YGwzRefIcfbr7";

fn sp() -> Result<Arc<SpDescriptor>, SamlError> {
    Ok(Arc::new(SpDescriptor::from_metadata_xml(
        EntityId::try_new("https://sp.example")?,
        r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://sp.example">
<SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
<ArtifactResolutionService index="7" Binding="urn:oasis:names:tc:SAML:2.0:bindings:SOAP" Location="https://sp.example/resolve"/>
<AssertionConsumerService index="0" Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://sp.example/acs"/>
</SPSSODescriptor></EntityDescriptor>"#,
        MetadataTrustPolicy::Unverified,
    )?))
}

fn idp() -> Result<IdentityProvider, SamlError> {
    IdentityProvider::builder("https://idp.example")
        .sso_endpoint(SsoEndpoint::artifact("https://idp.example/artifact")?)
        .build()
}

struct Receiver {
    idp: Arc<IdentityProvider>,
    sp: Arc<SpDescriptor>,
    calls: Arc<AtomicUsize>,
}

impl Receiver {
    fn new(idp: IdentityProvider) -> Result<Self, SamlError> {
        Ok(Self {
            idp: Arc::new(idp),
            sp: sp()?,
            calls: Arc::default(),
        })
    }

    fn artifacts(&self) -> IdpArtifacts {
        let calls = self.calls.clone();
        IdpArtifacts::default().resolve_requests(move |_| {
            calls.fetch_add(1, Ordering::Relaxed);
            Err(SamlError::SoapChannelProtection)
        })
    }

    fn receive(&self, artifacts: &IdpArtifacts, handle: char) -> Result<(), SamlError> {
        let mut logins = InMemoryReplayCache::new().with_max_entries(0);
        let artifact = artifact_query(&format!("SAMLart={FROM_SP}{handle}{:A<26}=", ""))?;
        idp_login(
            self.idp.clone(),
            self.sp.clone(),
            LoginInput::Artifact(artifact),
            None,
            &mut logins,
            false,
            artifacts,
        )
        .map(|_| ())
    }
}

#[test]
fn received_requests_fill_only_the_shared_artifact_cache() -> TestResult {
    let receiver = Receiver::new(idp()?)?;
    let shared = Arc::new(Mutex::new(InMemoryReplayCache::new().with_max_entries(2)));
    let replica = || receiver.artifacts().replay_cache(shared.clone());
    for handle in ['A', 'B'] {
        assert!(matches!(
            receiver.receive(&replica(), handle),
            Err(SamlError::SoapChannelProtection)
        ));
    }
    assert!(matches!(
        receiver.receive(&replica(), 'A'),
        Err(SamlError::ReplayDetected { .. })
    ));
    assert!(matches!(
        receiver.receive(&replica(), 'C'),
        Err(SamlError::ReplayCacheUnavailable { .. })
    ));
    assert_eq!(receiver.calls.load(Ordering::Relaxed), 2);
    Ok(())
}

#[test]
fn the_default_artifact_cache_follows_the_provider_clock() -> TestResult {
    let past = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let receiver = Receiver::new(idp()?.with_clock(move || past))?;
    let artifacts = receiver.artifacts();
    assert!(matches!(
        receiver.receive(&artifacts, 'A'),
        Err(SamlError::SoapChannelProtection)
    ));
    assert!(matches!(
        receiver.receive(&artifacts.clone(), 'A'),
        Err(SamlError::ReplayDetected { .. })
    ));
    assert_eq!(receiver.calls.load(Ordering::Relaxed), 1);
    Ok(())
}
