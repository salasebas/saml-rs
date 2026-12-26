use std::{
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, SystemTime},
};

use roxmltree::{Document, ParsingOptions};
use saml_rs::{
    ArtifactDelivery, ArtifactResolutionService, CertificatePem, Credentials, EndpointUrl,
    EntityId, IdentityProvider, IdpConfig, IdpDescriptor, InMemoryReplayCache, IssuedArtifacts,
    MetadataTrustPolicy, PrivateKeyPem, ReplayCache, ReplayKey, SamlError, SoapChannel,
    SpDescriptor, SsoEndpoint, SsoResponseBinding, StartSso,
};
use saml_web::{AuthenticatedSoapPeer, IdpArtifacts, LoginOptions, SpArtifacts};

pub(super) const SP: &str = "https://sp.example/sp";
pub(super) const IDP: &str = "https://idp.example/idp";
const INDEX: u16 = 7;
const LIFETIME: Duration = Duration::from_secs(60);

#[derive(Clone, Copy)]
pub(super) enum Case {
    Success,
    WrongPeer,
    Expired,
    Unavailable,
}

pub(super) struct Fixture {
    pub(super) idp: IdpDescriptor,
    pub(super) credentials: Credentials,
    pub(super) options: LoginOptions,
    pub(super) sp_artifacts: SpArtifacts,
    pub(super) config: IdpConfig,
    pub(super) sp: SpDescriptor,
    pub(super) idp_artifacts: IdpArtifacts,
}

/// Use a separate cache for received artifacts.
#[derive(Clone)]
pub(super) struct LoginReplay(Arc<Mutex<InMemoryReplayCache>>);

pub(super) fn login_replay() -> LoginReplay {
    let cache = InMemoryReplayCache::new().with_max_entries(1024);
    LoginReplay(Arc::new(Mutex::new(cache)))
}

impl ReplayCache for LoginReplay {
    fn check_and_store(&mut self, key: ReplayKey, until: SystemTime) -> Result<(), SamlError> {
        let remaining = until
            .duration_since(SystemTime::now())
            .unwrap_or_default()
            .as_secs();
        if matches!(key, ReplayKey::Artifact(_))
            || (matches!(key, ReplayKey::AuthnRequest(_)) && !(900..=901).contains(&remaining))
        {
            return Err(SamlError::Invalid(format!(
                "unexpected {} for {remaining} seconds in the login cache",
                key.kind()
            )));
        }
        self.0.check_and_store(key, until)
    }
}

fn delivery(post: bool) -> ArtifactDelivery {
    if post {
        ArtifactDelivery::post_form(INDEX)
    } else {
        ArtifactDelivery::redirect(INDEX)
    }
}

pub(super) fn start(post: bool) -> StartSso {
    StartSso::artifact(delivery(post)).response_binding(SsoResponseBinding::Artifact)
}

fn peer(base: &str) -> Result<AuthenticatedSoapPeer, SamlError> {
    Ok(AuthenticatedSoapPeer::new(
        EntityId::try_new(format!("{base}/metadata"))?,
        SoapChannel::mutually_authenticated_confidential(),
    ))
}

pub(super) fn idp_peer() -> Result<AuthenticatedSoapPeer, SamlError> {
    peer(IDP)
}

pub(super) fn setup(case: Case, post: bool) -> Result<Fixture, SamlError> {
    let endpoint = EndpointUrl::try_new(format!("{IDP}/resolve"))?;
    let config = IdentityProvider::builder(format!("{IDP}/metadata"))
        .credentials(Credentials::signing(
            CertificatePem::new(include_str!("../../../../tests/fixtures/key/idp/cert.cer")),
            PrivateKeyPem::new(include_str!(
                "../../../../tests/fixtures/key/idp/provider_matrix_privkey.pkcs8.pem"
            )),
        ))
        .sso_endpoint(SsoEndpoint::artifact(format!("{IDP}/artifact"))?)
        .artifact_resolution_service(ArtifactResolutionService::new(INDEX, endpoint.clone()))
        .build_config()?;
    let provider = IdentityProvider::new(config.clone());
    let idp = IdpDescriptor::from_metadata_xml(
        config.entity_id().clone(),
        provider.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    let idp_artifacts = IdpArtifacts::default().issue_responses(
        delivery(post),
        endpoint,
        Arc::new(Mutex::new(IssuedArtifacts::expire_after(LIFETIME))),
    );
    let credentials = Credentials::signing(
        CertificatePem::new(include_str!(
            "../../../../examples/axum-sp/keys/sp-cert.pem"
        )),
        PrivateKeyPem::new(include_str!("../../../../examples/axum-sp/keys/sp-key.pem")),
    );
    let options = LoginOptions::default();
    let lifetime = if matches!(case, Case::Expired) {
        Duration::ZERO
    } else {
        LIFETIME
    };
    let sp_artifacts = SpArtifacts::default().issue_requests(
        INDEX,
        EndpointUrl::try_new(format!("{SP}/resolve"))?,
        lifetime,
    );
    let responses = idp_artifacts.clone();
    let descriptor = Arc::new(OnceLock::new());
    let resolver = Arc::clone(&descriptor);
    let sp_artifacts = sp_artifacts.resolve_responses(move |request| {
        if matches!(case, Case::Unavailable) {
            return Err(SamlError::Invalid("resolution unavailable".into()));
        }
        assert_eq!(request.endpoint().as_str(), format!("{IDP}/resolve"));
        let sp = resolver
            .get()
            .ok_or_else(|| SamlError::Invalid("missing SP descriptor".into()))?;
        responses.answer(&provider, sp, "/idp/resolve", request.envelope().as_bytes())
    });
    let service = sp_artifacts.provider(options, SP, credentials.clone())?;
    let sp = SpDescriptor::from_metadata_xml(
        EntityId::try_new(format!("{SP}/metadata"))?,
        service.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    descriptor.get_or_init(|| sp.clone());
    let requests = sp_artifacts.clone();
    let partner = idp.clone();
    let idp_artifacts =
        idp_artifacts.resolve_requests(move |request| {
            assert_eq!(request.endpoint().as_str(), format!("{SP}/resolve"));
            let redeem = |caller| {
                requests.answer(
                    &service,
                    &partner,
                    "/sp/resolve",
                    caller,
                    request.envelope().as_bytes(),
                )
            };
            let caller = idp_peer()?;
            #[cfg(test)]
            let wrong_caller = peer(SP)?;
            #[cfg(test)]
            assert!(matches!(
                redeem(&wrong_caller),
                Err(SamlError::SoapChannelProtection)
            ));
            let reply = redeem(&caller)?;
            #[cfg(test)]
            if matches!(case, Case::Success) {
                let spent = redeem(&caller)?;
                assert_eq!(spent.status, 200);
                let document = Document::parse(&spent.body)
                    .map_err(|error| SamlError::Invalid(error.to_string()))?;
                assert!(!document.descendants().any(|node| node
                    .has_tag_name((saml_rs::constants::namespace::PROTOCOL, "AuthnRequest"))));
            }
            let responder = if matches!(case, Case::WrongPeer) {
                IDP
            } else {
                SP
            };
            Ok((reply, peer(responder)?))
        });
    Ok(Fixture {
        idp,
        credentials,
        options,
        sp_artifacts,
        config,
        sp,
        idp_artifacts,
    })
}

#[cfg(test)]
pub(super) fn full_request_store() -> Result<SpArtifacts, SamlError> {
    Ok(SpArtifacts::default().with_request_store(
        INDEX,
        EndpointUrl::try_new(format!("{SP}/resolve"))?,
        IssuedArtifacts::expire_after(LIFETIME)
            .with_max_entries(0)
            .into(),
    ))
}

pub(super) fn form(html: &str) -> Result<String, Box<dyn std::error::Error>> {
    let document = Document::parse_with_options(
        html,
        ParsingOptions {
            allow_dtd: true,
            ..Default::default()
        },
    )?;
    let form = document
        .descendants()
        .find(|node| node.has_tag_name("form"))
        .ok_or("missing artifact form")?;
    assert_eq!(form.attribute("method"), Some("post"));
    let fields = form
        .descendants()
        .filter(|node| node.has_tag_name("input"))
        .filter_map(|node| Some((node.attribute("name")?, node.attribute("value")?)));
    let mut body = url::form_urlencoded::Serializer::new(String::new());
    for (name, value) in fields {
        assert!(matches!(name, "SAMLart" | "RelayState"));
        body.append_pair(name, value);
    }
    Ok(body.finish())
}
