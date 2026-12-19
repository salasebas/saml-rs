use super::*;
use saml_rs::error::{SignatureVerificationReason, TimeWindowField};
use saml_rs::{
    AcsEndpoint, AuthnRequest, Credentials, IdentityProvider, IdpConfig, IdpDescriptor, Inbound,
    MetadataLifetime, MetadataTrustPolicy, NameId, NameIdFormat, PrivateKeyPem, ReplayPolicy,
    RespondSso, SamlError, SamlValidationContext, ServiceProvider, SpConfig, SpDescriptor,
    SsoAssertion, SsoEndpoint, StartSso, Started, X509Credential,
};
use std::sync::{Arc, RwLock};

struct Snapshot {
    idp: IdpDescriptor,
    refresh: SystemTime,
    expires: SystemTime,
}

#[derive(Default)]
struct Tenant {
    snapshot: RwLock<Option<Arc<Snapshot>>>,
    replay: std::sync::Mutex<saml_rs::InMemoryReplayCache>,
}

impl Tenant {
    fn current(&self, now: SystemTime) -> Result<Arc<Snapshot>> {
        self.snapshot
            .read()
            .map_err(|_| "snapshot lock poisoned")?
            .as_ref()
            .filter(|s| now < s.expires)
            .cloned()
            .ok_or_else(|| "no valid metadata".into())
    }
}

struct Publisher<'a> {
    resolver: MdqResolver<'a>,
    tenant: Arc<Tenant>,
}

impl<'a> Publisher<'a> {
    fn new(base: &str, entity: &str, pins: &'a [CertificatePem]) -> Result<Self> {
        Ok(Self {
            resolver: MdqResolver::new(
                base,
                EntityId::try_new(entity)?,
                pins,
                Duration::from_secs(86400),
            )?,
            tenant: Arc::default(),
        })
    }

    async fn refresh(&mut self, client: &Client, now: impl Fn() -> SystemTime) -> Result<()> {
        let body = fetch(client, self.resolver.request_url()).await?;
        let retrieved = now();
        let idp = self
            .resolver
            .import_idp(std::str::from_utf8(&body)?, retrieved)?;
        let deadlines = idp.deadlines(retrieved)?;
        let snapshot = Arc::new(Snapshot {
            idp: idp.clone(),
            refresh: deadlines.refresh_at.ok_or("missing refresh deadline")?,
            expires: deadlines.effective_valid_until.ok_or("missing expiry")?,
        });
        if snapshot.refresh <= retrieved || snapshot.expires <= now() {
            return Err("metadata cannot be cached".into());
        }
        *self
            .tenant
            .snapshot
            .write()
            .map_err(|_| "snapshot lock poisoned")? = Some(snapshot);
        Ok(())
    }
}

const ALPHA: &str = "http://localhost:8080/realms/alpha";
const BETA: &str = "http://localhost:8080/realms/beta";

fn at(seconds: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(1_893_456_000 + seconds)
}

fn issuer(
    entity: &str,
    key: &X509Credential,
    additional: Option<&X509Credential>,
) -> Result<IdentityProvider> {
    let mut keys = Credentials::default().with_signing_credential(key.clone());
    if let Some(next) = additional {
        keys = keys.with_additional_signing_certificate(next.certificate().clone());
    }
    let config = IdpConfig::builder(
        EntityId::try_new(entity)?,
        SsoEndpoint::post(if entity == ALPHA {
            "https://alpha.example/sso"
        } else {
            "https://beta.example/sso"
        })?,
    )
    .credentials(keys)
    .metadata_lifetime(MetadataLifetime::ValidUntilAndCacheDuration {
        valid_until: at(600),
        cache_duration: Duration::from_secs(60),
    })
    .build()?;
    Ok(IdentityProvider::new(config))
}

fn finish(
    sp: &ServiceProvider,
    started: Started<AuthnRequest>,
    signer: &IdentityProvider,
    tenant: &Tenant,
    now: SystemTime,
) -> Result<()> {
    let local = SpDescriptor::from_metadata_xml(
        EntityId::try_new("https://sp.example")?,
        sp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    let request = signer.receive_sso(
        &local,
        Inbound::post(started.outbound.post_form()?.fields().to_vec()),
        SamlValidationContext::new(now, ReplayPolicy::NoCache),
    )?;
    let response = signer.respond_sso(
        &local,
        &request,
        SsoAssertion::new(
            NameId::new("alice@example.com").with_format(NameIdFormat::EmailAddress),
            now,
        ),
        RespondSso::post(),
    )?;
    let mut replay = tenant.replay.lock().map_err(|_| "replay lock poisoned")?;
    sp.finish_sso(
        &tenant.current(now)?.idp,
        &started.pending,
        Inbound::post(response.post_form()?.fields().to_vec()),
        SamlValidationContext::new(now, ReplayPolicy::RequireCache(&mut *replay)),
    )?;
    Ok(())
}

#[tokio::test]
async fn tenant_rotation() -> Result<()> {
    let publisher = X509Credential::new(
        CertificatePem::new(CERT),
        PrivateKeyPem::new(include_str!(
            "../../../../tests/fixtures/key/idp/provider_matrix_privkey.pkcs8.pem"
        )),
    );
    let other = X509Credential::new(
        CertificatePem::new(include_str!(
            "../../../../tests/fixtures/key/sp/cert.unencrypted.pkcs8.cer"
        )),
        PrivateKeyPem::new(include_str!(
            "../../../../tests/fixtures/key/sp/privkey.unencrypted.pkcs8.pem"
        )),
    );
    let old = X509Credential::new(
        CertificatePem::new(include_str!("../../../axum-sp/keys/sp-cert.pem")),
        PrivateKeyPem::new(include_str!("../../../axum-sp/keys/sp-key.pem")),
    );
    let next = X509Credential::new(
        CertificatePem::new(include_str!(
            "../../../axum-sp/keys/keycloak-realm-cert.pem"
        )),
        PrivateKeyPem::new(include_str!("../../../axum-sp/keys/keycloak-realm-key.pem")),
    );
    let beta_key = X509Credential::new(
        CertificatePem::new(include_str!(
            "../../../../tests/fixtures/interop/simplesamlphp-2.5.2/sp-signing-cert.pem"
        )),
        PrivateKeyPem::new(include_str!(
            "../../../../tests/fixtures/interop/simplesamlphp-2.5.2/sp-signing-key.pem"
        )),
    );
    let first = issuer(ALPHA, &old, None)?.with_clock(|| at(0));
    let overlap = issuer(ALPHA, &old, Some(&next))?;
    let last = issuer(ALPHA, &next, None)?.with_clock(|| at(0));
    let second = issuer(BETA, &beta_key, None)?.with_clock(|| at(0));
    let xml = first.signed_metadata_xml(&publisher)?;
    let feed = Arc::new(RwLock::new((StatusCode::OK, xml.clone())));
    let source = feed.clone();
    let base = serve(Router::new().fallback(get(move || {
        let body = source.read().unwrap_or_else(|e| e.into_inner()).clone();
        async move { body }
    })))
    .await?;
    let publish = |body| -> Result<()> {
        *feed.write().map_err(|_| "feed lock poisoned")? = (StatusCode::OK, body);
        Ok(())
    };
    let client = client_builder().no_proxy().build()?;
    let mut alpha = Publisher::new(&base, ALPHA, std::slice::from_ref(publisher.certificate()))?;
    let reader = alpha.tenant.clone();
    let mut beta = Publisher::new(&base, BETA, std::slice::from_ref(other.certificate()))?;
    let sp = ServiceProvider::new(
        SpConfig::builder(
            EntityId::try_new("https://sp.example")?,
            AcsEndpoint::post("https://sp.example/acs")?,
        )
        .build()?,
    )
    .with_clock(|| at(0));
    let start = |sp: &ServiceProvider, tenant: &Tenant| -> Result<Started<AuthnRequest>> {
        sp.start_sso(&tenant.current(sp.now())?.idp, StartSso::post())
            .map_err(Into::into)
    };
    alpha.refresh(&client, || at(0)).await?;
    publish(second.signed_metadata_xml(&other)?)?;
    beta.refresh(&client, || at(0)).await?;
    finish(&sp, start(&sp, &reader)?, &first, &reader, at(0))?;
    let pending = start(&sp, &reader)?;
    publish(overlap.signed_metadata_xml(&publisher)?)?;
    alpha.refresh(&client, || at(0)).await?;
    finish(&sp, pending, &last, &reader, at(0))?;
    finish(&sp, start(&sp, &reader)?, &first, &reader, at(0))?;
    let retiring = start(&sp, &reader)?;
    publish(include_str!("alpha.xml").to_owned())?;
    alpha.refresh(&client, || at(0)).await?;
    let current = reader.current(at(0))?;
    assert_eq!(current.refresh, at(60));
    assert_eq!(current.expires, at(120));
    let retired = finish(&sp, retiring, &first, &reader, at(0))
        .err()
        .ok_or("retired key")?;
    assert!(matches!(
        retired.downcast_ref::<SamlError>(),
        Some(SamlError::SignatureVerification {
            reason: SignatureVerificationReason::XmlSignature,
            ..
        })
    ));
    publish(second.signed_metadata_xml(&publisher)?)?;
    let foreign = alpha
        .refresh(&client, || at(60))
        .await
        .err()
        .ok_or("wrong realm")?;
    assert!(
        matches!(foreign.downcast_ref::<SamlError>(), Some(SamlError::Invalid(message)) if message.contains(BETA) && message.contains(ALPHA))
    );
    assert!(Arc::ptr_eq(&current, &reader.current(at(60))?));

    for (body, expected) in [
        (
            first.signed_metadata_xml(&other)?,
            SignatureVerificationReason::XmlSignature,
        ),
        (
            xml.replace("alpha.example", "tampered.example"),
            SignatureVerificationReason::ReferenceDigest,
        ),
    ] {
        publish(body)?;
        let error = alpha
            .refresh(&client, || at(60))
            .await
            .err()
            .ok_or("bad signature")?;
        assert!(
            matches!(error.downcast_ref::<SamlError>(), Some(SamlError::SignatureVerification { reason, .. }) if *reason == expected),
            "{error:?}"
        );
        assert!(Arc::ptr_eq(&current, &reader.current(at(60))?));
    }

    *feed.write().map_err(|_| "feed lock poisoned")? =
        (StatusCode::SERVICE_UNAVAILABLE, String::new());
    let outage = alpha
        .refresh(&client, || at(119))
        .await
        .err()
        .ok_or("publisher offline")?;
    assert_eq!(outage.to_string(), "MDQ returned 503 Service Unavailable");
    let sp = sp.with_clock(|| at(119));
    let last = last.with_clock(|| at(119));
    finish(&sp, start(&sp, &reader)?, &last, &reader, at(119))?;

    publish(include_str!("alpha.xml").to_owned())?;
    let error = alpha
        .refresh(&client, || at(120))
        .await
        .err()
        .ok_or("expired role")?;
    assert!(matches!(
        error.downcast_ref::<SamlError>(),
        Some(SamlError::TimeWindowInvalid {
            field: TimeWindowField::MetadataValidUntil,
            ..
        })
    ));
    let sp = sp.with_clock(|| at(120));
    assert!(matches!(start(&sp, &reader), Err(error) if error.to_string() == "no valid metadata"));
    let second = second.with_clock(|| at(120));
    finish(
        &sp,
        start(&sp, &beta.tenant)?,
        &second,
        &beta.tenant,
        at(120),
    )?;
    Ok(())
}
