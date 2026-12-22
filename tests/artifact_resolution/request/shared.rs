use super::*;
use saml_rs::{IssuedRequestArtifact, RequestArtifactStore};
use std::collections::HashMap;
use std::error::Error;
use std::sync::{Arc, Barrier, Mutex};

type Rows = HashMap<(String, Artifact), IssuedRequestArtifact>;
type BeforeConsume = fn(&mut IssuedRequestArtifact) -> Result<(), SamlError>;

#[derive(Clone, Default)]
struct Store {
    elapsed: Duration,
    fail_write: bool,
    rows: Arc<Mutex<Rows>>,
    race: Option<Arc<Barrier>>,
    before_consume: Option<BeforeConsume>,
}

impl Store {
    fn handle(&self) -> IssuedRequestArtifacts {
        IssuedRequestArtifacts::with_store(ARTIFACT_LIFETIME, self.clone())
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Rows>, SamlError> {
        self.rows
            .lock()
            .map_err(|_| SamlError::artifact_store_unavailable(std::io::Error::other("poisoned")))
    }
}

impl RequestArtifactStore for Store {
    fn now(&self) -> Result<SystemTime, SamlError> {
        Ok(SystemTime::UNIX_EPOCH + self.elapsed)
    }

    fn store(
        &mut self,
        issuer: &EntityId,
        artifact: &Artifact,
        entry: IssuedRequestArtifact,
    ) -> Result<(), SamlError> {
        if self.fail_write {
            return Err(SamlError::artifact_store_unavailable(std::io::Error::from(
                std::io::ErrorKind::StorageFull,
            )));
        }
        let key = (issuer.as_str().to_owned(), artifact.clone());
        let mut rows = self.lock()?;
        let now = self.now()?;
        if rows.get(&key).is_some_and(|row| row.expires_at() > now) {
            return Err(SamlError::Invalid("duplicate artifact".into()));
        }
        rows.insert(key, entry);
        Ok(())
    }

    fn lookup(
        &mut self,
        issuer: &EntityId,
        artifact: &Artifact,
    ) -> Result<Option<IssuedRequestArtifact>, SamlError> {
        let row = self
            .lock()?
            .get(&(issuer.as_str().to_owned(), artifact.clone()))
            .cloned();
        if let Some(barrier) = &self.race {
            barrier.wait();
        }
        Ok(row)
    }

    fn consume(
        &mut self,
        issuer: &EntityId,
        artifact: &Artifact,
        expected: &IssuedRequestArtifact,
    ) -> Result<bool, SamlError> {
        let key = (issuer.as_str().to_owned(), artifact.clone());
        let mut rows = self.lock()?;
        let Some(current) = rows.get_mut(&key) else {
            return Ok(false);
        };
        if let Some(change) = self.before_consume {
            change(current)?;
        }
        if current != expected || current.expires_at() <= self.now()? {
            return Ok(false);
        }
        rows.remove(&key);
        Ok(true)
    }
}

fn replica_config() -> Result<(SpConfig, EndpointUrl, SpDescriptor), SamlError> {
    let endpoint = EndpointUrl::try_new("https://sp.example.com/ars")?;
    let config = SpConfig::builder(
        EntityId::try_new(SP_ENTITY_ID)?,
        AcsEndpoint::post("https://sp.example.com/acs")?,
    )
    .validation(sp_validation_without_crypto())
    .artifact_resolution_service(ArtifactResolutionService::new(7, endpoint.clone()))
    .build()?;
    let first = ServiceProvider::new(config.clone());
    let peer = SpDescriptor::from_metadata_xml(
        EntityId::try_new(SP_ENTITY_ID)?,
        first.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    Ok((config, endpoint, peer))
}

#[test]
fn request_store_auto_traits_and_method_references_remain_compatible() {
    use std::panic::{RefUnwindSafe, UnwindSafe};

    fn assert_auto_traits<T: Send + Sync + Unpin + UnwindSafe + RefUnwindSafe>() {}
    assert_auto_traits::<IssuedRequestArtifacts>();
    assert_auto_traits::<IssuedRequestArtifact>();
    let _start = ServiceProvider::start_sso_artifact;
    let _answer = ServiceProvider::answer_artifact_resolve;
}

#[test]
fn a_failed_write_stops_browser_delivery_and_preserves_the_cause() -> Result<(), Box<dyn Error>> {
    let (config, _, _) = replica_config()?;
    let (_, descriptor) = make_idp(IDP_ENTITY_ID)?;
    let store = Store {
        fail_write: true,
        ..Store::default()
    };
    let result = ServiceProvider::new(config).start_sso_artifact(
        &descriptor,
        StartSso::artifact(ArtifactDelivery::post_form(7)),
        &mut store.handle(),
    );
    let Err(SamlError::ArtifactStoreUnavailable { source }) = result else {
        return Err("expected an artifact store failure".into());
    };
    assert_eq!(
        source
            .downcast_ref::<std::io::Error>()
            .map(std::io::Error::kind),
        Some(std::io::ErrorKind::StorageFull)
    );
    Ok(())
}

#[test]
fn replicas_release_the_request_once_after_concurrent_lookups() -> Result<(), Box<dyn Error>> {
    let (config, endpoint, peer) = replica_config()?;
    let first = ServiceProvider::new(config.clone());
    let second = ServiceProvider::new(config.clone());
    let third = ServiceProvider::new(config);
    let (idp, descriptor) = make_idp(IDP_ENTITY_ID)?;
    let (other, wrong) = make_idp(OTHER_ENTITY_ID)?;
    let mut store = Store::default();
    let started = first.start_sso_artifact(
        &descriptor,
        StartSso::artifact(ArtifactDelivery::post_form(7)),
        &mut store.handle(),
    )?;
    let delivered = DeliveredArtifact::from_form(started.outbound.post_form()?.fields())?;
    let issuer = EntityId::try_new(SP_ENTITY_ID)?;
    let artifact = delivered.artifact();
    let entry = store
        .lookup(&issuer, artifact)?
        .ok_or("wrong issuer or key")?;
    assert_eq!(entry.identity_provider(), descriptor.entity_id());
    assert!(!format!("{entry:?}").contains("AuthnRequest"));
    assert!(!format!("{:?}", store.handle()).contains("AuthnRequest"));

    let hostile = other.resolve_request_artifact(
        &peer,
        delivered.clone(),
        confidential(),
        without_replay_cache(),
    )?;
    let answer = second.answer_artifact_resolve(
        &wrong,
        hostile.request().envelope(),
        &endpoint,
        &mut store.handle(),
        confidential(),
    )?;
    assert_eq!(
        answer.release(),
        ArtifactRelease::Withheld(ArtifactWithheld::DifferentPresenter)
    );

    let pending = idp.resolve_request_artifact(
        &peer,
        delivered.clone(),
        confidential(),
        without_replay_cache(),
    )?;
    let resolve = pending.request().envelope();
    let answer = |sp: &ServiceProvider, mut handle: IssuedRequestArtifacts| {
        sp.answer_artifact_resolve(&descriptor, resolve, &endpoint, &mut handle, confidential())
    };
    store.before_consume = Some(|_| {
        Err(SamlError::artifact_store_unavailable(
            std::io::Error::other("private backend error"),
        ))
    });
    let failure = answer(&second, store.handle())?;
    assert_eq!(
        failure.release(),
        ArtifactRelease::Withheld(ArtifactWithheld::StoreUnavailable)
    );
    assert_eq!(
        failure
            .error()
            .and_then(Error::source)
            .ok_or("missing cause")?
            .to_string(),
        "private backend error"
    );
    assert!(!failure
        .response()
        .envelope()
        .contains("private backend error"));
    assert!(!failure.response().envelope().contains("AuthnRequest"));

    store.before_consume = Some(|row| {
        *row = IssuedRequestArtifact::new(
            row.identity_provider().clone(),
            "<replacement/>",
            row.expires_at(),
        );
        Ok(())
    });
    let replaced = answer(&second, store.handle())?;
    assert_eq!(
        replaced.release(),
        ArtifactRelease::Withheld(ArtifactWithheld::NotOutstanding)
    );
    assert!(!replaced.response().envelope().contains("AuthnRequest"));
    assert_eq!(
        store
            .lookup(&issuer, artifact)?
            .ok_or("replacement lost")?
            .message_xml(),
        "<replacement/>"
    );

    store
        .lock()?
        .insert((issuer.as_str().to_owned(), artifact.clone()), entry);
    store.before_consume = None;
    store.race = Some(Arc::new(Barrier::new(2)));
    let [a, b] = std::thread::scope(|scope| -> Result<_, Box<dyn Error>> {
        let worker = scope.spawn(|| answer(&third, store.handle()));
        let b = answer(&second, store.handle())?;
        Ok([worker.join().map_err(|_| "worker panicked")??, b])
    })?;
    let (winner, loser) = if a.release() == ArtifactRelease::Returned {
        (a, b)
    } else {
        (b, a)
    };
    assert_eq!(
        loser.release(),
        ArtifactRelease::Withheld(ArtifactWithheld::NotOutstanding)
    );
    assert!(!loser.response().envelope().contains("AuthnRequest"));
    let received = pending.finish(winner.response().envelope(), without_replay_cache())?;
    assert_eq!(received.message().id(), started.pending.request_id());
    Ok(())
}

#[test]
fn replicas_use_the_issuing_lifetime_and_store_clock() -> Result<(), Box<dyn Error>> {
    let (config, endpoint, peer) = replica_config()?;
    let first = ServiceProvider::new(config.clone());
    let second = ServiceProvider::new(config);
    let (idp, descriptor) = make_idp(IDP_ENTITY_ID)?;
    let store = Store::default();
    let lifetime = Duration::from_secs(17);
    for (elapsed, expected) in [
        (
            lifetime - Duration::from_nanos(1),
            ArtifactRelease::Returned,
        ),
        (
            lifetime,
            ArtifactRelease::Withheld(ArtifactWithheld::NotOutstanding),
        ),
    ] {
        let started = first.start_sso_artifact(
            &descriptor,
            StartSso::artifact(ArtifactDelivery::post_form(7)),
            &mut IssuedRequestArtifacts::with_store(lifetime, store.clone()),
        )?;
        let delivered = DeliveredArtifact::from_form(started.outbound.post_form()?.fields())?;
        let pending =
            idp.resolve_request_artifact(&peer, delivered, confidential(), without_replay_cache())?;
        let mut replica = store.clone();
        replica.elapsed = elapsed;
        if elapsed == lifetime {
            replica.before_consume =
                Some(|_| Err(SamlError::Invalid("expired entry reached consume".into())));
        }
        let answer = second.answer_artifact_resolve(
            &descriptor,
            pending.request().envelope(),
            &endpoint,
            &mut replica.handle(),
            confidential(),
        )?;
        assert_eq!(answer.release(), expected);
        assert_eq!(
            answer.response().envelope().contains("AuthnRequest"),
            expected == ArtifactRelease::Returned
        );
    }
    Ok(())
}

#[cfg(unix)]
mod sqlite;

#[test]
fn invalid_redirect_endpoint_prevents_request_artifact_storage() -> Result<(), SamlError> {
    let (config, _, _) = replica_config()?;
    let (idp, _) = make_idp(IDP_ENTITY_ID)?;
    let descriptor = IdpDescriptor::from_metadata_xml(
        EntityId::try_new(IDP_ENTITY_ID)?,
        &idp.metadata_xml().replace("/art\"", "/art&#xA0;\""),
        MetadataTrustPolicy::Unverified,
    )?;
    let store = Store::default();
    let result = ServiceProvider::new(config).start_sso_artifact(
        &descriptor,
        StartSso::artifact(ArtifactDelivery::redirect(7)),
        &mut store.handle(),
    );
    assert!(store.lock()?.is_empty());
    assert!(matches!(result, Err(SamlError::Invalid(_))));
    Ok(())
}
