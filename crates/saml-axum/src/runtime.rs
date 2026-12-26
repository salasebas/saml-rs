use std::sync::Arc;

use saml_rs::ReplayCache;
use saml_web::Replay;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::Error;

#[derive(Clone)]
pub(crate) struct Runtime {
    permits: Arc<Semaphore>,
    artifact_permits: Arc<Semaphore>,
    cache: Replay,
}

impl Runtime {
    pub(crate) fn new<R>(replay: R, concurrency: usize) -> Result<Self, Error>
    where
        R: ReplayCache + Clone + Send + Sync + 'static,
    {
        if !(1..=Semaphore::MAX_PERMITS).contains(&concurrency) {
            return Err(Error::Configuration("invalid SAML concurrency limit"));
        }
        Ok(Self {
            permits: Arc::new(Semaphore::new(concurrency)),
            artifact_permits: Arc::new(Semaphore::new(concurrency)),
            cache: Replay::new(replay),
        })
    }

    pub(crate) async fn run<T: Send + 'static>(
        &self,
        task: impl FnOnce(&mut dyn ReplayCache) -> Result<T, Error> + Send + 'static,
    ) -> Result<T, Error> {
        self.acquire()?.run(task).await
    }

    pub(crate) fn acquire(&self) -> Result<Exchange, Error> {
        self.admit(&self.permits)
    }

    pub(crate) fn acquire_artifact(&self) -> Result<Exchange, Error> {
        self.admit(&self.artifact_permits)
    }

    fn admit(&self, permits: &Arc<Semaphore>) -> Result<Exchange, Error> {
        let permit = permits
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::Busy)?;
        Ok(Exchange {
            permit: Arc::new(permit),
            cache: self.cache.clone(),
        })
    }
}

pub(crate) struct Exchange {
    permit: Arc<OwnedSemaphorePermit>,
    cache: Replay,
}

impl Exchange {
    pub(crate) async fn run<T: Send + 'static>(
        &mut self,
        task: impl FnOnce(&mut dyn ReplayCache) -> Result<T, Error> + Send + 'static,
    ) -> Result<T, Error> {
        let permit = Arc::clone(&self.permit);
        let replay = self.cache.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            task(replay.cache().as_mut())
        })
        .await
        .map_err(|err| Error::Internal(Box::new(err)))?
    }
}
