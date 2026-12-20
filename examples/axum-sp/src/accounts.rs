//! Application policy for a router serving one tenant.

use std::sync::Arc;

use saml_rs::{EntityId, NameId, NameIdFormat, SsoSession};
use tokio::sync::{mpsc, oneshot};

use crate::{handlers::Failure, Tenant};

/// A link provisioned independently of the incoming assertion.
#[derive(Clone)]
pub struct LinkedAccount {
    pub id: u64,
    pub tenant: Tenant,
    pub issuer: EntityId,
    pub name_id: NameId,
    pub active: bool,
}

/// The example store supplies a snapshot for each login.
#[derive(Clone)]
pub struct Accounts(mpsc::Sender<SnapshotRequest>);

pub type SnapshotRequest = oneshot::Sender<Arc<[LinkedAccount]>>;

impl Accounts {
    /// Serve a fixed set of links on the current Tokio runtime.
    ///
    /// # Panics
    ///
    /// Panics if called outside a Tokio runtime.
    pub fn in_memory(links: impl Into<Arc<[LinkedAccount]>>) -> Self {
        let links = links.into();
        let (accounts, mut requests) = Self::channel();
        tokio::spawn(async move {
            while let Some(reply) = requests.recv().await {
                let _ = reply.send(links.clone());
            }
        });
        accounts
    }

    /// Connect the ACS to the application's account store.
    pub fn channel() -> (Self, mpsc::Receiver<SnapshotRequest>) {
        let (sender, receiver) = mpsc::channel(16);
        (Self(sender), receiver)
    }

    pub(crate) async fn resolve(
        &self,
        tenant: Tenant,
        session: &SsoSession,
    ) -> Result<u64, Failure> {
        let name_id = session
            .name_id()
            .filter(|id| {
                id.format() == Some(&NameIdFormat::Persistent) && !id.value().trim().is_empty()
            })
            .ok_or(Failure::Refused)?;
        let (reply, snapshot) = oneshot::channel();
        self.0.send(reply).await.map_err(|_| Failure::Internal)?;
        let accounts = snapshot.await.map_err(|_| Failure::Internal)?;
        let mut matches = accounts.iter().filter(|account| {
            account.tenant == tenant
                && &account.issuer == session.issuer()
                && account.name_id.strongly_matches(name_id)
        });
        let account = matches.next().ok_or(Failure::Refused)?;
        if !account.active || matches.next().is_some() {
            return Err(Failure::Refused);
        }
        Ok(account.id)
    }
}
