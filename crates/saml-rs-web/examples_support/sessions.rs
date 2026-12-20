use saml_rs::{
    ClockSkew, EntityId, LogoutRequest, LogoutSubject, OutstandingLogout, Received, SsoSession,
};
use saml_rs_web::{LogoutSessions, StoreError, VerifiedLogout};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, MutexGuard},
    time::SystemTime,
};

#[derive(Default, Clone)]
pub(crate) struct Sessions(
    Arc<Mutex<State>>,
    #[cfg(test)] Arc<std::sync::atomic::AtomicUsize>,
);

#[derive(Default)]
struct State {
    active: HashMap<String, (EntityId, LogoutSubject)>,
    logouts: Vec<Record>,
}

struct Record {
    expires: SystemTime,
    request: Received<LogoutRequest>,
    logout: OutstandingLogout,
}

impl Sessions {
    #[cfg(all(
        test,
        any(
            feature = "crypto-bergshamra",
            feature = "crypto-rustcrypto",
            feature = "crypto-aws-lc",
            feature = "crypto-fips"
        )
    ))]
    pub(crate) fn completions(&self) -> usize {
        self.1.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn lock(&self) -> Result<MutexGuard<'_, State>, StoreError> {
        let mut state = self
            .0
            .lock()
            .map_err(|_| StoreError::Unavailable("session lock poisoned".into()))?;
        let now = SystemTime::now();
        state.logouts.retain(|record| record.expires > now);
        Ok(state)
    }

    pub(crate) fn insert(&self, id: String, session: &SsoSession) -> Result<(), StoreError> {
        let subject = session.logout_subject().ok_or(StoreError::Conflict)?;
        let mut state = self.lock()?;
        if state.logouts.iter().any(|record| {
            record
                .request
                .matches_sp_session(session.issuer(), &subject)
        }) {
            return Err(StoreError::Conflict);
        }
        state.active.insert(id, (session.issuer().clone(), subject));
        Ok(())
    }

    pub(crate) fn remove(&self, id: &str) -> Result<Option<LogoutSubject>, StoreError> {
        Ok(self.lock()?.active.remove(id).map(|(_, subject)| subject))
    }

    pub(crate) fn len(&self) -> Result<usize, StoreError> {
        Ok(self.lock()?.active.len())
    }

    pub(crate) fn contains_key(&self, id: &str) -> Result<bool, StoreError> {
        Ok(self.lock()?.active.contains_key(id))
    }
}

impl LogoutSessions for Sessions {
    #[cfg(test)]
    fn completed(&self) {
        self.1.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    fn revoke(&self, verified: VerifiedLogout<'_>) -> Result<(), StoreError> {
        let mut state = self.lock()?;
        if let Some(logout) = verified
            .outstanding_logout()
            .map_err(|e| StoreError::Unavailable(e.into()))?
        {
            let expires = logout
                .expires_at(ClockSkew::five_minutes())
                .map_err(|e| StoreError::Unavailable(e.into()))?;
            state.logouts.push(Record {
                expires,
                request: verified.request().clone(),
                logout,
            });
        }
        state
            .active
            .retain(|_, (issuer, subject)| !verified.request().matches_sp_session(issuer, subject));
        Ok(())
    }

    fn outstanding(&self) -> Result<Vec<OutstandingLogout>, StoreError> {
        Ok(self
            .lock()?
            .logouts
            .iter()
            .map(|record| record.logout.clone())
            .collect())
    }
}
