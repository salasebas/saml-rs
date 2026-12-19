use saml_rs::{
    ClockSkew, EntityId, LogoutRequest, LogoutSubject, OutstandingLogout, Received, SsoSession,
};
use saml_rs_web::{LogoutSessions, StoreError, VerifiedLogout};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, MutexGuard},
};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

#[derive(Default, Clone)]
pub(crate) struct Sessions(Arc<Mutex<State>>);

#[derive(Default)]
struct State {
    active: HashMap<String, (EntityId, LogoutSubject)>,
    logouts: Vec<Record>,
}

struct Record {
    expires: OffsetDateTime,
    request: Received<LogoutRequest>,
    logout: OutstandingLogout,
}

impl Sessions {
    fn lock(&self) -> Result<MutexGuard<'_, State>, StoreError> {
        let mut state = self
            .0
            .lock()
            .map_err(|_| StoreError::Unavailable("session lock poisoned".into()))?;
        let now = OffsetDateTime::now_utc();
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
    fn revoke(&self, verified: VerifiedLogout<'_>) -> Result<(), StoreError> {
        let mut state = self.lock()?;
        if let Some(logout) = verified
            .outstanding_logout()
            .map_err(|e| StoreError::Unavailable(e.into()))?
        {
            let deadline = OffsetDateTime::parse(logout.not_on_or_after().as_str(), &Rfc3339)
                .map_err(|e| StoreError::Unavailable(e.into()))?;
            let skew =
                time::Duration::milliseconds(ClockSkew::five_minutes().not_on_or_after_millis());
            state.logouts.push(Record {
                expires: deadline.saturating_add(skew),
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
