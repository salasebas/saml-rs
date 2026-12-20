use super::{token, Failure, Outcome, RelayState, Step, STORAGE};
use rocket::http::{Cookie, CookieJar, SameSite, Status};
use saml_rs_web::Attempts;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime},
};

pub(super) enum Start {
    Monotonic(Instant),
    Host(SystemTime),
}

impl Start {
    fn age(&self, now: SystemTime) -> Option<Duration> {
        match self {
            Self::Monotonic(start) => Some(start.elapsed()),
            Self::Host(start) => now.duration_since(*start).ok(),
        }
    }

    fn expired(&self, now: SystemTime, lifetime: Duration) -> bool {
        self.age(now).is_some_and(|age| age >= lifetime)
    }
}

fn cookie(relay: &RelayState, secret: String, lifetime: Duration) -> Cookie<'static> {
    Cookie::build((format!("__Host-saml_{}", relay.as_str()), secret))
        .path("/")
        .http_only(true)
        .secure(true)
        .same_site(SameSite::None)
        .max_age(rocket::time::Duration::seconds(lifetime.as_secs() as i64))
        .build()
}

type LocalEntries<T> = HashMap<String, (Start, RelayState, T)>;

#[derive(Clone)]
pub(super) enum Pending<T> {
    Local(Arc<Mutex<LocalEntries<T>>>, bool, Duration),
    Shared(Attempts),
}

impl<T: serde::Serialize + serde::de::DeserializeOwned> Pending<T> {
    pub(super) fn local(injected: bool, lifetime: Duration) -> Self {
        Self::Local(Arc::default(), injected, lifetime)
    }

    pub(super) fn set_connection(&mut self, id: &str) {
        match self {
            Self::Local(entries, ..) => *entries = Arc::default(),
            Self::Shared(store) => store.set_connection(id),
        }
    }

    pub(super) fn save_local(
        &self,
        now: SystemTime,
        jar: &CookieJar<'_>,
        relay: RelayState,
        value: T,
    ) -> Step<()> {
        let Self::Local(entries, injected, lifetime) = self else {
            return Err(STORAGE);
        };
        let secret = token()?;
        let mut map = entries.lock().map_err(|_| STORAGE)?;
        map.retain(|_, (start, _, _)| !start.expired(now, *lifetime));
        if map.len() >= 1024 || map.contains_key(&secret) {
            return Err(STORAGE);
        }
        map.insert(
            secret.clone(),
            (
                if *injected {
                    Start::Host(now)
                } else {
                    Start::Monotonic(Instant::now())
                },
                relay.clone(),
                value,
            ),
        );
        jar.add(cookie(&relay, secret, *lifetime));
        Ok(())
    }

    pub(super) async fn save(
        &self,
        now: SystemTime,
        jar: &CookieJar<'_>,
        relay: RelayState,
        value: T,
    ) -> Step<()> {
        let Self::Shared(store) = self else {
            return self.save_local(now, jar, relay, value);
        };
        let secret = token()?;
        store
            .save(now, relay.as_str(), &secret, &value)
            .await
            .map_err(|_| STORAGE)?;
        jar.add(cookie(&relay, secret, store.lifetime()));
        Ok(())
    }

    pub(super) async fn take(
        &self,
        now: SystemTime,
        jar: &CookieJar<'_>,
        relay: Option<RelayState>,
    ) -> Step<T> {
        let relay = relay
            .filter(|r| r.as_str().len() == 64 && r.as_str().bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or(Failure(Status::BadRequest, Outcome::CorrelationFailed))?;
        let removal = cookie(&relay, String::new(), Duration::ZERO);
        let secret = jar
            .get(removal.name())
            .ok_or(Failure(Status::Forbidden, Outcome::CorrelationFailed))?
            .value();
        let value = match self {
            Self::Local(entries, _, lifetime) => {
                let mut map = entries.lock().map_err(|_| STORAGE)?;
                let (start, expected, _) = map
                    .get(secret)
                    .ok_or(Failure(Status::BadRequest, Outcome::CorrelationFailed))?;
                if expected != &relay || start.age(now).is_none_or(|age| age >= *lifetime) {
                    return Err(Failure(Status::Forbidden, Outcome::CorrelationFailed));
                }
                map.remove(secret)
                    .ok_or(Failure(Status::BadRequest, Outcome::CorrelationFailed))?
                    .2
            }
            Self::Shared(store) => store
                .take(now, relay.as_str(), secret)
                .await
                .map_err(|_| STORAGE)?
                .ok_or(Failure(Status::BadRequest, Outcome::CorrelationFailed))?,
        };
        jar.remove(removal);
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[rocket::async_test]
    async fn delayed_save_keeps_both_attempts() -> Result<(), Box<dyn std::error::Error>> {
        let client = rocket::local::asynchronous::Client::untracked(rocket::build()).await?;
        let store = Pending::local(true, Duration::from_secs(300));
        let jar = client.cookies();
        let earlier = SystemTime::UNIX_EPOCH;
        let later = earlier + Duration::from_secs(1);
        let first = RelayState::try_new("a".repeat(64))?;
        let second = RelayState::try_new("b".repeat(64))?;
        store
            .save_local(later, &jar, second.clone(), 2)
            .map_err(|_| "second save failed")?;
        store
            .save_local(earlier, &jar, first.clone(), 1)
            .map_err(|_| "first save failed")?;
        for (relay, expected) in [(first, 1), (second, 2)] {
            let browser = jar
                .get_pending(&format!("__Host-saml_{}", relay.as_str()))
                .ok_or("missing cookie")?;
            let request = client.post("/acs").cookie(browser);
            let value = store
                .take(later, request.inner().cookies(), Some(relay))
                .await
                .map_err(|_| "lost live attempt")?;
            assert_eq!(value, expected);
        }
        Ok(())
    }
}
