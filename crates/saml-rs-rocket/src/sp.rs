use crate::{endpoint, invalid, metadata, replay, Delivery, LoginOptions, Query, Replay, Result};
use rocket::{
    data::{self, Data, FromData},
    get,
    http::{uri::Reference, ContentType, Cookie, CookieJar, SameSite, Status},
    response::Redirect,
    routes, Request, Route, State,
};
use saml_rs::{
    Credentials, EndpointUrl, IdpDescriptor, Inbound, LogoutSubject, PendingAuthnRequest,
    PendingAuthnRequestSnapshot, PendingLogoutRequest, PendingLogoutRequestSnapshot, RelayState,
    SamlError, ServiceProvider, SsoResponseBinding, SsoSession, StartSso,
};
use saml_rs_web::Attempts;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Instant, SystemTime},
};
use url::form_urlencoded;

/// One SP and trusted IdP with configurable pending requests and replay claims.
#[derive(Clone)]
pub struct Sp(Arc<Connection>);

#[derive(Clone)]
struct Connection {
    sp: Arc<ServiceProvider>,
    idp: IdpDescriptor,
    base: String,
    options: LoginOptions,
    slo: EndpointUrl,
    logins: Pending<(PendingAuthnRequestSnapshot, String)>,
    logouts: Pending<PendingLogoutRequestSnapshot>,
    replay: Replay,
}

fn token() -> Result<String> {
    saml_rs_web::token().map_err(|_| Status::InternalServerError)
}

fn cookie(relay: &RelayState, secret: String) -> Cookie<'static> {
    Cookie::build((format!("__Host-saml_{}", relay.as_str()), secret))
        .path("/")
        .http_only(true)
        .secure(true)
        .same_site(SameSite::None)
        .max_age(rocket::time::Duration::seconds(300))
        .build()
}

type LocalEntries<T> = HashMap<String, (Instant, RelayState, T)>;

#[derive(Clone)]
enum Pending<T> {
    Local(Arc<Mutex<LocalEntries<T>>>),
    Shared(Attempts),
}

impl<T: serde::Serialize + serde::de::DeserializeOwned> Pending<T> {
    fn save_local(&self, jar: &CookieJar<'_>, relay: RelayState, value: T) -> Result<()> {
        let Self::Local(entries) = self else {
            return Err(Status::ServiceUnavailable);
        };
        let secret = token()?;
        let mut map = entries.lock().map_err(|_| Status::ServiceUnavailable)?;
        map.retain(|_, (start, _, _)| start.elapsed() < crate::LIFETIME);
        if map.len() >= 1024 || map.contains_key(&secret) {
            return Err(Status::ServiceUnavailable);
        }
        map.insert(secret.clone(), (Instant::now(), relay.clone(), value));
        jar.add(cookie(&relay, secret));
        Ok(())
    }

    async fn save(
        &self,
        now: SystemTime,
        jar: &CookieJar<'_>,
        relay: RelayState,
        value: T,
    ) -> Result<()> {
        let Self::Shared(store) = self else {
            return self.save_local(jar, relay, value);
        };
        let secret = token()?;
        store
            .save(now, relay.as_str(), &secret, &value)
            .await
            .map_err(|_| Status::ServiceUnavailable)?;
        jar.add(cookie(&relay, secret));
        Ok(())
    }

    async fn take(
        &self,
        now: SystemTime,
        jar: &CookieJar<'_>,
        relay: Option<RelayState>,
    ) -> Result<T> {
        let relay = relay
            .filter(|r| r.as_str().len() == 64 && r.as_str().bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or(Status::BadRequest)?;
        let removal = cookie(&relay, String::new());
        let secret = jar.get(removal.name()).ok_or(Status::Forbidden)?.value();
        let value = match self {
            Self::Local(entries) => {
                let mut map = entries.lock().map_err(|_| Status::ServiceUnavailable)?;
                let (start, expected, _) = map.get(secret).ok_or(Status::BadRequest)?;
                if expected != &relay || start.elapsed() >= crate::LIFETIME {
                    return Err(Status::Forbidden);
                }
                map.remove(secret).ok_or(Status::BadRequest)?.2
            }
            Self::Shared(store) => store
                .take(now, relay.as_str(), secret)
                .await
                .map_err(|_| Status::ServiceUnavailable)?
                .ok_or(Status::BadRequest)?,
        };
        jar.remove(removal);
        Ok(value)
    }
}

fn return_to(base: &url::Url, path: &str) -> Result<Redirect> {
    let target = saml_rs_web::local_return(base, path).map_err(|_| Status::BadRequest)?;
    Ok(Redirect::to(
        Reference::parse_owned(target.into()).map_err(|_| Status::BadRequest)?,
    ))
}

impl Sp {
    /// Share one pending capacity across login and logout. Replay cache clones
    /// must share atomic claims. Configure every replica before mounting it.
    /// Use [`Self::login_async`] and [`Self::logout_async`] after configuring stores.
    #[must_use]
    pub fn with_stores(
        mut self,
        pending: impl crate::PendingStore + 'static,
        replay: impl saml_rs::ReplayCache + Clone + Send + Sync + 'static,
    ) -> Self {
        let pending = Arc::new(pending);
        let state = Arc::make_mut(&mut self.0);
        let peer = state.idp.entity_id().as_str();
        state.logins = Pending::Shared(Attempts::new(
            env!("CARGO_PKG_NAME"),
            &state.base,
            peer,
            "acs",
            pending.clone(),
        ));
        state.logouts = Pending::Shared(Attempts::new(
            env!("CARGO_PKG_NAME"),
            state.slo.as_str(),
            peer,
            "slo",
            pending,
        ));
        state.replay = Replay::new(replay);
        self
    }

    /// Build the SP at its public mount URL, without a trailing slash.
    ///
    /// # Errors
    /// Returns a core configuration error for invalid URLs or credentials.
    pub fn new(
        base: &str,
        idp: IdpDescriptor,
        credentials: Credentials,
    ) -> std::result::Result<Self, SamlError> {
        Self::with_login_options(base, idp, credentials, LoginOptions::default())
    }

    /// Configure additional assertion consumers under the public mount URL.
    ///
    /// # Errors
    /// Returns a core configuration error for invalid URLs or credentials.
    pub fn with_login_options(
        base: &str,
        idp: IdpDescriptor,
        credentials: Credentials,
        options: LoginOptions,
    ) -> std::result::Result<Self, SamlError> {
        if base.ends_with('/') || !endpoint(base).is_ok_and(|url| url.query().is_none()) {
            return Err(SamlError::Invalid("invalid SP mount URL".into()));
        }
        let slo = EndpointUrl::try_new(format!("{base}/slo"))?;
        let sp = options.provider(base, credentials)?;
        Ok(Self(Arc::new(Connection {
            logins: Pending::Local(Arc::default()),
            logouts: Pending::Local(Arc::default()),
            sp: Arc::new(sp),
            idp,
            base: base.to_owned(),
            options,
            slo,
            replay: replay(),
        })))
    }

    /// Mount alongside the host's POST ACS and logout handlers.
    pub fn routes() -> Vec<Route> {
        routes![sp_metadata, login, slo]
    }

    /// Start login with the default local store and a local return path.
    /// The adapter replaces any supplied RelayState with a fresh correlation token.
    ///
    /// # Errors
    /// Fails for unsafe targets, disabled bindings or unavailable pending storage.
    pub fn login(&self, jar: &CookieJar<'_>, path: &str, options: StartSso) -> Result<Delivery> {
        let (delivery, relay, snapshot) = self.start_login(path, options)?;
        self.0
            .logins
            .save_local(jar, relay, (snapshot, path.to_owned()))?;
        Ok(delivery)
    }

    /// Start login with local or application-supplied storage.
    /// The adapter replaces any supplied RelayState with a fresh correlation token.
    ///
    /// # Errors
    /// Fails for unsafe targets, disabled bindings or unavailable pending storage.
    pub async fn login_async(
        &self,
        jar: &CookieJar<'_>,
        path: &str,
        options: StartSso,
    ) -> Result<Delivery> {
        let (delivery, relay, snapshot) = self.start_login(path, options)?;
        self.0
            .logins
            .save(self.0.sp.now(), jar, relay, (snapshot, path.to_owned()))
            .await?;
        Ok(delivery)
    }

    fn start_login(
        &self,
        path: &str,
        options: StartSso,
    ) -> Result<(Delivery, RelayState, PendingAuthnRequestSnapshot)> {
        let c = &self.0;
        return_to(&endpoint(&c.base)?, path)?;
        let relay = RelayState::try_new(token()?).map_err(invalid)?;
        let started = c
            .options
            .start(&c.base, &c.sp, &c.idp, options, relay.clone())
            .map_err(invalid)?;
        let delivery = Delivery::new(&started.outbound)?;
        Ok((delivery, relay, started.pending.snapshot()))
    }

    /// Start logout with the default local store after revoking the session.
    ///
    /// # Errors
    /// Fails if the request cannot be issued or stored.
    pub fn logout(&self, jar: &CookieJar<'_>, subject: &LogoutSubject) -> Result<Delivery> {
        let (delivery, relay, snapshot) = self.start_logout(subject)?;
        self.0.logouts.save_local(jar, relay, snapshot)?;
        Ok(delivery)
    }

    /// Start logout with local or application-supplied storage.
    ///
    /// # Errors
    /// Fails if the request cannot be issued or stored.
    pub async fn logout_async(
        &self,
        jar: &CookieJar<'_>,
        subject: &LogoutSubject,
    ) -> Result<Delivery> {
        let (delivery, relay, snapshot) = self.start_logout(subject)?;
        self.0
            .logouts
            .save(self.0.sp.now(), jar, relay, snapshot)
            .await?;
        Ok(delivery)
    }

    fn start_logout(
        &self,
        subject: &LogoutSubject,
    ) -> Result<(Delivery, RelayState, PendingLogoutRequestSnapshot)> {
        let c = &self.0;
        endpoint(c.slo.as_str())?;
        let relay = RelayState::try_new(token()?).map_err(invalid)?;
        let started =
            c.sp.identity_provider(&c.idp)
                .logout_subject(subject)
                .relay_state(relay.clone())
                .redirect()
                .map_err(invalid)?;
        let delivery = Delivery::new(&started.outbound)?;
        Ok((delivery, relay, started.pending.snapshot()))
    }
}

#[get("/metadata")]
fn sp_metadata(state: &State<Sp>) -> (ContentType, &str) {
    metadata(state.0.sp.metadata_xml())
}

#[get("/login")]
async fn login(state: &State<Sp>, jar: &CookieJar<'_>, query: Query<'_>) -> Result<Delivery> {
    let c = &state.0;
    if query.path != endpoint(&format!("{}/login", c.base))?.path() {
        return Err(Status::BadRequest);
    }
    let mut paths = form_urlencoded::parse(query.raw.as_bytes()).filter(|(k, _)| k == "return_to");
    let path = paths.next().map(|(_, v)| v).unwrap_or("/".into());
    if paths.next().is_some() || path.contains(char::REPLACEMENT_CHARACTER) {
        return Err(Status::BadRequest);
    }
    state.login_async(jar, &path, StartSso::redirect()).await
}

#[get("/slo")]
async fn slo(state: &State<Sp>, jar: &CookieJar<'_>, query: Query<'_>) -> Result<&'static str> {
    let c = &state.0;
    if query.path != endpoint(c.slo.as_str())?.path() {
        return Err(Status::BadRequest);
    }
    let input = Inbound::redirect(query.raw.to_owned());
    let snapshot = c
        .logouts
        .take(
            c.sp.now(),
            jar,
            input.unverified_relay_state().map_err(invalid)?,
        )
        .await?;
    let pending = PendingLogoutRequest::from_snapshot(snapshot).map_err(invalid)?;
    let c = c.clone();
    rocket::tokio::task::spawn_blocking(move || {
        let mut cache = c.replay.cache();
        let validation =
            c.sp.validation_with_cache(&mut *cache)
                .with_replay_retention(std::time::Duration::from_secs(3600))
                .with_recipient_endpoint(c.slo.clone());
        c.sp.identity_provider(&c.idp)
            .finish_logout(&pending, validation)
            .inbound(input)
            .map_err(invalid)?;
        Ok("Signed out")
    })
    .await
    .map_err(|_| Status::InternalServerError)?
}

/// A correlated, verified POST response. The host still authorizes the subject.
pub struct VerifiedLogin {
    session: SsoSession,
    redirect: Redirect,
}

impl VerifiedLogin {
    /// The validated identity and session details.
    pub fn session(&self) -> &SsoSession {
        &self.session
    }
    /// Return to the local target selected before login.
    pub fn redirect(self) -> Redirect {
        self.redirect
    }

    async fn read(req: &Request<'_>, data: Data<'_>) -> Result<Self> {
        let state = req
            .rocket()
            .state::<Sp>()
            .ok_or(Status::InternalServerError)?
            .clone();
        let c = &state.0;
        let path = req.uri().path().as_str();
        let (leaf, binding) = if path == endpoint(&format!("{}/acs", c.base))?.path() {
            ("acs", SsoResponseBinding::Post)
        } else if c.options.simple_sign()
            && path == endpoint(&format!("{}/simple-sign", c.base))?.path()
        {
            ("simple-sign", SsoResponseBinding::SimpleSign)
        } else {
            return Err(Status::BadRequest);
        };
        let fields = crate::form(req, data, "SAMLResponse", binding.into()).await?;
        let input = if binding == SsoResponseBinding::SimpleSign {
            Inbound::simple_sign(fields)
        } else {
            Inbound::post(fields)
        };
        let (snapshot, path) = c
            .logins
            .take(
                c.sp.now(),
                req.cookies(),
                input.unverified_relay_state().map_err(invalid)?,
            )
            .await?;
        let pending = PendingAuthnRequest::from_snapshot(snapshot).map_err(invalid)?;
        if pending.acs().binding() != binding
            || pending.acs().location().as_str() != format!("{}/{leaf}", c.base)
        {
            return Err(Status::Forbidden);
        }
        let redirect = return_to(&endpoint(&c.base)?, &path)?;
        rocket::tokio::task::spawn_blocking(move || {
            let c = &state.0;
            let mut cache = c.replay.cache();
            let validation =
                c.sp.validation_with_cache(&mut *cache)
                    .with_recipient_endpoint(pending.acs().location().clone());
            let session =
                c.sp.finish_sso(&c.idp, &pending, input, validation)
                    .map_err(invalid)?;
            Ok(Self { session, redirect })
        })
        .await
        .map_err(|_| Status::InternalServerError)?
    }
}

#[rocket::async_trait]
impl<'r> FromData<'r> for VerifiedLogin {
    type Error = ();
    async fn from_data(req: &'r Request<'_>, data: Data<'r>) -> data::Outcome<'r, Self> {
        match Self::read(req, data).await {
            Ok(login) => data::Outcome::Success(login),
            Err(status) => data::Outcome::Error((status, ())),
        }
    }
}

/// A verified IdP-initiated login without browser correlation.
/// Apply a separate account policy and choose a fixed local destination.
pub struct UnsolicitedLogin(SsoSession);

impl UnsolicitedLogin {
    /// The validated identity and session details.
    pub fn session(&self) -> &SsoSession {
        &self.0
    }

    async fn read(req: &Request<'_>, data: Data<'_>) -> Result<Self> {
        let state = req
            .rocket()
            .state::<Sp>()
            .ok_or(Status::InternalServerError)?
            .clone();
        let url = format!("{}/unsolicited", state.0.base);
        if !state.0.options.unsolicited() || req.uri().path().as_str() != endpoint(&url)?.path() {
            return Err(Status::BadRequest);
        }
        let acs = EndpointUrl::try_new(url).map_err(invalid)?;
        let input = Inbound::post(
            crate::form(req, data, "SAMLResponse", saml_rs::constants::Binding::Post).await?,
        );
        rocket::tokio::task::spawn_blocking(move || {
            let c = &state.0;
            let mut cache = c.replay.cache();
            let validation =
                c.sp.validation_with_cache(&mut *cache)
                    .with_recipient_endpoint(acs);
            c.sp.accept_unsolicited_sso(&c.idp, input, validation)
                .map(Self)
                .map_err(invalid)
        })
        .await
        .map_err(|_| Status::InternalServerError)?
    }
}

#[rocket::async_trait]
impl<'r> FromData<'r> for UnsolicitedLogin {
    type Error = ();
    async fn from_data(req: &'r Request<'_>, data: Data<'r>) -> data::Outcome<'r, Self> {
        match Self::read(req, data).await {
            Ok(login) => data::Outcome::Success(login),
            Err(status) => data::Outcome::Error((status, ())),
        }
    }
}
