use crate::{endpoint, invalid, metadata, replay, Delivery, Query, Replay, Result, LIFETIME};
use rocket::{
    data::{self, Data, FromData, ToByteUnit},
    get,
    http::{uri::Reference, ContentType, Cookie, CookieJar, Method, SameSite, Status},
    response::Redirect,
    routes, Request, Route, State,
};
use saml_rs::{
    Credentials, EndpointUrl, FormField, IdpDescriptor, Inbound, LogoutSubject,
    PendingAuthnRequest, PendingLogoutRequest, RelayState, SamlError, ServiceProvider, SsoSession,
};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Instant,
};
use url::form_urlencoded;

/// One SP and trusted IdP with process-local pending requests and replay claims.
#[derive(Clone)]
pub struct Sp(Arc<Connection>);

struct Connection {
    sp: ServiceProvider,
    idp: IdpDescriptor,
    acs: EndpointUrl,
    slo: EndpointUrl,
    logins: Pending<(PendingAuthnRequest, Redirect)>,
    logouts: Pending<PendingLogoutRequest>,
    replay: Replay,
}

struct Pending<T>(Mutex<HashMap<String, (Instant, String, T)>>);

fn token() -> Result<String> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(|_| Status::InternalServerError)?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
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

impl<T> Pending<T> {
    fn save(&self, jar: &CookieJar<'_>, relay: RelayState, value: T) -> Result<()> {
        let secret = token()?;
        let mut map = self.0.lock().map_err(|_| Status::ServiceUnavailable)?;
        map.retain(|_, (start, _, _)| start.elapsed() < LIFETIME);
        if map.len() >= 1024 {
            return Err(Status::ServiceUnavailable);
        }
        map.insert(
            secret.clone(),
            (Instant::now(), relay.as_str().to_owned(), value),
        );
        jar.add(cookie(&relay, secret));
        Ok(())
    }

    fn take(&self, jar: &CookieJar<'_>, relay: Option<RelayState>) -> Result<T> {
        let relay = relay
            .filter(|r| r.as_str().len() == 64 && r.as_str().bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or(Status::BadRequest)?;
        let removal = cookie(&relay, String::new());
        let key = jar.get(removal.name()).ok_or(Status::Forbidden)?.value();
        let mut map = self.0.lock().map_err(|_| Status::ServiceUnavailable)?;
        let (start, expected, _) = map.get(key).ok_or(Status::BadRequest)?;
        if expected != relay.as_str() || start.elapsed() >= LIFETIME {
            return Err(Status::Forbidden);
        }
        jar.remove(removal);
        map.remove(key)
            .map(|(_, _, value)| value)
            .ok_or(Status::BadRequest)
    }
}

impl Sp {
    /// Build the SP at its public mount URL, without a trailing slash.
    ///
    /// # Errors
    /// Returns a core configuration error for invalid URLs or credentials.
    pub fn new(
        base: &str,
        idp: IdpDescriptor,
        credentials: Credentials,
    ) -> std::result::Result<Self, SamlError> {
        let acs = EndpointUrl::try_new(format!("{base}/acs"))?;
        let slo = EndpointUrl::try_new(format!("{base}/slo"))?;
        let sp = ServiceProvider::builder(format!("{base}/metadata"))
            .acs_post(acs.as_str())
            .slo_redirect(slo.as_str())
            .credentials(credentials)
            .build()?;
        Ok(Self(Arc::new(Connection {
            sp,
            idp,
            acs,
            slo,
            logins: Pending(Mutex::default()),
            logouts: Pending(Mutex::default()),
            replay: replay(),
        })))
    }

    /// Mount alongside the host's POST ACS and logout handlers.
    pub fn routes() -> Vec<Route> {
        routes![sp_metadata, login, slo]
    }

    /// Start Redirect logout after the host revokes its local session.
    ///
    /// # Errors
    /// Fails if the request cannot be issued or stored.
    pub fn logout(&self, jar: &CookieJar<'_>, subject: &LogoutSubject) -> Result<Delivery> {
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
        c.logouts.save(jar, relay, started.pending)?;
        Ok(delivery)
    }
}

#[get("/metadata")]
fn sp_metadata(state: &State<Sp>) -> (ContentType, &str) {
    metadata(state.0.sp.metadata_xml())
}

#[get("/login")]
fn login(state: &State<Sp>, jar: &CookieJar<'_>, query: Query<'_>) -> Result<Delivery> {
    let c = &state.0;
    let base = endpoint(c.acs.as_str())?;
    let mut paths = form_urlencoded::parse(query.raw.as_bytes()).filter(|(k, _)| k == "return_to");
    let path = paths.next().map(|(_, v)| v).unwrap_or("/".into());
    if paths.next().is_some()
        || !path.starts_with('/')
        || path.starts_with("//")
        || path.contains(['\\', char::REPLACEMENT_CHARACTER])
        || path.chars().any(char::is_control)
    {
        return Err(Status::BadRequest);
    }
    let target = base.join(&path).map_err(|_| Status::BadRequest)?;
    if target.origin() != base.origin() || target.path().starts_with("//") {
        return Err(Status::BadRequest);
    }
    let target = Reference::parse_owned(target.into()).map_err(|_| Status::BadRequest)?;
    let relay = RelayState::try_new(token()?).map_err(invalid)?;
    let started =
        c.sp.identity_provider(&c.idp)
            .login()
            .relay_state(relay.clone())
            .redirect()
            .map_err(invalid)?;
    let delivery = Delivery::new(&started.outbound)?;
    c.logins
        .save(jar, relay, (started.pending, Redirect::to(target)))?;
    Ok(delivery)
}

#[get("/slo")]
fn slo(state: &State<Sp>, jar: &CookieJar<'_>, query: Query<'_>) -> Result<&'static str> {
    let c = &state.0;
    if query.path != endpoint(c.slo.as_str())?.path() {
        return Err(Status::BadRequest);
    }
    let input = Inbound::redirect(query.raw);
    let pending = c
        .logouts
        .take(jar, input.unverified_relay_state().map_err(invalid)?)?;
    let mut cache = c.replay.lock().map_err(|_| Status::ServiceUnavailable)?;
    let validation =
        c.sp.validation_with_cache(&mut *cache)
            .with_replay_retention(std::time::Duration::from_secs(3600))
            .with_recipient_endpoint(c.slo.clone());
    c.sp.identity_provider(&c.idp)
        .finish_logout(&pending, validation)
        .inbound(input)
        .map_err(invalid)?;
    Ok("Signed out")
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
        if req.method() != Method::Post
            || req.uri().path().as_str() != endpoint(state.0.acs.as_str())?.path()
        {
            return Err(Status::BadRequest);
        }
        if req.headers().get("Content-Type").count() != 1
            || !req.content_type().is_some_and(|ct| ct.is_form())
        {
            return Err(Status::UnsupportedMediaType);
        }
        let limit = req
            .limits()
            .get("saml")
            .or_else(|| req.limits().get("forms"))
            .unwrap_or(32.kibibytes());
        let bytes = data
            .open(limit)
            .into_bytes()
            .await
            .map_err(|_| Status::BadRequest)?;
        if !bytes.is_complete() {
            return Err(Status::PayloadTooLarge);
        }
        percent_encoding::percent_decode(&bytes)
            .decode_utf8()
            .map_err(|_| Status::BadRequest)?;
        let mut fields = Vec::new();
        for (key, value) in form_urlencoded::parse(&bytes) {
            if !matches!(key.as_ref(), "SAMLResponse" | "RelayState")
                || value.is_empty()
                || fields.iter().any(|f: &FormField| f.name() == key)
            {
                return Err(Status::BadRequest);
            }
            fields.push(FormField::new(key, value));
        }
        if fields.len() != 2 {
            return Err(Status::BadRequest);
        }
        let input = Inbound::post(fields);
        let (pending, redirect) = state.0.logins.take(
            req.cookies(),
            input.unverified_relay_state().map_err(invalid)?,
        )?;
        rocket::tokio::task::spawn_blocking(move || {
            let c = &state.0;
            let mut cache = c.replay.lock().map_err(|_| Status::ServiceUnavailable)?;
            let validation =
                c.sp.validation_with_cache(&mut *cache)
                    .with_recipient_endpoint(c.acs.clone());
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
