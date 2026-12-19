use super::{ACS, credentials, denied, sign_in};
use axum::{
    Router,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Redirect},
};
use axum_extra::extract::PrivateCookieJar;
use kellnr_http::state::{AppState, AppStateData};
use saml_rs::{IdpDescriptor, SsoRequestBinding};
use saml_rs_axum::{Error, Saml, VerifiedLogin};

pub(super) fn routes(peer: IdpDescriptor) -> (Router<AppStateData>, String) {
    let saml = Saml::builder("http://127.0.0.1:17853/saml", peer)
        .entity_id(ACS)
        .credentials(credentials())
        .login_binding(SsoRequestBinding::Post)
        .allow_loopback_http()
        .on_error(|error| match error {
            Error::Saml(source) if denied(source) => StatusCode::FORBIDDEN.into_response(),
            _ => error.status().into_response(),
        })
        .in_memory()
        .unwrap();
    (saml.routes(complete), saml.metadata_xml().to_owned())
}

async fn complete(
    jar: PrivateCookieJar,
    State(state): AppState,
    login: VerifiedLogin,
) -> Result<(PrivateCookieJar, Redirect), StatusCode> {
    sign_in(jar, state, login.session().name_id_value()).await
}
