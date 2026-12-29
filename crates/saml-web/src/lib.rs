//! Browser rules shared by the web adapters.
mod execution;
pub use execution::{Execution, Permit};
mod diagnostics;
pub use diagnostics::{
    Deployment, Diagnostic, DiagnosticField, DiagnosticKind, SpDiagnostics, StoreScope,
};
mod setup;
pub use setup::{Clock, MountedSp, SpSetup};

mod cookie;
pub use cookie::{request_cookie, InvalidCookie};
mod event;
pub use event::{Event, Observer, Outcome, Stage};
mod tenants;
pub use tenants::{TenantRegistry, TenantResolver, TrustedIdp, Unavailable};
mod login;
pub use login::{
    idp_login, login_form, sso_endpoints, IdpLogin, LoginAction, LoginInput, LoginMessage,
    LoginOptions,
};
use saml_rs::PostForm;
use url::Url;

/// Generate an independent 256-bit token for a browser exchange or request ID.
///
/// # Errors
/// Returns the operating system error if random bytes are unavailable.
pub fn token() -> Result<String, getrandom::Error> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes)?;
    Ok(hex(&bytes))
}

/// Encode a token or pending key in lowercase hexadecimal.
pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8] = b"0123456789abcdef";
    bytes
        .iter()
        .flat_map(|b| [b >> 4, b & 15])
        .map(|v| char::from(DIGITS[usize::from(v)]))
        .collect()
}

/// Resolve a decoded return path against the configured public URL.
///
/// # Errors
/// Rejects nonlocal paths and ambiguous slashes before and after URL normalization.
pub fn local_return(base: &Url, path: &str) -> Result<Url, &'static str> {
    if !path.starts_with('/')
        || path.starts_with("//")
        || path.contains('\\')
        || path.chars().any(char::is_control)
    {
        return Err("expected a local return path");
    }
    let url = base.join(path).map_err(|_| "invalid return path")?;
    if url.origin() != base.origin() || url.path().starts_with("//") {
        return Err("invalid return origin");
    }
    Ok(url)
}

/// Restrict a POST document to the core's script and the validated action origin.
pub fn post_csp(action: &Url) -> String {
    format!(
        "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; script-src {}; form-action {}",
        PostForm::AUTO_SUBMIT_SCRIPT_HASH, action.origin().ascii_serialization(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grouped_routes_require_literal_segments() -> Result<(), url::ParseError> {
        for path in ["/org//auth", "/org/%2Fauth", "/{tenant}", "/saml*"] {
            let base = Url::parse(&format!("https://app.example{path}"))?;
            assert!(
                matches!(route_prefix(&base), Err(saml_rs::SamlError::Invalid(_))),
                "{path}"
            );
        }
        Ok(())
    }

    #[test]
    fn local_paths_stay_unambiguous_after_normalization() -> Result<(), Box<dyn std::error::Error>>
    {
        let base = Url::parse("https://app.example/saml/acs")?;
        assert_eq!(
            local_return(&base, "/a/../account?tab=profile")?.as_str(),
            "https://app.example/account?tab=profile"
        );
        for path in [
            "//app.example/account",
            "/\\other.example",
            "/\taccount",
            "account",
        ] {
            assert_eq!(
                local_return(&base, path),
                Err("expected a local return path"),
                "{path:?}"
            );
        }
        assert_eq!(
            local_return(&base, "/a/%2e%2e//other.example"),
            Err("invalid return origin")
        );
        Ok(())
    }

    #[test]
    fn form_action_allows_only_the_destination_origin() -> Result<(), url::ParseError> {
        let action = Url::parse("https://sp.example:8443/acs?tenant=staff")?;
        let policy = post_csp(&action);
        assert_eq!(
            policy
                .split("; ")
                .find(|rule| rule.starts_with("form-action ")),
            Some("form-action https://sp.example:8443")
        );
        Ok(())
    }
}

mod attempts;
#[cfg(feature = "redis")]
mod redis_store;
mod store;
pub use attempts::{valid_context_id, Attempts, LoginAttempt, Replay};
#[cfg(feature = "redis")]
pub use redis_store::RedisStore;
pub use store::{MemoryStore, PendingStore, StoreError};

mod logout;
pub use logout::{
    answer_logout, answer_logout_with_outcome, finish_logout, logout_return, start_logout,
    LogoutAttempt, LogoutHooks, LogoutMessage, LogoutSessions, VerifiedLogout,
};

mod artifact;
pub use artifact::{
    artifact_form, artifact_query, AuthenticatedSoapPeer, IdpArtifacts, SoapReply, SpArtifacts,
    ARTIFACT_LIMIT, ARTIFACT_REPLAY_LIMIT, REQUEST_ID_RETENTION,
};

mod issuance;
pub use issuance::issue_artifact;

/// Return a literal mount path for grouped SP routes.
///
/// # Errors
/// Rejects empty segments, escapes and framework pattern syntax.
pub fn route_prefix(base: &Url) -> Result<&str, saml_rs::SamlError> {
    let path = base.path();
    if !path.starts_with('/')
        || path.split('/').skip(1).any(|segment| {
            segment.is_empty()
                || !segment
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
        })
    {
        return Err(saml_rs::SamlError::Invalid(
            "expected a literal SP route prefix".into(),
        ));
    }
    Ok(path)
}
