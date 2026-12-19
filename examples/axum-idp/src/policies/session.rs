use saml_rs::{
    AuthnContextComparison, AuthnContextReference, AuthnRequest, IsPassive, SubordinateStatusCode,
};
use std::time::{Duration, SystemTime};

const SESSION_LIFETIME: Duration = Duration::from_secs(900);

pub(super) fn authenticate(
    request: &AuthnRequest,
    context: &AuthnContextReference,
    now: SystemTime,
    age: Option<Duration>,
    interactive: bool,
) -> Result<SystemTime, SubordinateStatusCode> {
    if let Some(requested) = request.requested_authn_context() {
        if requested.comparison() == AuthnContextComparison::Better
            || !requested.references().contains(context)
        {
            return Err(SubordinateStatusCode::no_authn_context());
        }
    }
    if let Some(age) =
        age.filter(|age| *age < SESSION_LIFETIME && !request.requires_fresh_authentication())
    {
        return Ok(now - age);
    }
    if request.passive() == Some(IsPassive::Required) {
        return Err(SubordinateStatusCode::no_passive());
    }
    if !interactive {
        return Err(SubordinateStatusCode::authn_failed());
    }
    Ok(now)
}
