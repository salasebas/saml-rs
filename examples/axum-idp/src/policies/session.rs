use saml_rs::{
    AuthnContextComparison, AuthnContextReference, AuthnContextStrengths, AuthnRequest, IsPassive,
    SubordinateStatusCode,
};
use std::time::{Duration, SystemTime};

const SESSION_LIFETIME: Duration = Duration::from_secs(900);

pub(super) struct Methods<'a> {
    pub(super) password: AuthnContextReference,
    pub(super) mfa: AuthnContextReference,
    pub(super) strengths: &'a AuthnContextStrengths,
}

impl Methods<'_> {
    pub(super) fn authenticate(
        &self,
        request: &AuthnRequest,
        now: SystemTime,
        age: Option<Duration>,
        interactive: bool,
    ) -> Result<(&AuthnContextReference, SystemTime), SubordinateStatusCode> {
        let requested = request.requested_authn_context();
        let meets = |method: &AuthnContextReference| {
            requested.is_none_or(|r| self.strengths.satisfies(r, method))
        };
        let passive = request.passive() == Some(IsPassive::Required);
        let prefer_mfa = interactive
            && !passive
            && requested.is_some_and(|r| {
                r.comparison() == AuthnContextComparison::Maximum
                    || r.references()
                        .iter()
                        .find(|&reference| reference == &self.password || reference == &self.mfa)
                        == Some(&self.mfa)
            });
        let methods = if prefer_mfa {
            [&self.mfa, &self.password]
        } else {
            [&self.password, &self.mfa]
        };
        let method = methods
            .into_iter()
            .find(|method| meets(method))
            .ok_or_else(SubordinateStatusCode::no_authn_context)?;
        if let Some(age) = age.filter(|age| {
            method == &self.password
                && *age < SESSION_LIFETIME
                && !request.requires_fresh_authentication()
        }) {
            return Ok((method, now - age));
        }
        if passive {
            return Err(SubordinateStatusCode::no_passive());
        }
        if !interactive {
            return Err(SubordinateStatusCode::authn_failed());
        }
        Ok((method, now))
    }
}
