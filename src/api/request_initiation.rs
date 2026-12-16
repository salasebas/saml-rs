use crate::binding::{raw_query_params, single_parameter};
use crate::{
    AuthnRequest, EntityId, ForceAuthn, IdpDescriptor, IsPassive, SamlError, ServiceProvider,
    StartSso, Started,
};

/// A sign-in link received at the SP's Request Initiation endpoint.
///
/// Accept GET only. Look up the selected ID in your configured IdPs. If it
/// is unknown, explain the failure. If absent, prompt or use a local default.
/// Keep the pending request and validated return location in browser-bound
/// application state.
#[derive(Debug)]
pub struct RequestInitiation {
    entity_id: Option<EntityId>,
    target: Option<String>,
    force_authn: Option<ForceAuthn>,
    passive: Option<IsPassive>,
}

impl RequestInitiation {
    /// Decode the GET query after the first `?` in the URL. Unknown parameters have no effect.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::DuplicateBindingParameter`] for repeated known
    /// parameters or [`SamlError::Invalid`] for invalid UTF-8 in a known
    /// value, an empty ID, or a flag other than `true` or `false`.
    pub fn from_query(query: &str) -> Result<Self, SamlError> {
        let params = raw_query_params(query, &["entityID", "target", "forceAuthn", "isPassive"])?;
        let value =
            |name| single_parameter(params.iter().map(|p| (p.name, p.value.as_str())), name);
        let flag = |name| {
            value(name)?
                .map(|v| {
                    v.parse::<bool>()
                        .map_err(|_| SamlError::Invalid(format!("{name} must be true or false")))
                })
                .transpose()
        };
        Ok(Self {
            entity_id: value("entityID")?.map(EntityId::try_new).transpose()?,
            target: value("target")?.map(str::to_owned),
            force_authn: flag("forceAuthn")?.map(ForceAuthn::from_bool),
            passive: flag("isPassive")?.map(IsPassive::from_bool),
        })
    }

    /// The requested IdP identifier. Never fetch metadata from this input.
    pub fn entity_id(&self) -> Option<&EntityId> {
        self.entity_id.as_ref()
    }

    /// Untrusted return location. Validate it against local policy before
    /// use and supply a local default when absent.
    pub fn target(&self) -> Option<&str> {
        self.target.as_deref()
    }

    /// Start SSO with a configured IdP. A link can require fresh or passive
    /// authentication but cannot clear either requirement set by the caller.
    /// The target never becomes `RelayState`.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::RequestInitiationIdpMismatch`] if the link selects
    /// another IdP. Otherwise propagates [`ServiceProvider::start_sso`] errors.
    pub fn start_sso(
        &self,
        sp: &ServiceProvider,
        idp: &IdpDescriptor,
        mut options: StartSso,
    ) -> Result<Started<AuthnRequest>, SamlError> {
        if self.entity_id().is_some_and(|id| id != idp.entity_id()) {
            return Err(SamlError::RequestInitiationIdpMismatch);
        }
        if options.force_authn != Some(ForceAuthn::Required) {
            options.force_authn = self.force_authn.or(options.force_authn);
        }
        if options.passive != Some(IsPassive::Required) {
            options.passive = self.passive.or(options.passive);
        }
        sp.start_sso(idp, options)
    }
}
