use crate::{binding, EntityId, SamlError};
use url::Url;

/// An external SAML discovery service and the SP's dedicated GET callback.
///
/// Configure both URLs locally. Keep browser state on the server and verify
/// it on return. Anyone can send a discovery response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveryService {
    service: Url,
    callback: Url,
    parameter: String,
}

impl DiscoveryService {
    /// Use the default response parameter, `entityID`.
    ///
    /// # Errors
    ///
    /// See [`Self::with_return_id_param`].
    pub fn try_new(service: &str, callback: &str) -> Result<Self, SamlError> {
        Self::with_return_id_param(service, callback, "entityID")
    }

    /// Use a custom response parameter such as `idp`.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] for non-HTTPS URLs, credentials, fragments,
    /// an existing discovery parameter at the service, or a callback that
    /// already contains the response parameter. Use an unreserved ASCII name.
    pub fn with_return_id_param(
        service: &str,
        callback: &str,
        name: &str,
    ) -> Result<Self, SamlError> {
        let service = endpoint(service)?;
        let callback = endpoint(callback)?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
        {
            return Err(SamlError::Invalid(
                "invalid discovery response parameter name".into(),
            ));
        }
        if service.query_pairs().any(|(key, _)| {
            matches!(
                key.as_ref(),
                "entityID" | "return" | "returnIDParam" | "policy" | "isPassive"
            )
        }) {
            return Err(SamlError::Invalid(
                "service URL already contains a discovery parameter".into(),
            ));
        }
        if callback.query_pairs().any(|(key, _)| key == name) {
            return Err(SamlError::Invalid(
                "callback already contains the discovery response parameter".into(),
            ));
        }
        Ok(Self {
            service,
            callback,
            parameter: name.into(),
        })
    }

    /// The callback location published in SP metadata, without query parameters.
    pub fn location(&self) -> &str {
        &self.callback[..url::Position::AfterPath]
    }

    pub(crate) fn request(&self, entity_id: &EntityId) -> String {
        let mut url = self.service.clone();
        url.query_pairs_mut()
            .append_pair("entityID", entity_id.as_str())
            .append_pair("return", self.callback.as_str());
        if self.parameter != "entityID" {
            url.query_pairs_mut()
                .append_pair("returnIDParam", &self.parameter);
        }
        url.into()
    }

    pub(crate) fn response(&self, query: &str) -> Result<Option<EntityId>, SamlError> {
        binding::single_query_value(query, &self.parameter)?
            .map(EntityId::try_new)
            .transpose()
    }
}

fn endpoint(value: &str) -> Result<Url, SamlError> {
    let url = Url::parse(value).map_err(|err| SamlError::Invalid(err.to_string()))?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(SamlError::Invalid(
            "discovery requires HTTPS URLs without credentials or fragments".into(),
        ));
    }
    Ok(url)
}
