use super::{IdpConfigBuilder, IdpMetadataConfig, SpConfigBuilder, SpMetadataConfig};
use crate::EndpointUrl;

impl SpConfigBuilder {
    /// Append a PAOS assertion consumer for ECP. Its index must be unique
    /// across all assertion consumers, including browser endpoints.
    pub fn paos_acs(mut self, url: EndpointUrl, index: u16) -> Self {
        self.metadata.paos_acs.push((url, index));
        self
    }
}

impl SpMetadataConfig {
    /// PAOS assertion consumer URLs and indexes in publication order.
    pub fn paos_acs(&self) -> &[(EndpointUrl, u16)] {
        &self.paos_acs
    }
}

impl IdpConfigBuilder {
    /// Append a SOAP single sign-on service for ECP.
    pub fn soap_sso(mut self, url: EndpointUrl) -> Self {
        self.metadata.soap_sso.push(url);
        self
    }
}

impl IdpMetadataConfig {
    /// SOAP single sign-on services in publication order.
    pub fn soap_sso(&self) -> &[EndpointUrl] {
        &self.soap_sso
    }
}
