use super::{EndpointUrl, IdpConfigBuilder, SpConfigBuilder};
use crate::ManageNameIdService;

impl SpConfigBuilder {
    /// Append an HTTP-Redirect `ManageNameIDService` endpoint at `location`.
    ///
    /// This turns on name identifier management over HTTP-Redirect for this
    /// service provider. saml-rs does not implement SOAP name identifier
    /// management for a service provider.
    pub fn manage_name_id_redirect_service(self, location: EndpointUrl) -> Self {
        self.manage_name_id_service(ManageNameIdService::redirect(location))
    }

    /// Append an HTTP-Redirect name identifier management service with separate URLs.
    pub fn manage_name_id_redirect_service_with_response_location(
        self,
        location: EndpointUrl,
        response_location: EndpointUrl,
    ) -> Self {
        self.manage_name_id_service(ManageNameIdService::redirect_with_response_location(
            location,
            response_location,
        ))
    }

    pub(crate) fn manage_name_id_service(mut self, service: ManageNameIdService) -> Self {
        self.metadata.manage_name_id_services.push(service);
        self
    }
}

impl IdpConfigBuilder {
    /// Append a SOAP or HTTP-Redirect `ManageNameIDService` endpoint.
    ///
    /// This turns on name identifier management over that binding.
    /// [`IdentityProvider::start_name_id_management`](crate::IdentityProvider::start_name_id_management)
    /// and
    /// [`IdentityProvider::receive_name_id_management`](crate::IdentityProvider::receive_name_id_management)
    /// fail without a SOAP endpoint, and the `_redirect` operations without an
    /// HTTP-Redirect one.
    pub fn manage_name_id_service(mut self, service: ManageNameIdService) -> Self {
        self.metadata.manage_name_id_services.push(service);
        self
    }
}
