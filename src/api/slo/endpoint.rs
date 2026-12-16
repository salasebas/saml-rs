use super::{IdpDescriptor, LogoutBinding, Peer, SamlError, ServiceProvider, StartSlo};
use crate::constants::Binding;
use crate::metadata::{EndpointDirection, LogoutDestination, Metadata};
use crate::model::{choose_peer_endpoint, PeerEndpointTransport};

impl ServiceProvider {
    /// Read the selected IdP request endpoint's `aslo:supportsAsynchronous`.
    ///
    /// Pass the same options to [`Self::start_async_slo`] or [`Self::start_slo`].
    /// `Some(true)` advertises support and `Some(false)` declines it. With
    /// `None`, the endpoint makes no statement. An out-of-band agreement
    /// can establish support. Neither start method requires this lookup.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::UnsupportedBinding`] for SOAP and [`SamlError::Invalid`]
    /// for an invalid boolean on the selected endpoint. Applies the metadata
    /// validity and endpoint selection checks of [`Self::start_slo`].
    pub fn async_slo_support(
        &self,
        idp: &IdpDescriptor,
        options: &StartSlo,
    ) -> Result<Option<bool>, SamlError> {
        options.check_async_binding()?;
        let peer = Peer::from_idp(idp, self.now())?;
        peer_logout_endpoint(
            peer.metadata,
            options.binding,
            EndpointDirection::Request,
            options.transport(),
        )?
        .async_slo_support()
    }
}

impl StartSlo {
    pub(super) fn check_async_binding(&self) -> Result<(), SamlError> {
        match self.binding {
            LogoutBinding::Redirect | LogoutBinding::Post | LogoutBinding::SimpleSign => Ok(()),
            LogoutBinding::Soap => Err(SamlError::UnsupportedBinding {
                binding: self.binding.into(),
            }),
        }
    }
}

pub(super) fn peer_logout_endpoint(
    peer_metadata: &Metadata,
    binding: LogoutBinding,
    direction: EndpointDirection,
    transport: PeerEndpointTransport,
) -> Result<LogoutDestination, SamlError> {
    let endpoints = peer_metadata.single_logout_services(Binding::from(binding), direction);
    match binding {
        LogoutBinding::Soap => endpoints
            .into_iter()
            .next()
            .ok_or_else(|| SamlError::MissingMetadata("SingleLogoutService".into())),
        LogoutBinding::Redirect | LogoutBinding::Post | LogoutBinding::SimpleSign => {
            choose_peer_endpoint(
                endpoints,
                |endpoint| endpoint.location.as_str(),
                transport,
                "Single Logout",
                "SingleLogoutService",
            )
        }
    }
}
