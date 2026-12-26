mod store;
pub use store::{IssuedRequestArtifact, IssuedRequestArtifacts, RequestArtifactStore};

use crate::artifact::{self, ArtifactResolveSigning, ArtifactStore};
use crate::constants::Binding;
use crate::flow::{Peer, ReceivedMessage};
use crate::{
    AnsweredArtifact, ArtifactChannelRequirement, ArtifactResolution, AuthnRequest,
    DeliveredArtifact, EndpointUrl, IdentityProvider, IdpDescriptor, MessageConfidentiality,
    Outbound, Received, RelayState, SamlError, SamlValidationContext, ServiceProvider, SoapChannel,
    SoapRequest, SpDescriptor, SsoRequestBinding, StartSso, Started,
};

impl ServiceProvider {
    /// Send the browser to the IdP's HTTP-Artifact SSO endpoint.
    /// Save the pending state as for [`Self::start_sso`]. Keep the store for
    /// [`Self::answer_artifact_resolve`].
    ///
    /// # Errors
    ///
    /// Rejects options other than [`StartSso::artifact`] with [`SamlError::Invalid`].
    /// Returns request generation errors, an unpublished SOAP index, or storage errors.
    pub fn start_sso_artifact(
        &self,
        idp: &IdpDescriptor,
        options: StartSso,
        issued: &mut IssuedRequestArtifacts,
    ) -> Result<Started<AuthnRequest>, SamlError> {
        let super::options::RequestDelivery::Artifact(delivery) = options.delivery else {
            return Err(SamlError::Invalid(
                "start_sso_artifact requires StartSso::artifact".into(),
            ));
        };
        self.start_request(idp, Binding::Artifact, options, |context, relay| {
            let engine = self.engine();
            let index = delivery.endpoint_index();
            artifact::soap_service(engine.metadata.artifact_resolution_service(index)?)?;
            let (xml, _) = artifact::stored_message(&context.context)?;
            let mut issued = issued.for_issuer(self.config.entity_id());
            let (artifact, entry) = artifact::prepare_entry(
                engine.metadata.as_metadata(),
                idp.entity_id(),
                xml,
                ArtifactChannelRequirement::Confidential,
                index,
                &issued,
                &engine.setting,
            )?;
            let outbound = Outbound::artifact(
                context.id,
                relay,
                &context.entity_endpoint,
                &artifact,
                delivery.encoding(),
            )?;
            issued.store(&artifact, entry)?;
            Ok(outbound)
        })
    }

    /// Answer a SOAP callback from the IdP authenticated by the channel.
    /// Pass the actual public endpoint and the store used at issue.
    /// Send the response even when the request was withheld.
    ///
    /// # Errors
    ///
    /// Returns an error for stale metadata, an unprotected channel, an unpublished
    /// endpoint, or a SOAP request that cannot be answered.
    pub fn answer_artifact_resolve(
        &self,
        presenter: &IdpDescriptor,
        request_envelope: &str,
        received_at: &EndpointUrl,
        issued: &mut IssuedRequestArtifacts,
        channel: SoapChannel,
    ) -> Result<AnsweredArtifact, SamlError> {
        require_channel(channel)?;
        let now = self.now();
        artifact::answer(
            artifact::Issuer::Sp(self.engine()),
            Peer::from_idp(presenter, now)?,
            request_envelope,
            received_at,
            &mut issued.for_issuer(self.config.entity_id()),
            channel,
            now,
        )
    }
}

fn require_channel(channel: SoapChannel) -> Result<(), SamlError> {
    if !channel.authenticates_peer()
        || channel.confidentiality() != MessageConfidentiality::Protected
    {
        return Err(SamlError::SoapChannelProtection);
    }
    Ok(())
}

/// SOAP exchange tied to the selected SP and the original browser delivery.
pub struct RequestArtifactResolution<'a> {
    idp: &'a IdentityProvider,
    sp: &'a SpDescriptor,
    resolution: ArtifactResolution,
    relay: Option<RelayState>,
}

impl std::fmt::Debug for RequestArtifactResolution<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RequestArtifactResolution")
            .field("sp", self.sp.entity_id())
            .finish_non_exhaustive()
    }
}

impl IdentityProvider {
    /// Resolve an artifact against the selected SP's indexed SOAP endpoint.
    /// Use a confidential channel with mutual authentication and integrity.
    /// Only send to a trusted SP and only finish over that channel.
    ///
    /// With a replay cache in `validation`, a successful call records the
    /// artifact for the [retention](SamlValidationContext::with_replay_retention),
    /// even if the exchange then fails. The SP has not confirmed the artifact
    /// at that point, and any client can send one without a session. Pass a
    /// cache that shares no capacity with the one that protects logins.
    ///
    /// # Errors
    ///
    /// Rejects insufficient channel protection, stale metadata, a different
    /// source, missing or ambiguous SOAP endpoints, and replay cache errors.
    /// The IdP must publish an HTTP-Artifact SSO endpoint before resolution.
    pub fn resolve_request_artifact<'a>(
        &'a self,
        sp: &'a SpDescriptor,
        delivered: DeliveredArtifact,
        channel: SoapChannel,
        mut validation: SamlValidationContext<'_>,
    ) -> Result<RequestArtifactResolution<'a>, SamlError> {
        require_channel(channel)?;
        if self
            .engine()
            .metadata
            .single_sign_on_service_locations(Binding::Artifact)
            .is_empty()
        {
            return Err(SamlError::MissingMetadata("SingleSignOnService".into()));
        }
        let artifact = delivered.artifact();
        let peer = Peer::from_sp(sp, validation.now())?;
        let resolution = artifact::resolve(
            artifact::Requester {
                metadata: self.engine().metadata.as_metadata(),
                setting: &self.engine().setting,
                destination: sp
                    .metadata()
                    .artifact_resolution_service(artifact.endpoint_index()),
            },
            peer,
            artifact,
            channel,
            &mut validation,
            ArtifactResolveSigning::Unsigned,
            self.now(),
        )?;
        Ok(RequestArtifactResolution {
            idp: self,
            sp,
            resolution,
            relay: delivered.relay_state().cloned(),
        })
    }
}

impl RequestArtifactResolution<'_> {
    /// POST this envelope with its headers to its endpoint.
    pub fn request(&self) -> &SoapRequest {
        self.resolution.request()
    }

    /// Validate the SOAP response and original request for [`IdentityProvider::respond_sso`].
    /// Supply the browser SSO endpoint in the validation context when ambiguous.
    /// SOAP authenticates the sender but does not replace a required XML signature.
    ///
    /// # Errors
    ///
    /// Returns resolution errors or the errors of [`IdentityProvider::receive_sso`].
    pub fn finish(
        self,
        envelope: &str,
        validation: SamlValidationContext<'_>,
    ) -> Result<Received<AuthnRequest>, SamlError> {
        let peer = Peer::from_sp(self.sp, validation.now())?;
        let message = self.resolution.finish(envelope)?;
        if message.local_name() != "AuthnRequest" {
            return Err(SamlError::ProtocolProfile(
                "artifact must resolve to an AuthnRequest".into(),
            ));
        }
        let decoded = ReceivedMessage::resolved_request(message.xml().to_owned());
        self.idp.validate_sso_request(
            self.sp,
            peer,
            decoded,
            SsoRequestBinding::Artifact,
            self.relay,
            validation,
        )
    }
}
