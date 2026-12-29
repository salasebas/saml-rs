use crate::artifact::{
    self, AnsweredArtifact, Artifact, ArtifactResolution, ArtifactResolveSigning, ArtifactStore,
};
use crate::browser::{ArtifactDelivery, Outbound};
use crate::config::{IdpDescriptor, SpDescriptor};
use crate::model::{
    AuthnRequest, EndpointUrl, Received, RefusedAuthnRequest, SamlValidationContext, SsoResponse,
};
use crate::soap::SoapChannel;

use super::idp::{ResponseTransport, SsoResponseTo};
use super::{
    IdentityProvider, RespondSso, SamlError, ServiceProvider, ServiceProviderPeer, SsoOutcome,
};

impl ServiceProviderPeer<'_> {
    /// Answer an `ArtifactResolve` from the selected SP at the actual receiving URL.
    ///
    /// For a mutually authenticated channel with integrity protection, select
    /// the SP you authenticated and authorized. Otherwise select a trusted
    /// descriptor for signature verification as described by
    /// [`IdentityProvider::answer_artifact_resolve`]. The issuer alone proves no identity.
    /// Check [`AnsweredArtifact::release`] to see whether the answer includes the message.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`IdentityProvider::answer_artifact_resolve`].
    pub fn answer_artifact_resolve(
        self,
        request_envelope: &str,
        received_at: &EndpointUrl,
        issued: &mut (impl ArtifactStore + ?Sized),
        channel: SoapChannel,
    ) -> Result<AnsweredArtifact, SamlError> {
        self.idp
            .answer_artifact_resolve(self.sp, request_envelope, received_at, issued, channel)
    }
}

impl IdentityProvider {
    /// Store the SAML protocol element `protocol_xml` for `service_provider`
    /// and return the artifact that refers to it.
    ///
    /// `endpoint_index` selects this identity provider's SOAP
    /// `ArtifactResolutionService`. The caller keeps `issued` and passes it to
    /// [`Self::answer_artifact_resolve`], which releases the element only to
    /// the service provider that the channel or a request signature
    /// authenticates, and a `<Response>` only over a confidential channel. Answer an `AuthnRequest` with
    /// [`Self::respond_sso_artifact`] instead, which builds the `<Response>`.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Xml`] when `protocol_xml` is not one well-formed
    /// element or the element contains a processing instruction. Returns
    /// [`SamlError::ProtocolProfile`] when the element is outside the SAML
    /// protocol namespace, [`SamlError::LimitExceeded`] when it cannot fit
    /// in a SOAP `ArtifactResponse` under the default [`crate::XmlLimits`],
    /// [`SamlError::ArtifactStoreUnavailable`] when
    /// `issued` cannot store the artifact, and another [`SamlError`] when
    /// metadata has no SOAP `ArtifactResolutionService` at `endpoint_index`,
    /// the artifact expiration overflows the supported time range, or the
    /// artifact value is already outstanding.
    pub fn issue_artifact(
        &self,
        service_provider: &SpDescriptor,
        protocol_xml: &str,
        endpoint_index: u16,
        issued: &mut (impl ArtifactStore + ?Sized),
    ) -> Result<Artifact, SamlError> {
        service_provider.ensure_valid_at(self.now())?;
        artifact::issue(
            &self.engine().metadata,
            service_provider,
            protocol_xml,
            endpoint_index,
            issued,
            &self.engine().setting,
        )
    }

    /// Respond to a received AuthnRequest with an HTTP-Artifact.
    ///
    /// The `<Response>` is stored in `issued` for `sp`, and the returned
    /// browser action carries its artifact and RelayState to the assertion
    /// consumer. Send that action with
    /// [`Outbound::headers`](crate::Outbound::headers). Pass `issued` (or
    /// another node's handle to the same shared [`ArtifactStore`]) to
    /// [`Self::answer_artifact_resolve`] when the service provider resolves
    /// the artifact.
    ///
    /// `outcome` says what the response reports, as for
    /// [`Self::respond_sso`]. An [`SsoOutcome::Failure`] is stored and
    /// delivered the same way, including the metadata default ACS fallback
    /// that [`Self::respond_sso`] describes.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError`] when the service provider publishes no
    /// HTTP-Artifact assertion consumer the request allows, this identity
    /// provider's metadata has no SOAP `ArtifactResolutionService` at the
    /// delivery's index, `issued` fails with
    /// [`SamlError::ArtifactStoreUnavailable`], or [`Self::respond_sso`] would
    /// fail, including [`SamlError::Invalid`] for an [`SsoOutcome::Failure`]
    /// with a top-level `Success` status. Returns
    /// [`SamlError::ProtocolProfile`] when [`RespondSso::relay_state`] is set
    /// and `request` carried `RelayState`.
    /// Returns [`SamlError::LimitExceeded`] when the generated response
    /// cannot fit in a SOAP `ArtifactResponse` under the default [`crate::XmlLimits`].
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use saml_rs::{
    ///     ArtifactDelivery, AuthnRequest, IdentityProvider, IssuedArtifacts, NameId, Received,
    ///     RespondSso, SpDescriptor, SsoAssertion,
    /// };
    ///
    /// # fn respond(
    /// #     idp: &IdentityProvider,
    /// #     sp: &SpDescriptor,
    /// #     request: &Received<AuthnRequest>,
    /// #     name_id: NameId,
    /// #     authenticated_at: std::time::SystemTime,
    /// #     issued: &mut IssuedArtifacts,
    /// # ) -> Result<(), saml_rs::SamlError> {
    /// let response = idp.respond_sso_artifact(
    ///     sp,
    ///     request,
    ///     SsoAssertion::new(name_id, authenticated_at),
    ///     RespondSso::artifact(ArtifactDelivery::redirect(0)),
    ///     issued,
    /// )?;
    ///
    /// let location = response.redirect_url()?;
    /// # let _ = location;
    /// # Ok(()) }
    /// ```
    pub fn respond_sso_artifact(
        &self,
        sp: &SpDescriptor,
        request: &Received<AuthnRequest>,
        outcome: impl Into<SsoOutcome>,
        options: RespondSso<ArtifactDelivery>,
        mut issued: &mut (impl ArtifactStore + ?Sized),
    ) -> Result<Outbound<SsoResponse>, SamlError> {
        let transport = ResponseTransport::Artifact(options.delivery, &mut issued);
        self.issue_sso(
            sp,
            SsoResponseTo::Request(request, outcome.into()),
            options.delivered(transport),
        )
    }

    /// Store a signed, correlated error response and deliver its HTTP-Artifact.
    ///
    /// Pass the refusal from [`SamlError::AuthnRequestRefused`]. The response
    /// has the status and the assertion consumer service that
    /// [`Self::respond_sso_refusal`] describes. Send the
    /// returned browser action and use `issued` to answer the artifact
    /// resolution request, as for [`Self::respond_sso_artifact`].
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use saml_rs::{
    ///     ArtifactDelivery, IdentityProvider, IssuedArtifacts, RefusedAuthnRequest,
    ///     RespondSso, SamlError, SpDescriptor,
    /// };
    ///
    /// # fn respond(
    /// #     idp: &IdentityProvider,
    /// #     sp: &SpDescriptor,
    /// #     refusal: &RefusedAuthnRequest,
    /// #     issued: &mut IssuedArtifacts,
    /// # ) -> Result<(), SamlError> {
    /// let response = idp.respond_sso_refusal_artifact(
    ///     sp, refusal, RespondSso::artifact(ArtifactDelivery::redirect(0)), issued,
    /// )?;
    /// let location = response.redirect_url()?;
    /// # let _ = location;
    /// # Ok(()) }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Self::respond_sso_refusal`].
    /// Also returns an error when the SOAP resolution endpoint is missing
    /// or the artifact cannot be stored. Returns [`SamlError::LimitExceeded`]
    /// when the response cannot fit in a SOAP `ArtifactResponse` under the
    /// default [`crate::XmlLimits`].
    pub fn respond_sso_refusal_artifact(
        &self,
        sp: &SpDescriptor,
        refusal: &RefusedAuthnRequest,
        options: RespondSso<ArtifactDelivery>,
        mut issued: &mut (impl ArtifactStore + ?Sized),
    ) -> Result<Outbound<SsoResponse>, SamlError> {
        let transport = ResponseTransport::Artifact(options.delivery, &mut issued);
        self.issue_sso(
            sp,
            SsoResponseTo::Refusal(refusal),
            options.delivered(transport),
        )
    }

    /// Initiate IdP-initiated SSO with an HTTP-Artifact.
    ///
    /// The artifact goes to the service provider's default HTTP-Artifact
    /// assertion consumer, chosen as [`Self::respond_sso`] describes.
    /// `outcome` says what the
    /// unsolicited response reports, as for [`Self::initiate_sso`].
    ///
    /// # Errors
    ///
    /// Returns the errors documented on [`Self::respond_sso_artifact`] and
    /// [`Self::initiate_sso`].
    pub fn initiate_sso_artifact(
        &self,
        sp: &SpDescriptor,
        outcome: impl Into<SsoOutcome>,
        options: RespondSso<ArtifactDelivery>,
        mut issued: &mut (impl ArtifactStore + ?Sized),
    ) -> Result<Outbound<SsoResponse>, SamlError> {
        let transport = ResponseTransport::Artifact(options.delivery, &mut issued);
        self.issue_sso(
            sp,
            SsoResponseTo::Unsolicited(outcome.into()),
            options.delivered(transport),
        )
    }

    /// Answer `ArtifactResolve` with `ArtifactResponse`.
    ///
    /// `received_at` is the URL of the HTTP handler that received
    /// `request_envelope`. Take it from the handler, never from the request.
    /// It must be a SOAP `ArtifactResolutionService` location that this
    /// identity provider publishes. A present `Destination` must equal it.
    ///
    /// When `channel` attests mutual authentication and integrity, `presenter`
    /// is the service provider the deployment authenticated on it, the
    /// request can be unsigned, and the answer is unsigned. On any other
    /// channel, such as TLS that authenticates only this identity provider's
    /// server, `presenter` is the service provider that the request's
    /// `Issuer` names, the request must carry an XML signature, and every
    /// answer to it carries this identity provider's signature, including
    /// one that withholds the message. Without mutual authentication, anyone
    /// who holds a copy of a signed request can send it again. The copy gets
    /// the message while the artifact is outstanding, and `Success` without
    /// the message once it has been released.
    ///
    /// The protocol message is included only when `presenter` is the service
    /// provider the artifact was issued to, `channel` is also confidential
    /// when that message requires it, and `issued` atomically consumes the
    /// matching outstanding entry. [`AnsweredArtifact::release`] says whether
    /// the response includes the message. An unknown or empty artifact, a
    /// `Destination` other than `received_at`, a different presenter, a
    /// channel without the confidentiality the message requires, or a race
    /// lost to another responder gets `Success` without the message. So does
    /// a request that `issued` fails to look up, time, or consume:
    /// [`AnsweredArtifact::error`] then returns the store error, and the
    /// artifact is not released. A request of a later version gets
    /// `VersionMismatch`, with `RequestVersionTooHigh` for a later major
    /// version, also when the rest of it is malformed, once a configured
    /// [`SchemaValidator`](crate::SchemaValidator) accepts the request and
    /// its signature checks pass.
    ///
    /// A present XML signature must cover the `ArtifactResolve` and verify
    /// against `presenter`'s signing keys before the request can be
    /// processed. On a channel that attests mutual authentication, a
    /// signature that does not verify gets status `Requester` with
    /// `RequestDenied`, and [`AnsweredArtifact::error`] returns the
    /// verification error. When this identity provider cannot verify it,
    /// because the build has no crypto provider or the provider fails to
    /// start, the answer has status `Responder`, and
    /// [`AnsweredArtifact::error`] returns [`SamlError::Unsupported`] or
    /// [`SamlError::Crypto`]. A request whose `Version` declares a later
    /// major version gets neither answer, and neither does a request on
    /// another channel: see the errors below.
    ///
    /// A request of version `2.0` without exactly one `Artifact` element,
    /// with a second `Issuer`, or without an `xs:NCName` `ID` or a UTC
    /// `IssueInstant`, and a request without a `major.minor` `Version`, get
    /// status `Requester`:
    /// [`AnsweredArtifact::release`] returns
    /// [`ArtifactRelease::MalformedRequest`](crate::ArtifactRelease::MalformedRequest), and
    /// [`AnsweredArtifact::error`] returns what the request lacks. An answer
    /// to a request whose `ID` is missing or not an `xs:NCName` has no
    /// `InResponseTo`. None of these answers carries the message, and the
    /// artifact stays outstanding.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::TimeWindowInvalid`] when `presenter`'s metadata
    /// has expired.
    /// Returns [`SamlError::RecipientEndpointNotPublished`] when `received_at`
    /// is not a published SOAP `ArtifactResolutionService` location. Returns
    /// [`SamlError::SoapEnvelope`] when `request_envelope` cannot be read as a
    /// SOAP 1.1 envelope. Answer each error as
    /// [`SoapFault`](crate::SoapFault) describes. Returns
    /// [`SamlError::ProtocolProfile`] when the body is not one
    /// `ArtifactResolve`. Returns [`SamlError::SoapChannelProtection`] for an
    /// unsigned request when `channel` does not attest mutual authentication
    /// and integrity. On such a channel, a request whose signature does not
    /// verify, or cannot be verified, returns the error that a refusal would
    /// carry in [`AnsweredArtifact::error`], and an answer that this identity
    /// provider cannot sign returns [`SamlError::MissingKey`], or
    /// [`SamlError::Unsupported`] on a build without a crypto provider.
    /// Returns [`SamlError::ProtocolProfile`] when the request's `Version` has a major
    /// version below 2, even if its signature does not verify, because a
    /// SAML 2.0 answer would have a higher version than the request. A
    /// request whose `Version` has a later major version and whose present
    /// signature does not verify, or cannot be verified, returns the error
    /// that a refusal would carry in [`AnsweredArtifact::error`], because a
    /// SAML 2.0 answer to it may report only `RequestVersionTooHigh`, and the
    /// `Version` of a request that fails verification cannot be relied on.
    /// Returns [`SamlError::LimitExceeded`] when the response cannot fit
    /// within the default [`crate::XmlLimits`]. The artifact stays outstanding.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::time::{Duration, SystemTime};
    ///
    /// use saml_rs::{
    ///     ArtifactResolutionService, EndpointUrl, EntityId, IdentityProvider, IdpConfig,
    ///     IdpDescriptor, InMemoryReplayCache, IssuedArtifacts, MetadataTrustPolicy, ReplayPolicy,
    ///     SamlValidationContext, ServiceProvider, SoapChannel, SpConfig, SpDescriptor,
    ///     SsoEndpoint,
    /// };
    ///
    /// # fn main() -> Result<(), saml_rs::SamlError> {
    /// # if cfg!(not(crypto)) { return Ok(()); }
    /// let service = ArtifactResolutionService::new(
    ///     0,
    ///     EndpointUrl::try_new("https://idp.example.com/artifact")?,
    /// );
    /// let idp = IdentityProvider::new(
    ///     IdpConfig::builder(EntityId::try_new("https://idp.example.com/metadata")?, SsoEndpoint::redirect("https://idp.example.com/sso")?)
    ///         .artifact_resolution_service(service)
    ///         .build()?,
    /// );
    /// let sp = ServiceProvider::new(
    ///     SpConfig::builder(EntityId::try_new("https://sp.example.com/metadata")?, saml_rs::AcsEndpoint::post("https://sp.example.com/acs")?)
    ///         .build()?,
    /// );
    /// let sp_descriptor = SpDescriptor::from_metadata_xml(
    ///     EntityId::try_new("https://sp.example.com/metadata")?,
    ///     sp.metadata_xml(),
    ///     MetadataTrustPolicy::Unverified,
    /// )?;
    /// let idp_descriptor = IdpDescriptor::from_metadata_xml(
    ///     EntityId::try_new("https://idp.example.com/metadata")?,
    ///     idp.metadata_xml(),
    ///     MetadataTrustPolicy::Unverified,
    /// )?;
    /// let message = r#"<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_logout" Version="2.0" IssueInstant="2024-01-01T00:00:00Z">artifact-message</samlp:LogoutRequest>"#;
    /// let mut issued = IssuedArtifacts::expire_after(Duration::from_secs(60));
    /// let artifact = idp.issue_artifact(&sp_descriptor, message, 0, &mut issued)?;
    /// let channel = SoapChannel::mutually_authenticated_confidential();
    /// let mut replay = InMemoryReplayCache::new();
    /// let resolution = sp.resolve_artifact(
    ///     &idp_descriptor,
    ///     &artifact,
    ///     channel,
    ///     SamlValidationContext::new(SystemTime::now(), ReplayPolicy::RequireCache(&mut replay))
    ///         .with_replay_retention(Duration::from_secs(10 * 60)),
    /// )?;
    /// let received_at = EndpointUrl::try_new("https://idp.example.com/artifact")?;
    /// let answer = idp.answer_artifact_resolve(
    ///     &sp_descriptor,
    ///     resolution.request().envelope(),
    ///     &received_at,
    ///     &mut issued,
    ///     channel,
    /// )?;
    /// let resolved = resolution.finish(answer.response().envelope())?;
    /// assert!(resolved.xml().contains("artifact-message"));
    /// # Ok(()) }
    /// ```
    pub fn answer_artifact_resolve(
        &self,
        presenter: &SpDescriptor,
        request_envelope: &str,
        received_at: &EndpointUrl,
        issued: &mut (impl ArtifactStore + ?Sized),
        channel: SoapChannel,
    ) -> Result<AnsweredArtifact, SamlError> {
        let now = self.now();
        artifact::answer(
            artifact::Issuer::Idp(self.engine()),
            crate::flow::Peer::from_sp(presenter, now)?,
            request_envelope,
            received_at,
            issued,
            channel,
            now,
        )
    }
}

impl ServiceProvider {
    /// Prepare an unsigned `ArtifactResolve` for the identity provider's `ArtifactResolutionService`.
    ///
    /// For an identity provider that requires a signed request, use
    /// [`Self::resolve_artifact_with_signed_request`].
    ///
    /// Look up the artifact's endpoint index in the identity provider metadata.
    /// If no selected role publishes that index and exactly one publishes SOAP
    /// resolution services, use that role's first SOAP service in document order.
    ///
    /// Post [`ArtifactResolution::request`] with the
    /// deployment's HTTP client, then [`ArtifactResolution::finish`] with the
    /// SOAP response. TLS and HTTP authentication stay with that client, and
    /// `channel` records the protection it provides. An unsigned request needs
    /// a `channel` that attests mutual authentication, integrity protection,
    /// and confidentiality. Over TLS that authenticates only the identity
    /// provider's server, use [`Self::resolve_artifact_with_signed_request`].
    ///
    /// The artifact is single-use. With [`ReplayPolicy::RequireCache`](crate::ReplayPolicy::RequireCache),
    /// a successful call stores [`ReplayKey::Artifact`](crate::ReplayKey::Artifact)
    /// until `validation` time plus
    /// [`SamlValidationContext::with_replay_retention`], which is then
    /// required. Choose a retention longer than the identity provider keeps
    /// the artifact. A later call with the same artifact fails, even when
    /// this resolution did not complete. [`ReplayPolicy::NoCache`](crate::ReplayPolicy::NoCache)
    /// skips the check; the identity provider still returns the message only
    /// once.
    ///
    /// The artifact is stored before the identity provider confirms it, so a
    /// forged `SAMLart` value also takes an entry. Pass a cache that shares no
    /// capacity with the one that [`Self::finish_sso`] uses. Otherwise a flood
    /// of artifacts can fill it and block every login. Give an entry limit room
    /// for every artifact received during the retention.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::SoapChannelProtection`] when `channel` lacks one
    /// of the three properties, [`SamlError::ReplayDetected`] for an artifact
    /// already stored, [`SamlError::ReplayCacheUnavailable`] when the cache
    /// cannot store it, for example because it is full,
    /// [`SamlError::TimeWindowInvalid`] when a replay cache is passed without
    /// a retention, and another [`SamlError`] when the artifact
    /// was not issued by `identity_provider`. Returns [`SamlError::Unsupported`]
    /// when the index names a non-SOAP service and [`SamlError::Invalid`] when
    /// more than one SAML 2.0 `IDPSSODescriptor` publishes that index or the
    /// selected URL is invalid. If the index is absent, returns
    /// [`SamlError::MissingMetadata`] when no role or several roles publish
    /// SOAP resolution services.
    pub fn resolve_artifact(
        &self,
        identity_provider: &IdpDescriptor,
        artifact: &Artifact,
        channel: SoapChannel,
        validation: SamlValidationContext<'_>,
    ) -> Result<ArtifactResolution, SamlError> {
        self.prepare_artifact_resolution(
            identity_provider,
            artifact,
            channel,
            validation,
            ArtifactResolveSigning::Unsigned,
            || self.now(),
        )
    }

    /// Prepare an enveloped XML signature on the SOAP `ArtifactResolve` request.
    ///
    /// Use this when the identity provider requires a signed request. The
    /// service provider signs the protocol element with its configured signing
    /// credential and algorithm. The signature follows `Issuer` and uses the
    /// configured signature prefix, if present.
    ///
    /// `channel` must attest confidentiality. When it does not also attest
    /// mutual authentication and integrity protection, as over TLS that
    /// authenticates only the identity provider's server, the signature
    /// authenticates the service provider, and [`ArtifactResolution::finish`]
    /// requires a signed `ArtifactResponse`. The endpoint, replay policy, and
    /// response handling follow [`Self::resolve_artifact`].
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::SoapChannelProtection`] only when `channel` does
    /// not attest confidentiality. Returns the other errors of
    /// [`Self::resolve_artifact`]. Signing returns
    /// [`SamlError::Unsupported`] without a crypto provider,
    /// [`SamlError::MissingKey`] for a missing signing credential, or another
    /// [`SamlError`] if the credential cannot sign the request. A signing
    /// failure leaves the artifact available to retry in the requester cache.
    ///
    /// # Examples
    ///
    /// ```
    /// use saml_rs::{
    ///     Artifact, ArtifactResolution, IdpDescriptor, SamlError, SamlValidationContext,
    ///     ServiceProvider, SoapChannel,
    /// };
    ///
    /// fn prepare_request(
    ///     sp: &ServiceProvider,
    ///     keycloak: &IdpDescriptor,
    ///     artifact: &Artifact,
    ///     channel: SoapChannel,
    ///     validation: SamlValidationContext<'_>,
    /// ) -> Result<ArtifactResolution, SamlError> {
    ///     sp.resolve_artifact_with_signed_request(keycloak, artifact, channel, validation)
    /// }
    /// ```
    pub fn resolve_artifact_with_signed_request(
        &self,
        identity_provider: &IdpDescriptor,
        artifact: &Artifact,
        channel: SoapChannel,
        validation: SamlValidationContext<'_>,
    ) -> Result<ArtifactResolution, SamlError> {
        self.prepare_artifact_resolution(
            identity_provider,
            artifact,
            channel,
            validation,
            ArtifactResolveSigning::Signed,
            || self.now(),
        )
    }

    pub(super) fn prepare_artifact_resolution(
        &self,
        identity_provider: &IdpDescriptor,
        artifact: &Artifact,
        channel: SoapChannel,
        mut validation: SamlValidationContext<'_>,
        signing: ArtifactResolveSigning,
        issued_at: impl FnOnce() -> std::time::SystemTime,
    ) -> Result<ArtifactResolution, SamlError> {
        let peer = crate::flow::Peer::from_idp(identity_provider, validation.now())?;
        artifact::resolve(
            artifact::Requester {
                metadata: self.engine().metadata.as_metadata(),
                setting: &self.engine().setting,
                destination: identity_provider
                    .metadata()
                    .artifact_resolve_destination(artifact.endpoint_index()),
            },
            peer,
            artifact,
            channel,
            &mut validation,
            signing,
            issued_at(),
        )
    }
}
