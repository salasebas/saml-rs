use std::time::Duration;

use crate::artifact::{Artifact, ArtifactResolution, ArtifactResolveSigning};
use crate::model::{ReplayCache, SamlValidationContext};
use crate::soap::SoapChannel;

use super::{IdentityProviderPeer, SamlError};

impl<'a> IdentityProviderPeer<'a> {
    /// Prepare to resolve an artifact with the selected identity provider.
    ///
    /// Choose a `replay_retention` longer than the IdP keeps the artifact.
    /// A successful call to [`ResolveArtifact::soap`] or [`ResolveArtifact::signed_soap`]
    /// records the artifact in your cache for that duration, starting at the
    /// request's issue instant. It stays there even if the HTTP exchange fails.
    ///
    /// The IdP has not confirmed the artifact at that point, so a forged
    /// `SAMLart` value also takes an entry. Pass a cache that shares no capacity
    /// with the one that [`Self::finish_login`] uses.
    pub fn resolve_artifact(
        self,
        artifact: &'a Artifact,
        replay_retention: Duration,
    ) -> ResolveArtifact<'a> {
        ResolveArtifact {
            peer: self,
            artifact,
            replay_retention,
        }
    }
}

/// Choose whether to sign the `ArtifactResolve` request.
///
/// Send [`ArtifactResolution::request`] over the channel you specify.
/// Pass the response envelope to [`ArtifactResolution::finish`].
#[derive(Debug)]
#[must_use = "call soap or signed_soap to prepare the artifact resolution request"]
pub struct ResolveArtifact<'a> {
    peer: IdentityProviderPeer<'a>,
    artifact: &'a Artifact,
    replay_retention: Duration,
}

impl ResolveArtifact<'_> {
    /// Prepare an unsigned request over a mutually authenticated channel
    /// that protects integrity and confidentiality.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`ServiceProvider::resolve_artifact`](crate::ServiceProvider::resolve_artifact),
    /// including a repeated artifact or insufficient channel protection.
    pub fn soap(
        self,
        channel: SoapChannel,
        cache: &mut dyn ReplayCache,
    ) -> Result<ArtifactResolution, SamlError> {
        self.prepare(channel, cache, ArtifactResolveSigning::Unsigned)
    }

    /// Sign the `ArtifactResolve` with the SP credential for a confidential channel.
    ///
    /// If the channel lacks mutual authentication or integrity protection,
    /// [`ArtifactResolution::finish`] requires a signed `ArtifactResponse`.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`ServiceProvider::resolve_artifact_with_signed_request`](crate::ServiceProvider::resolve_artifact_with_signed_request).
    /// A signing failure leaves the artifact available to retry.
    pub fn signed_soap(
        self,
        channel: SoapChannel,
        cache: &mut dyn ReplayCache,
    ) -> Result<ArtifactResolution, SamlError> {
        self.prepare(channel, cache, ArtifactResolveSigning::Signed)
    }

    fn prepare(
        self,
        channel: SoapChannel,
        cache: &mut dyn ReplayCache,
        signing: ArtifactResolveSigning,
    ) -> Result<ArtifactResolution, SamlError> {
        let now = self.peer.sp.now();
        let validation = SamlValidationContext::with_cache(now, cache)
            .with_replay_retention(self.replay_retention);
        self.peer.sp.prepare_artifact_resolution(
            self.peer.idp,
            self.artifact,
            channel,
            validation,
            signing,
            || now,
        )
    }
}
