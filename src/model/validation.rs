use super::{AssertionId, EndpointUrl, MessageId, SamlInstant};
use crate::artifact::Artifact;
use crate::error::{SamlError, TimeWindowField};
use crate::flow::FlowResultWithSignatureEvidence;
use std::{
    fmt,
    time::{Duration, SystemTime},
};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

/// Clock skew applied to SAML time-window checks.
///
/// Skew moves each bound of a window on its own. It never opens an assertion
/// `Conditions` or a bearer `SubjectConfirmationData` whose `NotBefore` is
/// not earlier than its `NotOnOrAfter`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClockSkew {
    not_before_ms: i64,
    not_on_or_after_ms: i64,
}

impl ClockSkew {
    /// No clock skew tolerance.
    pub fn strict() -> Self {
        Self {
            not_before_ms: 0,
            not_on_or_after_ms: 0,
        }
    }

    /// Five minutes of skew on `NotBefore` and `NotOnOrAfter`.
    ///
    /// [`SamlValidationContext::new`] starts here. Approved Errata 05 E92
    /// calls three to five minutes reasonable.
    pub fn five_minutes() -> Self {
        const FIVE_MINUTES_MS: i64 = 5 * 60 * 1_000;
        Self::from_millis(-FIVE_MINUTES_MS, FIVE_MINUTES_MS)
    }

    /// Build clock skew from the raw SAML drift values, in milliseconds.
    ///
    /// The first argument applies to `NotBefore`; the second applies to
    /// `NotOnOrAfter`. A negative `NotBefore` value permits early acceptance;
    /// a positive `NotOnOrAfter` value permits late acceptance.
    pub fn from_millis(not_before_ms: i64, not_on_or_after_ms: i64) -> Self {
        Self {
            not_before_ms,
            not_on_or_after_ms,
        }
    }

    /// `NotBefore` skew, in milliseconds.
    pub fn not_before_millis(self) -> i64 {
        self.not_before_ms
    }

    /// `NotOnOrAfter` skew, in milliseconds.
    pub fn not_on_or_after_millis(self) -> i64 {
        self.not_on_or_after_ms
    }
}

/// Key of a single-use SAML value: a message ID, an assertion ID, or an
/// artifact.
///
/// [`ReplayCache`] receives each of them.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ReplayKey {
    /// SAML AuthnRequest ID.
    AuthnRequest(MessageId),
    /// SAML LogoutRequest ID.
    LogoutRequest(MessageId),
    /// SAML LogoutResponse ID.
    LogoutResponse(MessageId),
    /// SAML ManageNameIDRequest ID.
    ManageNameIdRequest(MessageId),
    /// SAML NameIDMappingRequest ID.
    NameIdMappingRequest(MessageId),
    /// SAML ManageNameIDResponse ID.
    ManageNameIdResponse(MessageId),
    /// SAML Response ID from a Web Browser SSO login.
    SsoResponse(MessageId),
    /// SAML assertion ID.
    Assertion(AssertionId),
    /// SAML artifact resolved by either SSO role.
    Artifact(Artifact),
}

impl ReplayKey {
    /// Stable key family.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::AuthnRequest(_) => "authn_request_id",
            Self::LogoutRequest(_) => "logout_request_id",
            Self::LogoutResponse(_) => "logout_response_id",
            Self::ManageNameIdRequest(_) => "manage_name_id_request_id",
            Self::NameIdMappingRequest(_) => "name_id_mapping_request_id",
            Self::ManageNameIdResponse(_) => "manage_name_id_response_id",
            Self::SsoResponse(_) => "response_id",
            Self::Assertion(_) => "assertion_id",
            Self::Artifact(_) => "artifact",
        }
    }

    /// Raw SAML identifier or artifact value.
    pub fn value(&self) -> &str {
        match self {
            Self::AuthnRequest(id)
            | Self::LogoutRequest(id)
            | Self::LogoutResponse(id)
            | Self::ManageNameIdRequest(id)
            | Self::NameIdMappingRequest(id)
            | Self::ManageNameIdResponse(id)
            | Self::SsoResponse(id) => id.as_str(),
            Self::Assertion(id) => id.as_str(),
            Self::Artifact(artifact) => artifact.as_str(),
        }
    }

    /// Namespaced key suitable for cache storage and replay error payloads.
    pub fn cache_key(&self) -> String {
        format!("{}:{}", self.kind(), self.value())
    }
}

/// Caller-owned replay cache.
///
/// Implementations must atomically reject duplicate keys and return
/// [`SamlError::ReplayDetected`] for duplicate SAML messages.
/// Use `.map_err(SamlError::replay_cache_unavailable)` to preserve the
/// original storage error as the [source](std::error::Error::source).
///
/// Use [`super::InMemoryReplayCache`] for a single process. Multiple processes
/// or protection across restarts require shared durable storage.
///
/// # Examples
///
/// ```
/// use std::time::{Duration, SystemTime};
/// use saml_rs::{InMemoryReplayCache, SamlValidationContext};
///
/// let mut cache = InMemoryReplayCache::new().with_max_entries(10_000);
/// let validation = SamlValidationContext::with_cache(SystemTime::now(), &mut cache)
///     .with_replay_retention(Duration::from_secs(5 * 60));
/// # let _ = validation;
/// ```
pub trait ReplayCache {
    /// Check whether `key` has already been seen, then store it until
    /// `expires_at` if it is new. For an assertion, return an error if the
    /// deadline has passed before the key can be stored.
    ///
    /// # Errors
    ///
    /// Return [`SamlError::ReplayDetected`] for a duplicate key. If your
    /// store cannot check or retain a key, return [`SamlError::ReplayCacheUnavailable`]
    /// with the cause. Use this error when a new assertion key reaches its
    /// deadline before your store can record it. An assertion key whose
    /// deadline is at or before the validation instant does not reach your
    /// cache: the library returns [`SamlError::TimeWindowInvalid`] instead.
    fn check_and_store(&mut self, key: ReplayKey, expires_at: SystemTime) -> Result<(), SamlError>;

    /// Check and store the response and assertion keys for one SSO session.
    ///
    /// Each key has its own expiration time. The default checks the session
    /// assertion first, then the other assertions, then the response. A replay
    /// of the session assertion therefore leaves no new response key.
    ///
    /// Override this method to commit all keys in one transaction. With the
    /// default implementation, a later failure leaves earlier writes in place.
    /// [`super::InMemoryReplayCache`] commits all keys together.
    ///
    /// # Errors
    ///
    /// Return [`SamlError::ReplayDetected`] for a duplicate key or the storage
    /// error if the cache cannot record the session.
    fn check_and_store_sso(
        &mut self,
        response: (ReplayKey, SystemTime),
        assertions: Vec<(ReplayKey, SystemTime)>,
    ) -> Result<(), SamlError> {
        for (key, expires_at) in assertions {
            self.check_and_store(key, expires_at)?;
        }
        self.check_and_store(response.0, response.1)
    }

    /// Atomically reject duplicates and store a new key only if its deadline
    /// is still in the future according to the cache clock.
    ///
    /// Implement this for [`crate::ServiceProviderPeer::receive_login`],
    /// [`crate::IdentityProvider::receive_login`], and
    /// [`SamlValidationContext::with_logout_request_fallback_max_age`].
    ///
    /// # Errors
    ///
    /// For an elapsed deadline, return [`SamlError::replay_expired()`], which
    /// reports [`TimeWindowField::ReplayExpiration`]. Otherwise, return
    /// [`SamlError::ReplayDetected`] for a live duplicate.
    /// The default returns [`SamlError::Unsupported`].
    fn check_and_store_live(
        &mut self,
        _key: ReplayKey,
        _expires_at: SystemTime,
    ) -> Result<(), SamlError> {
        Err(SamlError::Unsupported(
            "request age limits require ReplayCache::check_and_store_live".into(),
        ))
    }
}

/// Replay behavior for typed inbound flows.
///
/// With [`Self::RequireCache`], a receive operation stores the `ID` of an
/// authenticated request after every check that refuses it before storage, and
/// the `ID` of a `Success` response. An accepted SSO response also stores its
/// assertion IDs. A message refused or failed before storage is not stored, so
/// a repeat is validated again from the start. A `LogoutRequest`,
/// `ManageNameIDRequest`, or `NameIDMappingRequest` is stored before its
/// identifier is decrypted.
/// An SSO response that matches an [`crate::OutstandingLogout`] is stored before
/// it is refused. An artifact is stored when its resolution starts, whatever
/// the outcome. A repeat that reaches the cache while its stored key is
/// retained returns [`SamlError::ReplayDetected`].
///
/// `Debug` identifies the selected policy without exposing cache contents.
///
/// This is a caller argument on [`SamlValidationContext::new`], not a field of
/// [`crate::SpValidationPolicy`] or [`crate::IdpValidationPolicy`]. The classification is
/// `docs/conformance/metadata-and-replay.md`.
#[non_exhaustive]
pub enum ReplayPolicy<'a> {
    /// Supply no replay cache and skip only the storage of message,
    /// assertion, and artifact keys. Signature, issuer, correlation,
    /// destination, and time checks still run. A `LogoutRequest` with
    /// `NotOnOrAfter` then expires at that instant alone, as
    /// [`ServiceProvider::receive_slo`](crate::ServiceProvider::receive_slo)
    /// describes.
    /// HTTP-POST SSO acceptance, including an HTTP-POST-SimpleSign response
    /// without a `Signature` field, returns [`SamlError::ReplayCacheRequired`].
    NoCache,
    /// Store keys in the caller's replay storage and reject a repeated key.
    /// This also bounds the age of a `LogoutRequest` with `NotOnOrAfter`, as
    /// [`ServiceProvider::receive_slo`](crate::ServiceProvider::receive_slo)
    /// describes.
    RequireCache(&'a mut dyn ReplayCache),
}

impl fmt::Debug for ReplayPolicy<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoCache => f.write_str("NoCache"),
            Self::RequireCache(_) => f.debug_tuple("RequireCache").finish_non_exhaustive(),
        }
    }
}

/// Maximum age for an inbound authentication or name identifier management request.
///
/// The default, [`Self::Disabled`], skips the comparison. [`Self::Bounded`] accepts an
/// instant inside an inclusive window of `max_age`, widened by the context
/// clock skew. The classification is
/// `docs/conformance/web-browser-sso-acceptance.md` and
/// `docs/conformance/name-id-management.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RequestAgePolicy {
    /// Do not compare `IssueInstant` with the validation clock.
    Disabled,
    /// Accept an `IssueInstant` inside an inclusive window of `max_age`.
    Bounded {
        /// Maximum age before clock-skew tolerance is applied.
        ///
        /// Zero leaves only the skew neighborhood.
        max_age: Duration,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RequestAge {
    WithinWindow,
    OutsideWindow,
}

#[derive(Debug)]
enum ReplayRetention {
    Unset,
    Fixed(Duration),
    AuthnRequestWindow,
}

/// Caller-owned validation context for typed inbound SAML messages.
#[derive(Debug)]
pub struct SamlValidationContext<'a> {
    now: SystemTime,
    recipient_endpoint: Option<EndpointUrl>,
    clock_skew: ClockSkew,
    authn_request_age: RequestAgePolicy,
    manage_name_id_request_age: RequestAgePolicy,
    replay: ReplayPolicy<'a>,
    logout_request_fallback_max_age: Option<Duration>,
    replay_retention: ReplayRetention,
}

impl<'a> SamlValidationContext<'a> {
    /// Build a validation context that allows five minutes of clock skew.
    ///
    /// The same skew covers assertion conditions, bearer confirmation,
    /// `SessionNotOnOrAfter`, and `LogoutRequest@NotOnOrAfter`.
    /// [`Self::with_clock_skew`] replaces it.
    pub fn new(now: SystemTime, replay: ReplayPolicy<'a>) -> Self {
        Self {
            now,
            recipient_endpoint: None,
            clock_skew: ClockSkew::five_minutes(),
            authn_request_age: RequestAgePolicy::Disabled,
            manage_name_id_request_age: RequestAgePolicy::Disabled,
            replay,
            logout_request_fallback_max_age: None,
            replay_retention: ReplayRetention::Unset,
        }
    }

    /// Validate at `now` with [`ReplayPolicy::RequireCache`] and the defaults of [`Self::new`].
    ///
    /// For messages without an expiry, set [`Self::with_replay_retention`]
    /// when the operation requires it.
    pub fn with_cache(now: SystemTime, cache: &'a mut dyn ReplayCache) -> Self {
        Self::new(now, ReplayPolicy::RequireCache(cache))
    }

    /// Replace the context clock skew, including [`ClockSkew::strict`].
    pub fn with_clock_skew(mut self, clock_skew: ClockSkew) -> Self {
        self.clock_skew = clock_skew;
        self
    }

    /// Set the actual receiving URL for `receive_sso`, `finish_sso`,
    /// `accept_unsolicited_sso`, `receive_slo`, `finish_slo`,
    /// `receive_name_id_management`, or `answer_name_id_mapping`.
    ///
    /// Supply the URL from the HTTP handler, never from the message's
    /// `Destination`. For `answer_name_id_mapping`, supply the configured mapping
    /// URL even if the request omits `Destination`. Mapping endpoints are not
    /// read from metadata. For other flows, the URL must be published for the binding and
    /// message direction. For a SOAP `receive_slo`, it selects the local SOAP
    /// `SingleLogoutService` that a present `Destination` must name. For
    /// `receive_name_id_management`, it selects the local SOAP
    /// `ManageNameIDService` that a present `Destination` must name. For these two SOAP
    /// operations, a request without `Destination` needs no unique local endpoint, but a
    /// supplied URL must still be published. `finish_slo` ignores it for a
    /// SOAP response, whose `Destination` is not compared. When omitted,
    /// `finish_sso` expects the assertion consumer of the pending request,
    /// `accept_unsolicited_sso` expects the default assertion consumer for the
    /// incoming binding.
    /// Other methods that use metadata infer a unique published URL
    /// and reject ambiguous metadata.
    pub fn with_recipient_endpoint(mut self, endpoint: EndpointUrl) -> Self {
        self.recipient_endpoint = Some(endpoint);
        self
    }

    /// Actual receiving URL supplied for browser SSO requests or logout messages.
    pub fn recipient_endpoint(&self) -> Option<&EndpointUrl> {
        self.recipient_endpoint.as_ref()
    }

    pub(crate) fn resolve_recipient_endpoint<S: AsRef<str>>(
        &self,
        published: impl IntoIterator<Item = S>,
    ) -> Result<S, SamlError> {
        let mut published = published.into_iter();
        if let Some(endpoint) = &self.recipient_endpoint {
            return published
                .find(|location| location.as_ref() == endpoint.as_str())
                .ok_or(SamlError::RecipientEndpointNotPublished);
        }
        let first = published
            .next()
            .ok_or(SamlError::RecipientEndpointAmbiguous)?;
        if published.any(|location| location.as_ref() != first.as_ref()) {
            return Err(SamlError::RecipientEndpointAmbiguous);
        }
        Ok(first)
    }

    /// Select the maximum age of an inbound `AuthnRequest` `IssueInstant`.
    ///
    /// [`RequestAgePolicy::Disabled`] skips the comparison.
    /// [`RequestAgePolicy::Bounded`] accepts an instant at or after
    /// `now - max_age - past_tolerance` and at or before
    /// `now + future_tolerance`. Both edges are inclusive. Past tolerance is
    /// the positive `NotOnOrAfter` skew. Future tolerance is the magnitude of
    /// a negative `NotBefore` skew. Zero skew and inverted skew do not shrink
    /// `max_age`.
    pub fn with_authn_request_age(mut self, authn_request_age: RequestAgePolicy) -> Self {
        self.authn_request_age = authn_request_age;
        self
    }

    pub(crate) fn for_login_request(mut self, max_age: Duration) -> Self {
        self.authn_request_age = RequestAgePolicy::Bounded { max_age };
        self.replay_retention = ReplayRetention::AuthnRequestWindow;
        self
    }

    /// Select the maximum age of a `ManageNameIDRequest` `IssueInstant`
    /// received by `receive_name_id_management` or
    /// `receive_name_id_management_redirect`.
    ///
    /// [`RequestAgePolicy::Bounded`] accepts the window described
    /// on [`Self::with_authn_request_age`]. An authenticated request outside
    /// the window returns [`crate::NameIdManagementReceipt::Refused`]
    /// before its `ID` is stored for replay detection.
    pub fn with_manage_name_id_request_age(
        mut self,
        manage_name_id_request_age: RequestAgePolicy,
    ) -> Self {
        self.manage_name_id_request_age = manage_name_id_request_age;
        self
    }

    /// Bound the age of a received `LogoutRequest` without `NotOnOrAfter`.
    ///
    /// By default, no age limit applies. This option uses the inclusive
    /// `IssueInstant` window described on [`Self::with_authn_request_age`].
    /// A supplied replay cache must implement [`ReplayCache::check_and_store_live`]
    /// to keep the ID through the end of that window.
    /// A request with `NotOnOrAfter` follows the deadline that
    /// [`ServiceProvider::receive_slo`](crate::ServiceProvider::receive_slo)
    /// describes instead.
    pub fn with_logout_request_fallback_max_age(mut self, max_age: Duration) -> Self {
        self.logout_request_fallback_max_age = Some(max_age);
        self
    }

    /// Set explicit replay retention for protocol messages that do not carry a
    /// SAML `NotOnOrAfter` value suitable for cache expiry.
    ///
    /// These messages are an `AuthnRequest`, a `LogoutRequest` without
    /// `NotOnOrAfter` or a [fallback age limit](Self::with_logout_request_fallback_max_age),
    /// a `LogoutResponse`, a `NameIDMappingRequest`, a `ManageNameIDRequest`, a
    /// `ManageNameIDResponse`, and an artifact. Keep each key for as long as
    /// you would accept the message. By default, no request age policy
    /// limits acceptance after the cache drops the key.
    ///
    /// When you bound the request age with [`Self::with_authn_request_age`]
    /// or [`Self::with_manage_name_id_request_age`], choose a retention longer
    /// than `max_age` plus both clock-skew tolerances. The window includes
    /// both ends and an entry expires at its deadline.
    ///
    /// Set a positive duration that can be added to the validation instant
    /// ([`Self::now`]). When a receive operation uses this duration for the
    /// replay cache, a missing or zero retention or an unrepresentable deadline
    /// returns [`SamlError::TimeWindowInvalid`] with
    /// [`crate::TimeWindowField::ReplayExpiration`].
    pub fn with_replay_retention(mut self, retention: Duration) -> Self {
        self.replay_retention = ReplayRetention::Fixed(retention);
        self
    }

    /// Validation instant supplied by the caller.
    pub fn now(&self) -> SystemTime {
        self.now
    }

    /// Clock skew applied to time-window checks.
    pub fn clock_skew(&self) -> ClockSkew {
        self.clock_skew
    }

    /// Maximum age policy for an inbound `AuthnRequest` `IssueInstant`.
    pub fn authn_request_age(&self) -> RequestAgePolicy {
        self.authn_request_age
    }

    /// Maximum age policy for a received `ManageNameIDRequest`
    /// `IssueInstant`.
    pub fn manage_name_id_request_age(&self) -> RequestAgePolicy {
        self.manage_name_id_request_age
    }

    pub(crate) fn now_offset(&self) -> Result<OffsetDateTime, SamlError> {
        crate::validator::offset_datetime_from_system_time(self.now)
    }

    pub(crate) fn check_sso_replay_policy(
        &self,
        binding: crate::SsoResponseBinding,
        flow: &FlowResultWithSignatureEvidence,
    ) -> Result<(), SamlError> {
        let processed_as_http_post = match binding {
            crate::SsoResponseBinding::Post => true,
            crate::SsoResponseBinding::SimpleSign => flow.binding_signature_algorithm().is_none(),
            crate::SsoResponseBinding::Artifact => false,
        };
        if processed_as_http_post && matches!(self.replay, ReplayPolicy::NoCache) {
            return Err(SamlError::ReplayCacheRequired);
        }
        Ok(())
    }

    pub(crate) fn replay_policy(&mut self) -> &mut ReplayPolicy<'a> {
        &mut self.replay
    }

    pub(crate) fn authn_request_issue_instant_age(
        &self,
        issue_instant: &SamlInstant,
    ) -> Result<RequestAge, SamlError> {
        self.issue_instant_age(
            issue_instant,
            self.authn_request_age,
            TimeWindowField::AuthnRequestIssueInstant,
        )
    }

    pub(crate) fn check_manage_name_id_request_issue_instant(
        &self,
        issue_instant: &SamlInstant,
    ) -> Result<(), SamlError> {
        let field = TimeWindowField::ManageNameIdRequestIssueInstant;
        match self.issue_instant_age(issue_instant, self.manage_name_id_request_age, field)? {
            RequestAge::WithinWindow => Ok(()),
            RequestAge::OutsideWindow => Err(SamlError::TimeWindowInvalid { field }),
        }
    }

    fn issue_instant_age(
        &self,
        issue_instant: &SamlInstant,
        policy: RequestAgePolicy,
        field: TimeWindowField,
    ) -> Result<RequestAge, SamlError> {
        let max_age = match policy {
            RequestAgePolicy::Disabled => return Ok(RequestAge::WithinWindow),
            RequestAgePolicy::Bounded { max_age } => max_age,
        };
        Ok(
            match self.remaining_request_lifetime(issue_instant, max_age, field)? {
                Some(_) => RequestAge::WithinWindow,
                None => RequestAge::OutsideWindow,
            },
        )
    }

    fn remaining_request_lifetime(
        &self,
        issue_instant: &SamlInstant,
        max_age: Duration,
        field: TimeWindowField,
    ) -> Result<Option<time::Duration>, SamlError> {
        let outside_window = || SamlError::TimeWindowInvalid { field };
        let past_tolerance = positive_millis(self.clock_skew.not_on_or_after_millis());
        let future_tolerance = negative_millis_magnitude(self.clock_skew.not_before_millis());
        let past_allowance = max_age
            .checked_add(past_tolerance)
            .ok_or_else(outside_window)?;
        let now = self.now_offset().map_err(|_| outside_window())?;
        let earliest = time::Duration::try_from(past_allowance)
            .ok()
            .and_then(|allowance| now.checked_sub(allowance))
            .ok_or_else(outside_window)?;
        let latest = time::Duration::try_from(future_tolerance)
            .ok()
            .and_then(|tolerance| now.checked_add(tolerance))
            .ok_or_else(outside_window)?;
        let issued = OffsetDateTime::parse(issue_instant.as_str(), &Rfc3339)
            .map_err(|_| outside_window())?;
        Ok((earliest..=latest)
            .contains(&issued)
            .then(|| issued - earliest))
    }

    pub(crate) fn check_and_store_message_replay(
        &mut self,
        key: ReplayKey,
    ) -> Result<(), SamlError> {
        if matches!(&self.replay, ReplayPolicy::NoCache) {
            return Ok(());
        }
        let expires_at = self.message_replay_expires_at()?;
        match &mut self.replay {
            ReplayPolicy::NoCache => Ok(()),
            ReplayPolicy::RequireCache(cache) => cache.check_and_store(key, expires_at),
        }
    }

    pub(crate) fn check_and_store_authn_request(
        &mut self,
        request: &super::AuthnRequest,
    ) -> Result<(), SamlError> {
        let key = ReplayKey::AuthnRequest(request.id().clone());
        if let (ReplayRetention::AuthnRequestWindow, RequestAgePolicy::Bounded { max_age }) =
            (&self.replay_retention, self.authn_request_age)
        {
            return self.store_through_request_window(
                key,
                request.issue_instant(),
                max_age,
                TimeWindowField::AuthnRequestIssueInstant,
            );
        }
        self.check_and_store_message_replay(key)
    }

    pub(crate) fn check_and_store_logout_request(
        &mut self,
        key: ReplayKey,
        issue_instant: &SamlInstant,
        deadline: Option<OffsetDateTime>,
    ) -> Result<(), SamlError> {
        let (None, Some(max_age)) = (deadline, self.logout_request_fallback_max_age) else {
            return self.check_and_store_message_replay_until(key, deadline);
        };
        self.store_through_request_window(
            key,
            issue_instant,
            max_age,
            TimeWindowField::LogoutRequestIssueInstant,
        )
    }

    fn store_through_request_window(
        &mut self,
        key: ReplayKey,
        issue_instant: &SamlInstant,
        max_age: Duration,
        field: TimeWindowField,
    ) -> Result<(), SamlError> {
        let remaining = self
            .remaining_request_lifetime(issue_instant, max_age, field)?
            .ok_or(SamlError::TimeWindowInvalid { field })?;
        let ReplayPolicy::RequireCache(cache) = &mut self.replay else {
            return Ok(());
        };
        let expires_at = self
            .now
            .checked_add(remaining.unsigned_abs())
            .and_then(|last_accepted| last_accepted.checked_add(Duration::from_micros(1)))
            .ok_or(SamlError::TimeWindowInvalid {
                field: TimeWindowField::ReplayExpiration,
            })?;
        cache.check_and_store_live(key, expires_at)
    }

    fn check_and_store_message_replay_until(
        &mut self,
        key: ReplayKey,
        derived_deadline: Option<OffsetDateTime>,
    ) -> Result<(), SamlError> {
        let Some(deadline) = derived_deadline else {
            return self.check_and_store_message_replay(key);
        };
        let ReplayPolicy::RequireCache(cache) = &mut self.replay else {
            return Ok(());
        };
        let expires_at = system_time_from_offset_datetime(deadline)?;
        cache.check_and_store(key, expires_at)
    }

    fn message_replay_expires_at(&self) -> Result<SystemTime, SamlError> {
        let ReplayRetention::Fixed(retention) = self.replay_retention else {
            return Err(SamlError::TimeWindowInvalid {
                field: crate::error::TimeWindowField::ReplayExpiration,
            });
        };
        if retention <= Duration::ZERO {
            return Err(SamlError::TimeWindowInvalid {
                field: crate::error::TimeWindowField::ReplayExpiration,
            });
        }
        self.now
            .checked_add(retention)
            .ok_or(SamlError::TimeWindowInvalid {
                field: crate::error::TimeWindowField::ReplayExpiration,
            })
    }
}

fn positive_millis(millis: i64) -> Duration {
    u64::try_from(millis)
        .ok()
        .filter(|millis| *millis > 0)
        .map_or(Duration::ZERO, Duration::from_millis)
}

fn negative_millis_magnitude(millis: i64) -> Duration {
    if millis < 0 {
        Duration::from_millis(millis.unsigned_abs())
    } else {
        Duration::ZERO
    }
}

pub(super) fn system_time_from_offset_datetime(
    deadline: OffsetDateTime,
) -> Result<SystemTime, SamlError> {
    crate::validator::system_time_from_offset_datetime(deadline, TimeWindowField::ReplayExpiration)
}
