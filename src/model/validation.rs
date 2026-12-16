use super::{AssertionId, EndpointUrl, MessageId, SamlInstant};
use crate::error::{SamlError, TimeWindowField};
use std::time::{Duration, SystemTime};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

/// Clock skew applied to SAML time-window checks.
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
    /// `NotOnOrAfter`.
    pub fn from_millis(not_before_ms: i64, not_on_or_after_ms: i64) -> Self {
        Self {
            not_before_ms,
            not_on_or_after_ms,
        }
    }

    /// Return a copy with the `NotBefore` skew, in milliseconds.
    pub fn with_not_before_millis(mut self, not_before_ms: i64) -> Self {
        self.not_before_ms = not_before_ms;
        self
    }

    /// Return a copy with the `NotOnOrAfter` skew, in milliseconds.
    pub fn with_not_on_or_after_millis(mut self, not_on_or_after_ms: i64) -> Self {
        self.not_on_or_after_ms = not_on_or_after_ms;
        self
    }

    /// `NotBefore` skew, in milliseconds.
    pub fn not_before_millis(self) -> i64 {
        self.not_before_ms
    }

    /// `NotOnOrAfter` skew, in milliseconds.
    pub fn not_on_or_after_millis(self) -> i64 {
        self.not_on_or_after_ms
    }

    /// Return the raw `(NotBefore, NotOnOrAfter)` drift tuple.
    pub fn as_millis(self) -> (i64, i64) {
        (self.not_before_ms, self.not_on_or_after_ms)
    }
}

impl Default for ClockSkew {
    /// Zero skew. [`SamlValidationContext::new`] does not use this.
    fn default() -> Self {
        Self::strict()
    }
}

/// Replay cache key derived from a validated SAML message.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[expect(
    clippy::enum_variant_names,
    reason = "variants name the exact SAML identifier family used in stable cache keys"
)]
pub enum ReplayKey {
    /// SAML AuthnRequest ID.
    AuthnRequestId(MessageId),
    /// SAML LogoutRequest ID.
    LogoutRequestId(MessageId),
    /// SAML LogoutResponse ID.
    LogoutResponseId(MessageId),
    /// SAML ManageNameIDRequest ID.
    ManageNameIdRequestId(MessageId),
    /// SAML ManageNameIDResponse ID.
    ManageNameIdResponseId(MessageId),
    /// SAML protocol response ID.
    ResponseId(MessageId),
    /// SAML assertion ID.
    AssertionId(AssertionId),
}

impl ReplayKey {
    /// Stable key family.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::AuthnRequestId(_) => "authn_request_id",
            Self::LogoutRequestId(_) => "logout_request_id",
            Self::LogoutResponseId(_) => "logout_response_id",
            Self::ManageNameIdRequestId(_) => "manage_name_id_request_id",
            Self::ManageNameIdResponseId(_) => "manage_name_id_response_id",
            Self::ResponseId(_) => "response_id",
            Self::AssertionId(_) => "assertion_id",
        }
    }

    /// Raw SAML identifier value.
    pub fn value(&self) -> &str {
        match self {
            Self::AuthnRequestId(id)
            | Self::LogoutRequestId(id)
            | Self::LogoutResponseId(id)
            | Self::ManageNameIdRequestId(id)
            | Self::ManageNameIdResponseId(id) => id.as_str(),
            Self::ResponseId(id) => id.as_str(),
            Self::AssertionId(id) => id.as_str(),
        }
    }

    /// Namespaced key suitable for cache storage and replay error payloads.
    pub fn cache_key(&self) -> String {
        format!("{}:{}", self.kind(), self.value())
    }
}

/// Caller-owned replay cache.
///
/// Implementations should atomically reject duplicate keys and return
/// [`SamlError::ReplayDetected`] for duplicate SAML messages.
///
/// Use [`super::InMemoryReplayCache`] for a single process. Multiple processes
/// or protection across restarts require shared durable storage.
///
/// # Examples
///
/// ```
/// use std::time::{Duration, SystemTime};
/// use saml_rs::{InMemoryReplayCache, ReplayPolicy, SamlValidationContext};
///
/// let mut cache = InMemoryReplayCache::new().with_max_entries(10_000);
/// let validation = SamlValidationContext::new(
///     SystemTime::now(), ReplayPolicy::RequireCache(&mut cache),
/// )
/// .with_replay_retention(Duration::from_secs(5 * 60));
/// # let _ = validation;
/// ```
pub trait ReplayCache {
    /// Check whether `key` has already been seen, then store it until
    /// `expires_at` if it is new.
    ///
    /// # Errors
    ///
    /// Implementations should return [`SamlError::ReplayDetected`] for
    /// duplicate keys. They may also return storage-specific failures mapped
    /// to [`SamlError`] if cache access fails.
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
    /// Implement this for [`SamlValidationContext::with_logout_request_fallback_max_age`].
    ///
    /// # Errors
    ///
    /// For an elapsed deadline, return [`SamlError::TimeWindowInvalid`] with
    /// [`TimeWindowField::ReplayExpiration`]. Otherwise, return
    /// [`SamlError::ReplayDetected`] for a live duplicate.
    /// The default returns [`SamlError::Unsupported`].
    fn check_and_store_live(
        &mut self,
        _key: ReplayKey,
        _expires_at: SystemTime,
    ) -> Result<(), SamlError> {
        Err(SamlError::Unsupported(
            "logout request age limits require ReplayCache::check_and_store_live".into(),
        ))
    }
}

/// Replay behavior for typed inbound browser flows.
///
/// This is a caller argument on [`SamlValidationContext::new`], not a field of
/// [`crate::SpValidationPolicy`] or [`crate::IdpValidationPolicy`]. There is
/// no `recommended()` constructor. The classification is
/// `docs/conformance/metadata-and-replay.md`.
#[non_exhaustive]
pub enum ReplayPolicy<'a> {
    /// Skip replay checks. The raw API and the samlify port have no replay cache.
    DisabledForCompatibility,
    /// Require the caller to provide replay storage.
    RequireCache(&'a mut dyn ReplayCache),
}

/// Maximum age for an inbound `AuthnRequest` `IssueInstant`.
///
/// [`Self::Disabled`] skips the comparison. [`Self::Bounded`] accepts an
/// instant inside an inclusive window of `max_age`, widened by the context
/// clock skew. The classification is
/// `docs/conformance/web-browser-sso-acceptance.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthnRequestAgePolicy {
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

/// Maximum age for a received `ManageNameIDRequest` `IssueInstant`.
///
/// [`Self::Disabled`] skips the comparison. [`Self::Bounded`] accepts an
/// instant inside the window [`AuthnRequestAgePolicy::Bounded`] uses. The
/// classification is `docs/conformance/name-id-management.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManageNameIdRequestAgePolicy {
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

/// Caller-owned validation context for typed inbound SAML messages.
pub struct SamlValidationContext<'a> {
    now: SystemTime,
    recipient_endpoint: Option<EndpointUrl>,
    clock_skew: ClockSkew,
    authn_request_age: AuthnRequestAgePolicy,
    logout_request_fallback_max_age: Option<Duration>,
    manage_name_id_request_age: ManageNameIdRequestAgePolicy,
    replay: ReplayPolicy<'a>,
    replay_retention: Option<Duration>,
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
            authn_request_age: AuthnRequestAgePolicy::Disabled,
            logout_request_fallback_max_age: None,
            manage_name_id_request_age: ManageNameIdRequestAgePolicy::Disabled,
            replay,
            replay_retention: None,
        }
    }

    /// Replace the context clock skew, including [`ClockSkew::strict`].
    pub fn with_clock_skew(mut self, clock_skew: ClockSkew) -> Self {
        self.clock_skew = clock_skew;
        self
    }

    /// Set the actual receiving URL for `receive_sso`, `accept_unsolicited_sso`,
    /// `receive_slo`, or `finish_slo`.
    ///
    /// Supply the URL from the HTTP handler, never from the message's
    /// `Destination`. It must be published for the incoming binding and
    /// message direction. When omitted, `accept_unsolicited_sso` expects the
    /// default assertion consumer for the incoming binding, and the other
    /// methods infer a unique published URL and reject ambiguous metadata.
    pub fn with_recipient_endpoint(mut self, endpoint: EndpointUrl) -> Self {
        self.recipient_endpoint = Some(endpoint);
        self
    }

    /// Actual receiving URL supplied for browser SSO requests or logout messages.
    pub fn recipient_endpoint(&self) -> Option<&EndpointUrl> {
        self.recipient_endpoint.as_ref()
    }

    pub(crate) fn resolve_recipient_endpoint(
        &self,
        published: &[String],
    ) -> Result<String, SamlError> {
        if let Some(endpoint) = &self.recipient_endpoint {
            if published
                .iter()
                .any(|location| location == endpoint.as_str())
            {
                return Ok(endpoint.as_str().to_string());
            }
            return Err(SamlError::Invalid(
                "receiving endpoint is not published for this binding and message direction".into(),
            ));
        }
        match published {
            [endpoint] => Ok(endpoint.clone()),
            _ => Err(SamlError::Invalid(
                "multiple receiving endpoints require with_recipient_endpoint".into(),
            )),
        }
    }

    /// Select the maximum age of an inbound `AuthnRequest` `IssueInstant`.
    ///
    /// [`AuthnRequestAgePolicy::Disabled`] skips the comparison.
    /// [`AuthnRequestAgePolicy::Bounded`] accepts an instant at or after
    /// `now - max_age - past_tolerance` and at or before
    /// `now + future_tolerance`. Both edges are inclusive. Past tolerance is
    /// the positive `NotOnOrAfter` skew. Future tolerance is the magnitude of
    /// a negative `NotBefore` skew. Zero skew and inverted skew do not shrink
    /// `max_age`.
    pub fn with_authn_request_age(mut self, authn_request_age: AuthnRequestAgePolicy) -> Self {
        self.authn_request_age = authn_request_age;
        self
    }

    /// Select the maximum age of a `ManageNameIDRequest` `IssueInstant`
    /// received by `receive_name_id_management` or
    /// `receive_name_id_management_redirect`.
    ///
    /// [`ManageNameIdRequestAgePolicy::Bounded`] accepts the window described
    /// on [`Self::with_authn_request_age`]. A request outside it is
    /// [`SamlError::TimeWindowInvalid`] with
    /// [`TimeWindowField::ManageNameIdRequestIssueInstant`], and its `ID` is
    /// not stored for replay detection.
    pub fn with_manage_name_id_request_age(
        mut self,
        manage_name_id_request_age: ManageNameIdRequestAgePolicy,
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
    /// A present `NotOnOrAfter` keeps its own deadline instead.
    pub fn with_logout_request_fallback_max_age(mut self, max_age: Duration) -> Self {
        self.logout_request_fallback_max_age = Some(max_age);
        self
    }

    /// Set explicit replay retention for protocol messages that do not carry a
    /// SAML `NotOnOrAfter` value suitable for cache expiry.
    ///
    /// Retention alone does not limit message age. For `LogoutRequest` without
    /// `NotOnOrAfter`, [`Self::with_logout_request_fallback_max_age`] sets an
    /// acceptance window and takes precedence over this retention.
    pub fn with_replay_retention(mut self, retention: Duration) -> Self {
        self.replay_retention = Some(retention);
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
    pub fn authn_request_age(&self) -> AuthnRequestAgePolicy {
        self.authn_request_age
    }

    /// Maximum age policy for a received `ManageNameIDRequest`
    /// `IssueInstant`.
    pub fn manage_name_id_request_age(&self) -> ManageNameIdRequestAgePolicy {
        self.manage_name_id_request_age
    }

    /// Replay retention for protocol message IDs without SAML expiry.
    pub fn replay_retention(&self) -> Option<Duration> {
        self.replay_retention
    }

    pub(crate) fn now_offset(&self) -> Result<OffsetDateTime, SamlError> {
        crate::validator::offset_datetime_from_system_time(self.now)
    }

    pub(crate) fn replay_policy(&mut self) -> &mut ReplayPolicy<'a> {
        &mut self.replay
    }

    pub(crate) fn check_authn_request_issue_instant(
        &self,
        issue_instant: &SamlInstant,
    ) -> Result<(), SamlError> {
        let AuthnRequestAgePolicy::Bounded { max_age } = self.authn_request_age else {
            return Ok(());
        };
        self.remaining_request_lifetime(
            issue_instant,
            max_age,
            TimeWindowField::AuthnRequestIssueInstant,
        )?;
        Ok(())
    }

    pub(crate) fn check_manage_name_id_request_issue_instant(
        &self,
        issue_instant: &SamlInstant,
    ) -> Result<(), SamlError> {
        let ManageNameIdRequestAgePolicy::Bounded { max_age } = self.manage_name_id_request_age
        else {
            return Ok(());
        };
        self.remaining_request_lifetime(
            issue_instant,
            max_age,
            TimeWindowField::ManageNameIdRequestIssueInstant,
        )?;
        Ok(())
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
        let remaining = self.remaining_request_lifetime(
            issue_instant,
            max_age,
            TimeWindowField::LogoutRequestIssueInstant,
        )?;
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

    fn remaining_request_lifetime(
        &self,
        issue_instant: &SamlInstant,
        max_age: Duration,
        field: TimeWindowField,
    ) -> Result<time::Duration, SamlError> {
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
        if issued < earliest || issued > latest {
            return Err(outside_window());
        }
        Ok(issued - earliest)
    }

    pub(crate) fn check_and_store_message_replay(
        &mut self,
        key: ReplayKey,
    ) -> Result<(), SamlError> {
        if matches!(&self.replay, ReplayPolicy::DisabledForCompatibility) {
            return Ok(());
        }
        let expires_at = self.message_replay_expires_at()?;
        match &mut self.replay {
            ReplayPolicy::DisabledForCompatibility => Ok(()),
            ReplayPolicy::RequireCache(cache) => cache.check_and_store(key, expires_at),
        }
    }

    fn check_and_store_message_replay_until(
        &mut self,
        key: ReplayKey,
        derived_deadline: Option<OffsetDateTime>,
    ) -> Result<(), SamlError> {
        if matches!(&self.replay, ReplayPolicy::DisabledForCompatibility) {
            return Ok(());
        }
        let expires_at = derived_deadline
            .map(system_time_from_offset_datetime)
            .transpose()?
            .map_or_else(|| self.message_replay_expires_at(), Ok)?;
        match &mut self.replay {
            ReplayPolicy::DisabledForCompatibility => Ok(()),
            ReplayPolicy::RequireCache(cache) => cache.check_and_store(key, expires_at),
        }
    }

    fn message_replay_expires_at(&self) -> Result<SystemTime, SamlError> {
        let Some(retention) = self.replay_retention else {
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
    let since_epoch = deadline - OffsetDateTime::UNIX_EPOCH;
    let converted = if since_epoch.is_negative() {
        SystemTime::UNIX_EPOCH.checked_sub(since_epoch.unsigned_abs())
    } else {
        SystemTime::UNIX_EPOCH.checked_add(since_epoch.unsigned_abs())
    };
    converted.ok_or(SamlError::TimeWindowInvalid {
        field: TimeWindowField::ReplayExpiration,
    })
}
