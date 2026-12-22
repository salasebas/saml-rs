use std::net::IpAddr;
use std::time::SystemTime;

use crate::config::NameIdFormat;
use crate::entity::User;
use crate::model::{
    Attributes, AuthnContextReference, IssuedAuthnContext, NameId, Status, TopLevelStatusCode,
};
use crate::xml::any_uri::{collapse_whitespace, is_absolute_uri_reference};
use crate::xml::OutboundNameIdQualifiers;

use super::SamlError;

/// Inputs for the assertion a successful login response carries.
///
/// The caller chooses the subject `NameId`, the time the subject
/// authenticated, and, optionally, the attributes, the authentication
/// context, the session deadline, and the bearer `Address`. The library
/// writes the rest of the assertion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsoAssertion {
    name_id: NameId,
    attributes: Attributes,
    allow_null_attribute_values: bool,
    authn_context: Option<Box<IssuedAuthnContext>>,
    authn_instant: SystemTime,
    session_not_on_or_after: Option<SystemTime>,
    bearer_address: Option<IpAddr>,
}

impl SsoAssertion {
    /// An assertion whose `Subject` is `name_id`, for a subject that
    /// authenticated at `authn_instant`.
    ///
    /// Pass the time at which the subject actually authenticated: the time
    /// of this login, or the start of the identity provider session the login
    /// reuses. It is written as the `AuthnInstant` of the assertion's
    /// `AuthnStatement`, in UTC, rounded down to the second. Issuance returns
    /// [`SamlError::Invalid`] when `authn_instant` is more than 180 seconds
    /// later than the response `IssueInstant`, both counted in whole seconds,
    /// or before year 1.
    ///
    /// Issuance returns [`SamlError::Invalid`] if the NameID value, its qualifiers,
    /// or `SPProvidedID` contain a character forbidden by XML 1.0.
    ///
    /// The assertion has no `AttributeStatement` until [`Self::attributes`]
    /// sets one.
    pub fn new(name_id: NameId, authn_instant: SystemTime) -> Self {
        Self {
            name_id,
            attributes: Attributes::default(),
            allow_null_attribute_values: false,
            authn_context: None,
            authn_instant,
            session_not_on_or_after: None,
            bearer_address: None,
        }
    }

    /// Allow [`crate::AttributeValue::Null`] in this assertion.
    ///
    /// By default, a null value prevents issuance. This option writes it as an
    /// empty `AttributeValue` with `xsi:nil="true"`. Use it only with peers that
    /// distinguish null from empty text. Subject identifiers still require text.
    pub fn allow_null_attribute_values(mut self) -> Self {
        self.allow_null_attribute_values = true;
        self
    }

    /// Replace the attributes of the assertion's `AttributeStatement`.
    ///
    /// Each attribute is written with its `Name`, its `NameFormat` and
    /// `FriendlyName` when it has them, and one `xs:string` `AttributeValue`
    /// for each text value by default. [`crate::Attribute::ldap_binary`] writes
    /// `xs:base64Binary`. A `subject-id` or `pairwise-id` value is written
    /// without `xsi:type`. A value made from a [`crate::NameId`] is written as
    /// a `<saml:NameID>` inside its `AttributeValue`, and no value of that
    /// attribute has `xsi:type`. An attribute without values is written without
    /// `AttributeValue`. An empty collection writes no `AttributeStatement`.
    ///
    /// Issuance returns [`SamlError::Invalid`] if a `Name`, `FriendlyName`, text
    /// value, or nested `NameID` contains a character forbidden by XML 1.0.
    ///
    /// The response is rejected when a `Name` or a `FriendlyName` has no
    /// non-whitespace character, when a `NameFormat` is not an absolute URI
    /// reference, when an [`crate::AttributeNameFormat::Basic`] name is not an
    /// XML name, or when an [`crate::AttributeNameFormat::Uri`] name is not an
    /// absolute URI reference. Empty text is allowed. Whitespace-only text
    /// and [`crate::AttributeValue::Structured`] values are rejected. A null
    /// value requires [`Self::allow_null_attribute_values`].
    /// The response is also rejected when a `subject-id` or `pairwise-id`
    /// attribute lacks the `uri` `NameFormat`, appears twice, does not have
    /// exactly one `uniqueID@scope` value, mixes upper and lower case letters in
    /// its unique ID, or has a [`crate::NameId`] value. The scope must be
    /// lowercase unless you call [`crate::IdpConfigBuilder::allow_uppercase_scopes`].
    /// The IdP validates a [`crate::NameId`] attribute value with its own `Format`,
    /// if present. The default subject format never applies to attribute values.
    /// [`crate::Attribute::from`] with a [`crate::SubjectId`] or
    /// [`crate::PairwiseId`] writes the `uri` `NameFormat` and one value.
    pub fn attributes(mut self, attributes: Attributes) -> Self {
        self.attributes = attributes;
        self
    }

    /// Set the authentication context of the assertion's `AuthnStatement`.
    ///
    /// Pass the context in which the subject was actually authenticated.
    /// Omitting the context writes the unspecified class. The response is
    /// rejected when the reference is not an absolute URI reference, as a
    /// reference read from a received request can be.
    ///
    /// Where the statement is written and the request's
    /// [`crate::RequestedAuthnContext`] uses
    /// [`crate::AuthnContextComparison::Exact`], the response is rejected
    /// unless this context, or the unspecified class when it is omitted, is
    /// one of the requested references. The caller judges the other
    /// comparisons. With [`crate::IdpConfigBuilder::authn_context_strengths`],
    /// the response is also rejected when this context, or the unspecified
    /// class when it is omitted, does not meet a `minimum`, `better`, or
    /// `maximum` comparison, as [`crate::AuthnContextStrengths`] describes.
    /// When no requested context can be met, answer with
    /// [`SsoOutcome::Failure`] and [`Status::responder`], optionally with
    /// [`crate::SubordinateStatusCode::no_authn_context`].
    pub fn authn_context(mut self, authn_context: AuthnContextReference) -> Self {
        let context = self.authn_context.get_or_insert_default();
        context.reference = authn_context;
        context.declaration = None;
        self
    }

    /// Replace the context references with a class and the declaration it describes.
    ///
    /// The IdP checks the reference of the kind the SP requested, using the
    /// same comparisons as [`Self::authn_context`]. Calling that method later
    /// replaces both references with one. Neither method changes the authorities.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] if either URI reference is not absolute.
    pub fn authn_context_with_declaration(
        mut self,
        class_uri: impl Into<String>,
        declaration_uri: impl Into<String>,
    ) -> Result<Self, SamlError> {
        let context = self.authn_context.get_or_insert_default();
        context.reference = AuthnContextReference::class(class_uri)?;
        context.declaration = Some(AuthnContextReference::declaration(declaration_uri)?);
        Ok(self)
    }

    /// Append an upstream `AuthenticatingAuthority`. The default list is empty.
    ///
    /// When proxying, add trusted authorities from the original assertion in
    /// order, then the IdP you contacted. Issuance rejects
    /// the assertion issuer itself. The library never copies authorities
    /// automatically.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] if the identifier is not an absolute URI reference.
    pub fn authenticating_authority(mut self, uri: impl AsRef<str>) -> Result<Self, SamlError> {
        let uri = collapse_whitespace(uri.as_ref());
        if !is_absolute_uri_reference(&uri) {
            return Err(SamlError::Invalid(
                "an authenticating authority must be an absolute URI reference".into(),
            ));
        }
        self.authn_context
            .get_or_insert_default()
            .authorities
            .push(uri);
        Ok(self)
    }

    /// Append trusted authenticating authorities in iteration order.
    ///
    /// Keep any existing authorities and context references. When proxying,
    /// append the upstream assertion's authorities before the IdP you contacted.
    /// Issuance rejects the assertion issuer itself.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] if any identifier is not an absolute URI reference.
    pub fn authenticating_authorities(
        self,
        uris: impl IntoIterator<Item = impl AsRef<str>>,
    ) -> Result<Self, SamlError> {
        uris.into_iter()
            .try_fold(self, Self::authenticating_authority)
    }

    /// Set `SessionNotOnOrAfter` on the assertion's `AuthnStatement`.
    ///
    /// Pass the latest time the service provider's application session may
    /// last. The identity provider writes the deadline in UTC, independently
    /// of the assertion's validity window. By default it omits the attribute.
    /// Issuance returns [`SamlError::Invalid`] if the deadline is outside
    /// years 1 through 9999.
    pub fn session_not_on_or_after(mut self, deadline: SystemTime) -> Self {
        self.session_not_on_or_after = Some(deadline);
        self
    }

    /// Set `Address` on the bearer `SubjectConfirmationData`, the client
    /// address from which the assertion can be delivered (Profiles §4.1.4.2).
    ///
    /// Pass the address of the user agent that authenticated, as a trusted
    /// proxy reports it, never the proxy's own address. A service provider
    /// that checks `Address` refuses the assertion when the user agent
    /// reaches it from another address. By default the identity provider
    /// omits the attribute.
    ///
    /// An IPv4 address is written in dotted-decimal form, including one
    /// received as an IPv4-mapped IPv6 address, and an IPv6 address in the
    /// RFC 5952 text form, one of the forms that Core §2.4.1.2 recommends.
    pub fn bearer_address(mut self, address: IpAddr) -> Self {
        self.bearer_address = Some(address);
        self
    }
}

/// What a login `<Response>` reports.
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "a login Response carries a Success assertion or an error status"
)]
pub enum SsoOutcome {
    /// A `Success` response that carries this assertion.
    Success(SsoAssertion),
    /// A response with this error status and no assertion.
    ///
    /// A top-level `Success` status returns [`SamlError::Invalid`] from every
    /// operation that takes an outcome.
    Failure(Status),
}

impl From<SsoAssertion> for SsoOutcome {
    fn from(assertion: SsoAssertion) -> Self {
        Self::Success(assertion)
    }
}

pub(super) struct OutcomeParts<'a> {
    pub(super) user: User,
    pub(super) name_id_format: Option<&'a str>,
    pub(super) name_id_qualifiers: OutboundNameIdQualifiers<'a>,
    pub(super) status: Option<&'a Status>,
    pub(super) typed_attributes: Attributes,
    pub(super) allow_null_attribute_values: bool,
    pub(super) authn_context: Option<&'a IssuedAuthnContext>,
    pub(super) authn_instant: Option<SystemTime>,
    pub(super) session_not_on_or_after: Option<SystemTime>,
    pub(super) bearer_address: Option<IpAddr>,
}

impl SsoOutcome {
    /// Decline an accepted login request with `Responder` and `RequestDenied`.
    ///
    /// For [`SamlError::AuthnRequestRefused`], use
    /// [`crate::ServiceProviderPeer::respond_login_refusal`] to preserve the refusal status.
    pub fn request_denied() -> Self {
        Self::Failure(Status::responder().with_request_denied())
    }

    pub(super) fn take_parts(&mut self) -> Result<OutcomeParts<'_>, SamlError> {
        match self {
            Self::Success(assertion) => Ok(OutcomeParts {
                user: User::new(assertion.name_id.value()),
                name_id_format: assertion.name_id.format().map(NameIdFormat::as_uri),
                name_id_qualifiers: OutboundNameIdQualifiers::from(&assertion.name_id),
                status: None,
                typed_attributes: std::mem::take(&mut assertion.attributes),
                allow_null_attribute_values: assertion.allow_null_attribute_values,
                authn_context: assertion.authn_context.as_deref(),
                authn_instant: Some(assertion.authn_instant),
                session_not_on_or_after: assertion.session_not_on_or_after,
                bearer_address: assertion.bearer_address,
            }),
            Self::Failure(status) if status.top_level() == TopLevelStatusCode::Success => Err(
                SamlError::Invalid("a failure response requires an error status".into()),
            ),
            Self::Failure(status) => Ok(OutcomeParts {
                user: User::default(),
                name_id_format: None,
                name_id_qualifiers: OutboundNameIdQualifiers::default(),
                status: Some(status),
                typed_attributes: Attributes::default(),
                allow_null_attribute_values: false,
                authn_context: None,
                authn_instant: None,
                session_not_on_or_after: None,
                bearer_address: None,
            }),
        }
    }
}
