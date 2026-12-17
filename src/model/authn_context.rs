use std::collections::hash_map::Entry;
use std::collections::HashMap;

use crate::constants::authn_context_class_ref;
use crate::error::SamlError;
use crate::util::Value;
use crate::xml::any_uri::{collapse_whitespace, is_absolute_uri_reference};
use crate::xml::fields::authn_request;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct IssuedAuthnContext {
    pub(crate) reference: AuthnContextReference,
    pub(crate) declaration: Option<AuthnContextReference>,
    pub(crate) authorities: Vec<String>,
}

impl Default for IssuedAuthnContext {
    fn default() -> Self {
        Self {
            reference: AuthnContextReference::unspecified_class(),
            declaration: None,
            authorities: Vec::new(),
        }
    }
}

/// Whether an [`AuthnContextReference`] names a class or a declaration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[expect(
    clippy::exhaustive_enums,
    reason = "an authentication context reference names a class or a declaration"
)]
pub enum AuthnContextReferenceKind {
    /// `<AuthnContextClassRef>`.
    Class,
    /// `<AuthnContextDeclRef>`.
    Declaration,
}

/// An authentication context class or declaration reference.
///
/// [`crate::SsoAssertion::authn_context`] writes it in the assertion's
/// `AuthnContext`. [`RequestedAuthnContext::references`] lists the ones a
/// service provider asked for. [`Self::class`] and [`Self::declaration`]
/// require an absolute URI. A received reference is read with its XML
/// whitespace collapsed and may be relative or empty.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AuthnContextReference {
    kind: AuthnContextReferenceKind,
    uri: String,
}

impl AuthnContextReference {
    /// An `<AuthnContextClassRef>`.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] when `uri` is not an absolute URI
    /// reference.
    pub fn class(uri: impl Into<String>) -> Result<Self, SamlError> {
        Self::try_new(AuthnContextReferenceKind::Class, &uri.into())
    }

    /// An `<AuthnContextDeclRef>`.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] when `uri` is not an absolute URI
    /// reference.
    pub fn declaration(uri: impl Into<String>) -> Result<Self, SamlError> {
        Self::try_new(AuthnContextReferenceKind::Declaration, &uri.into())
    }

    /// The class `urn:oasis:names:tc:SAML:2.0:ac:classes:unspecified`.
    ///
    /// It means the authentication mechanism was not recorded.
    pub fn unspecified_class() -> Self {
        Self::received(
            AuthnContextReferenceKind::Class,
            authn_context_class_ref::UNSPECIFIED,
        )
    }

    fn try_new(kind: AuthnContextReferenceKind, uri: &str) -> Result<Self, SamlError> {
        let reference = Self::received(kind, uri);
        reference.ensure_absolute_uri()?;
        Ok(reference)
    }

    pub(crate) fn ensure_absolute_uri(&self) -> Result<(), SamlError> {
        if !is_absolute_uri_reference(&self.uri) {
            return Err(SamlError::Invalid(
                "an authentication context reference must be an absolute URI reference".into(),
            ));
        }
        Ok(())
    }

    pub(super) fn received(kind: AuthnContextReferenceKind, uri: &str) -> Self {
        Self {
            kind,
            uri: collapse_whitespace(uri),
        }
    }

    /// Class or declaration.
    pub fn kind(&self) -> AuthnContextReferenceKind {
        self.kind
    }

    /// The reference URI, with XML Schema `anyURI` whitespace collapsed.
    pub fn uri(&self) -> &str {
        &self.uri
    }
}

/// `Comparison` on a `<RequestedAuthnContext>`.
///
/// An omitted attribute is [`Self::Exact`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[expect(
    clippy::exhaustive_enums,
    reason = "the AuthnContextComparisonType schema enumerates these four values"
)]
pub enum AuthnContextComparison {
    /// `exact`.
    Exact,
    /// `minimum`.
    Minimum,
    /// `maximum`.
    Maximum,
    /// `better`.
    Better,
}

impl AuthnContextComparison {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::Minimum => "minimum",
            Self::Maximum => "maximum",
            Self::Better => "better",
        }
    }

    fn from_attribute(value: &str) -> Result<Self, SamlError> {
        match value {
            "exact" => Ok(Self::Exact),
            "minimum" => Ok(Self::Minimum),
            "maximum" => Ok(Self::Maximum),
            "better" => Ok(Self::Better),
            _ => Err(SamlError::Invalid(
                "RequestedAuthnContext Comparison must be exact, minimum, maximum, or better"
                    .into(),
            )),
        }
    }
}

/// Authentication contexts requested by a service provider.
///
/// The references are in request order, most preferred first, and are all
/// classes or all declarations. When none can be met, answer with
/// [`crate::Status::responder`] and, optionally,
/// [`crate::SubordinateStatusCode::no_authn_context`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestedAuthnContext {
    comparison: AuthnContextComparison,
    references: Vec<AuthnContextReference>,
}

impl RequestedAuthnContext {
    /// Request class references or declaration references, most preferred first,
    /// with an explicit comparison.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] when there is no reference or the
    /// references mix classes and declarations.
    pub fn try_new(
        comparison: AuthnContextComparison,
        references: impl IntoIterator<Item = AuthnContextReference>,
    ) -> Result<Self, SamlError> {
        let references: Vec<AuthnContextReference> = references.into_iter().collect();
        let first = references.first().ok_or_else(|| {
            SamlError::Invalid(
                "RequestedAuthnContext must contain AuthnContextClassRef or AuthnContextDeclRef"
                    .into(),
            )
        })?;
        if references
            .iter()
            .any(|reference| reference.kind() != first.kind())
        {
            return Err(SamlError::Invalid(
                "RequestedAuthnContext must not mix AuthnContextClassRef and AuthnContextDeclRef"
                    .into(),
            ));
        }
        Ok(Self {
            comparison,
            references,
        })
    }

    /// How the authentication context of the response is compared with
    /// [`Self::references`].
    pub fn comparison(&self) -> AuthnContextComparison {
        self.comparison
    }

    /// Requested references, most preferred first.
    pub fn references(&self) -> &[AuthnContextReference] {
        &self.references
    }

    pub(crate) fn into_references(self) -> Vec<AuthnContextReference> {
        self.references
    }

    pub(crate) fn ensure_met_by(
        &self,
        context: &IssuedAuthnContext,
        strengths: Option<&AuthnContextStrengths>,
    ) -> Result<(), SamlError> {
        let achieved = context
            .declaration
            .as_ref()
            .filter(|decl| self.references.iter().any(|r| r.kind() == decl.kind()))
            .unwrap_or(&context.reference);
        let is_requested = self.references.contains(achieved);
        let met = match (self.comparison, strengths) {
            (AuthnContextComparison::Exact, _) => is_requested,
            (_, None) => true,
            (AuthnContextComparison::Minimum, Some(strengths)) => {
                is_requested || strengths.compares(achieved, &self.references, u32::ge)
            }
            (AuthnContextComparison::Maximum, Some(strengths)) => {
                is_requested || strengths.compares(achieved, &self.references, u32::le)
            }
            (AuthnContextComparison::Better, Some(strengths)) => {
                strengths.compares(achieved, &self.references, u32::gt)
            }
        };
        if met {
            return Ok(());
        }
        Err(SamlError::Invalid(format!(
            "the authentication context {} does not meet the {} comparison of the requested contexts",
            achieved.uri(),
            self.comparison.as_str()
        )))
    }
}

/// The strength level of each authentication context this identity provider
/// issues.
///
/// A higher level is stronger, and references with the same level are equally
/// strong. Set it with [`crate::IdpConfigBuilder::authn_context_strengths`] to
/// have [`crate::IdentityProvider::respond_sso`] check the `minimum`,
/// `better`, and `maximum` comparisons of a [`RequestedAuthnContext`]:
///
/// - `minimum`: the context is one of the requested references, or its level
///   is at least the level of one of them.
/// - `better`: its level is higher than the level of one of the requested
///   references.
/// - `maximum`: the context is one of the requested references, or its level
///   is at most the level of one of them.
///
/// A context is compared only with requested references of its kind, class or
/// declaration. A context or requested reference without a level takes no
/// part in a level comparison. Strengths without levels, as
/// [`Self::default`] gives, therefore accept only a requested context for
/// `minimum` and `maximum`, and no context for `better`.
///
/// # Examples
///
/// ```
/// use saml_rs::{AuthnContextReference, AuthnContextStrengths, EntityId, IdpConfig, SsoEndpoint};
///
/// let strengths = AuthnContextStrengths::try_new([
///     (AuthnContextReference::class("http://eidas.europa.eu/LoA/low")?, 1),
///     (AuthnContextReference::class("http://eidas.europa.eu/LoA/substantial")?, 2),
///     (AuthnContextReference::class("http://eidas.europa.eu/LoA/high")?, 3),
/// ])?;
/// let config = IdpConfig::builder(
///     EntityId::try_new("https://idp.example.com/metadata")?,
///     SsoEndpoint::post("https://idp.example.com/sso")?,
/// )
/// .authn_context_strengths(strengths)
/// .build()?;
/// # let _ = config;
/// # Ok::<(), saml_rs::SamlError>(())
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuthnContextStrengths {
    levels: HashMap<AuthnContextReference, u32>,
}

impl AuthnContextStrengths {
    /// Give each reference its strength level.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] when a reference occurs twice.
    pub fn try_new(
        levels: impl IntoIterator<Item = (AuthnContextReference, u32)>,
    ) -> Result<Self, SamlError> {
        let mut strengths = HashMap::new();
        for (reference, level) in levels {
            match strengths.entry(reference) {
                Entry::Occupied(entry) => {
                    return Err(SamlError::Invalid(format!(
                        "the authentication context {} has more than one strength level",
                        entry.key().uri()
                    )));
                }
                Entry::Vacant(entry) => {
                    entry.insert(level);
                }
            }
        }
        Ok(Self { levels: strengths })
    }

    fn compares(
        &self,
        achieved: &AuthnContextReference,
        requested: &[AuthnContextReference],
        holds: fn(&u32, &u32) -> bool,
    ) -> bool {
        let Some(achieved_level) = self.levels.get(achieved) else {
            return false;
        };
        requested
            .iter()
            .filter(|reference| reference.kind() == achieved.kind())
            .filter_map(|reference| self.levels.get(reference))
            .any(|level| holds(achieved_level, level))
    }
}

pub(super) fn requested_authn_context_from_extract(
    extract: &Value,
) -> Result<Option<RequestedAuthnContext>, SamlError> {
    match extract.get(authn_request::REQUESTED_AUTHN_CONTEXT) {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::Str(_)) => {}
        Some(Value::Array(_) | Value::Object(_)) => {
            return Err(SamlError::Invalid(
                "AuthnRequest RequestedAuthnContext must occur once".into(),
            ))
        }
    }
    let comparison = extract
        .get_str(authn_request::REQUESTED_AUTHN_CONTEXT_COMPARISON)
        .map(AuthnContextComparison::from_attribute)
        .transpose()?
        .unwrap_or(AuthnContextComparison::Exact);
    let classes = reference_texts(extract, authn_request::AUTHN_CONTEXT_CLASS_REF);
    let declarations = reference_texts(extract, authn_request::AUTHN_CONTEXT_DECL_REF);
    let mut references = parsed_references(AuthnContextReferenceKind::Class, &classes);
    references.extend(parsed_references(
        AuthnContextReferenceKind::Declaration,
        &declarations,
    ));
    RequestedAuthnContext::try_new(comparison, references).map(Some)
}

fn reference_texts<'a>(extract: &'a Value, path: &str) -> Vec<&'a str> {
    match extract.get(path) {
        Some(Value::Str(value)) => vec![value.as_str()],
        Some(Value::Array(values)) => values.iter().filter_map(Value::as_str).collect(),
        Some(Value::Null | Value::Object(_)) | None => Vec::new(),
    }
}

fn parsed_references(kind: AuthnContextReferenceKind, uris: &[&str]) -> Vec<AuthnContextReference> {
    uris.iter()
        .map(|uri| AuthnContextReference::received(kind, uri))
        .collect()
}
