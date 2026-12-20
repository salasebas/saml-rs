use std::fmt;

use crate::error::SamlError;
use crate::xml::dom::is_xml_whitespace_char;
use crate::xml::name::check_in_response_to;
use crate::xml::parse_saml_utc_date_time;

macro_rules! non_empty_text {
    ($(#[$type_doc:meta])* $name:ident, $label:literal) => {
        $(#[$type_doc])*
        #[derive(Debug, Clone, PartialEq, Eq, Hash)]
        pub struct $name(String);

        impl $name {
            #[doc = concat!("Create the ", $label, " from its text.")]
            ///
            /// # Errors
            ///
            #[doc = concat!(
                "Returns [`SamlError::Invalid`] when the ",
                $label,
                " has no character other than XML whitespace."
            )]
            pub fn try_new(value: impl Into<String>) -> Result<Self, SamlError> {
                let value = value.into();
                if value.chars().all(is_xml_whitespace_char) {
                    return Err(SamlError::Invalid(
                        concat!($label, " must not be empty").into(),
                    ));
                }
                Ok(Self(value))
            }

            #[doc = concat!("Borrow the ", $label, " text.")]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(&self.0)
            }
        }
    };
}

non_empty_text!(
    /// SAML protocol message `ID`.
    MessageId,
    "SAML message ID"
);

non_empty_text!(
    /// `ID` of a SAML assertion.
    AssertionId,
    "assertion ID"
);

non_empty_text!(
    /// SAML `xs:dateTime` instant text carried in pending snapshots and parsed
    /// results.
    ///
    /// `try_new` stores the text unchanged and does not parse it. The
    /// validation that consumes the instant parses and enforces it.
    SamlInstant,
    "SAML instant"
);

non_empty_text!(
    /// `SessionIndex` from an `AuthnStatement` or `LogoutRequest`.
    SessionIndex,
    "SessionIndex"
);

impl SamlInstant {
    pub(crate) fn into_string(self) -> String {
        self.0
    }

    pub(crate) fn parse_utc(value: &str) -> Option<Self> {
        parse_saml_utc_date_time(value).map(|normalized| Self(normalized.to_owned()))
    }
}

impl MessageId {
    pub(crate) fn into_string(self) -> String {
        self.0
    }

    /// The `ID` of a received request that a response can name in
    /// `InResponseTo`, whose type is `xs:NCName`. `element` names the request
    /// in the error.
    pub(crate) fn answerable(element: &str, value: String) -> Result<Self, SamlError> {
        check_in_response_to(&value).map_err(|_| {
            SamlError::ProtocolProfile(format!("{element} ID must be an xs:NCName"))
        })?;
        Self::try_new(value)
    }
}
