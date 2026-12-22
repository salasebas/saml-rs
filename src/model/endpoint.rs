use crate::error::SamlError;

/// Absolute HTTP(S) URL without control characters or surrounding whitespace.
///
/// The original spelling is preserved for exact endpoint comparisons.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EndpointUrl(String);

impl std::str::FromStr for EndpointUrl {
    type Err = SamlError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::try_new(value)
    }
}

impl EndpointUrl {
    pub(crate) fn into_string(self) -> String {
        self.0
    }

    /// Validate and wrap an absolute HTTP(S) URL.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] when the URL is not absolute HTTP(S),
    /// contains a control character, or starts or ends with whitespace.
    pub fn try_new(value: impl Into<String>) -> Result<Self, SamlError> {
        let value = value.into();
        Self::parse(&value)?;
        Ok(Self(value))
    }

    pub(crate) fn validate_text(value: &str) -> Result<(), SamlError> {
        if value.trim() != value || value.contains(char::is_control) {
            return Err(SamlError::Invalid(
                "endpoint URL must not contain control characters or surrounding whitespace".into(),
            ));
        }
        Ok(())
    }

    pub(crate) fn parse(value: &str) -> Result<url::Url, SamlError> {
        const REQUIREMENT: &str = "endpoint URL must be absolute HTTP(S)";
        Self::validate_text(value)?;
        let parsed = url::Url::parse(value)
            .map_err(|err| SamlError::Invalid(format!("{REQUIREMENT}: {err}")))?;
        if matches!(parsed.scheme(), "http" | "https") && parsed.has_host() {
            return Ok(parsed);
        }
        Err(SamlError::Invalid(REQUIREMENT.into()))
    }

    /// Borrow the URL string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum PeerEndpointTransport {
    #[default]
    PreferHttps,
    RequireHttps,
}

pub(crate) fn choose_peer_endpoint<T>(
    endpoints: Vec<T>,
    location: impl Fn(&T) -> &str,
    transport: PeerEndpointTransport,
    profile: &str,
    service: &str,
) -> Result<T, SamlError> {
    let first_https = endpoints
        .iter()
        .position(|endpoint| is_https(location(endpoint)));
    let chosen = match (transport, first_https) {
        (PeerEndpointTransport::PreferHttps | PeerEndpointTransport::RequireHttps, Some(index)) => {
            index
        }
        (PeerEndpointTransport::PreferHttps, None) => 0,
        (PeerEndpointTransport::RequireHttps, None) => {
            return Err(match endpoints.first() {
                Some(endpoint) => not_https_error(location(endpoint), profile, service),
                None => SamlError::MissingMetadata(service.into()),
            });
        }
    };
    endpoints
        .into_iter()
        .nth(chosen)
        .ok_or_else(|| SamlError::MissingMetadata(service.into()))
}

fn is_https(location: &str) -> bool {
    url::Url::parse(location).is_ok_and(|url| url.scheme() == "https")
}

fn not_https_error(endpoint: &str, profile: &str, service: &str) -> SamlError {
    match url::Url::parse(endpoint) {
        Ok(_) => SamlError::ProtocolProfile(format!(
            "{profile} sends the user agent only to an https {service} when require_https is selected"
        )),
        Err(error) => SamlError::Invalid(format!("{service} location is not a URL: {error}")),
    }
}
