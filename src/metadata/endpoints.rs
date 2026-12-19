use crate::constants::namespace;
use crate::error::SamlError;
use crate::xml::any_uri::{collapse_whitespace, is_absolute_uri_reference};
use crate::xml::protocol_element::SamlElement;
use crate::xml::{is_xs_integer, xs_boolean};

pub(super) fn endpoint_location<'a>(name: &str, location: &'a str) -> Result<&'a str, SamlError> {
    if !is_absolute_uri_reference(location) {
        return Err(SamlError::Invalid(format!(
            "{name} Location must be an absolute URI reference"
        )));
    }
    Ok(location)
}

pub(super) const URI_BINDING: &str = "urn:oasis:names:tc:SAML:2.0:bindings:URI";

pub(super) fn assertion_location(location: &crate::EndpointUrl) -> Result<&str, SamlError> {
    let location = secure_location("AssertionIDRequestService", location)?;
    if location.contains('?') {
        return Err(SamlError::Invalid(
            "AssertionIDRequestService forbids a query".into(),
        ));
    }
    Ok(location)
}

pub(super) fn mapping_location(location: &crate::EndpointUrl) -> Result<&str, SamlError> {
    secure_location("NameIDMappingService", location)
}

fn secure_location<'a>(name: &str, location: &'a crate::EndpointUrl) -> Result<&'a str, SamlError> {
    let location = endpoint_location(name, location.as_str())?;
    let url = url::Url::parse(location).map_err(|e| SamlError::Invalid(e.to_string()))?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(SamlError::Invalid(format!(
            "{name} requires HTTPS without credentials or a fragment"
        )));
    }
    Ok(location)
}

#[derive(Debug, Clone)]
pub(super) struct Service {
    pub(super) binding: Option<String>,
    pub(super) location: Option<String>,
    pub(super) response_location: Option<String>,
}

pub(super) fn role_endpoints(role: &SamlElement, name: &str) -> Vec<Service> {
    endpoint_elements(role, name)
        .map(|endpoint| Service {
            binding: endpoint.attr("Binding").map(collapse_whitespace),
            location: endpoint.attr("Location").map(collapse_whitespace),
            response_location: endpoint.attr("ResponseLocation").map(collapse_whitespace),
        })
        .collect()
}

#[derive(Debug, Clone)]
pub(super) struct IndexedService {
    pub(super) binding: Option<String>,
    pub(super) location: Option<String>,
    pub(super) index: Option<String>,
    pub(super) is_default: Option<bool>,
}

pub(super) fn indexed_services(role: &SamlElement, name: &str) -> Vec<IndexedService> {
    endpoint_elements(role, name)
        .map(|endpoint| IndexedService {
            binding: endpoint.attr("Binding").map(collapse_whitespace),
            location: endpoint.attr("Location").map(collapse_whitespace),
            index: endpoint.attr("index").map(collapse_whitespace),
            is_default: xs_boolean(endpoint.attr("isDefault")),
        })
        .collect()
}

pub(super) fn check_indexed_endpoints(role: &SamlElement, name: &str) -> Result<(), SamlError> {
    for endpoint in endpoint_elements(role, name) {
        let fault = if endpoint.attr("Binding").is_none() {
            "has no Binding"
        } else if endpoint.attr("Location").is_none_or(str::is_empty) {
            "has no Location"
        } else if !endpoint.attr("index").is_some_and(is_xs_integer) {
            "has no integer index"
        } else if endpoint
            .attr("isDefault")
            .is_some_and(|is_default| xs_boolean(Some(is_default)).is_none())
        {
            "has an isDefault that is not an xs:boolean"
        } else {
            continue;
        };
        return Err(SamlError::Invalid(format!("{name} {fault}")));
    }
    Ok(())
}

fn endpoint_elements<'a>(
    role: &'a SamlElement,
    name: &'a str,
) -> impl Iterator<Item = &'a SamlElement> + 'a {
    role.children
        .iter()
        .filter(move |child| child.is(namespace::METADATA, name))
}

/// The locations published together on one `SingleLogoutService`.
///
/// Raw metadata uses strings. Peer descriptors validate each URL as an
/// [`EndpointUrl`](crate::EndpointUrl). Empty attributes count as absent.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SingleLogoutService<T> {
    /// The request `Location`. Absent if the peer supplied only a response URL.
    pub location: Option<T>,
    /// The explicit `ResponseLocation`, before fallback.
    pub response_location: Option<T>,
}

impl<T> SingleLogoutService<T> {
    /// The response location, falling back to this declaration's request location.
    ///
    /// SOAP replies use the original HTTP exchange regardless of this value.
    pub fn effective_response_location(&self) -> Option<&T> {
        self.response_location.as_ref().or(self.location.as_ref())
    }
}

#[derive(Debug, Clone)]
pub(super) struct LogoutService {
    role: usize,
    binding: crate::constants::Binding,
    locations: SingleLogoutService<String>,
    asynchronous: Option<Result<bool, ()>>,
}

#[derive(Debug)]
pub(crate) struct LogoutDestination {
    pub(crate) role: usize,
    pub(crate) location: String,
    asynchronous: Option<Result<bool, ()>>,
}

impl LogoutDestination {
    pub(crate) fn async_slo_support(&self) -> Result<Option<bool>, SamlError> {
        self.asynchronous.transpose().map_err(|()| {
            SamlError::Invalid(
                "SingleLogoutService supportsAsynchronous is not an xs:boolean".into(),
            )
        })
    }
}

pub(super) fn logout_services(roles: &[&SamlElement]) -> Vec<LogoutService> {
    roles
        .iter()
        .enumerate()
        .flat_map(|(role, descriptor)| {
            endpoint_elements(descriptor, "SingleLogoutService").filter_map(move |endpoint| {
                let location = |name| {
                    endpoint
                        .attr(name)
                        .map(collapse_whitespace)
                        .filter(|s| !s.is_empty())
                };
                Some(LogoutService {
                    role,
                    binding: crate::constants::Binding::from_urn(&collapse_whitespace(
                        endpoint.attr("Binding")?,
                    ))?,
                    locations: SingleLogoutService {
                        location: location("Location"),
                        response_location: location("ResponseLocation"),
                    },
                    asynchronous: endpoint
                        .attr_ns(crate::logout::ASYNC_SLO_NAMESPACE, "supportsAsynchronous")
                        .map(|value| xs_boolean(Some(value)).ok_or(())),
                })
            })
        })
        .collect()
}

impl super::Metadata {
    /// Every logout declaration for `binding` with at least one non-empty location.
    ///
    /// Keeps document order and repeats. The strings have XML whitespace
    /// collapsed and undergo no URL validation or HTTPS selection.
    pub fn single_logout_services(
        &self,
        binding: crate::constants::Binding,
    ) -> impl Iterator<Item = &SingleLogoutService<String>> {
        self.logout_services_for(binding)
            .map(|service| &service.locations)
            .filter(|locations| {
                locations.location.is_some() || locations.response_location.is_some()
            })
    }

    fn logout_services_for(
        &self,
        binding: crate::constants::Binding,
    ) -> impl Iterator<Item = &LogoutService> {
        self.logout_services
            .iter()
            .filter(move |service| service.binding == binding)
    }

    pub(crate) fn single_logout_destinations(
        &self,
        binding: crate::constants::Binding,
        direction: super::EndpointDirection,
    ) -> Vec<LogoutDestination> {
        let mut seen = std::collections::HashSet::new();
        self.logout_services_for(binding)
            .filter_map(|service| {
                let location = match direction {
                    super::EndpointDirection::Request => service.locations.location.as_ref(),
                    super::EndpointDirection::Response => {
                        service.locations.effective_response_location()
                    }
                }?;
                seen.insert(location).then(|| LogoutDestination {
                    role: service.role,
                    location: location.clone(),
                    asynchronous: service.asynchronous,
                })
            })
            .collect()
    }
}
