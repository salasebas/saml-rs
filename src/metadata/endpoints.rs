use crate::constants::namespace;
use crate::error::SamlError;
use crate::util::{camel_case, Value};
use crate::xml::any_uri::collapse_whitespace;
use crate::xml::protocol_element::SamlElement;
use crate::xml::{is_xs_integer, xs_boolean};

pub(super) fn role_endpoints(role: &SamlElement, name: &str, attributes: &[&str]) -> Value {
    Value::Array(endpoint_values(role, name, attributes).collect())
}

pub(super) fn roles_endpoints(roles: &[SamlElement], name: &str, attributes: &[&str]) -> Value {
    Value::Array(
        roles
            .iter()
            .flat_map(|role| endpoint_values(role, name, attributes))
            .collect(),
    )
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

fn endpoint_values<'a>(
    role: &'a SamlElement,
    name: &'a str,
    attributes: &'a [&str],
) -> impl Iterator<Item = Value> + 'a {
    endpoint_elements(role, name).map(move |endpoint| endpoint_value(endpoint, attributes))
}

fn endpoint_value(endpoint: &SamlElement, attributes: &[&str]) -> Value {
    Value::Object(
        attributes
            .iter()
            .filter_map(|attribute| {
                let value = endpoint.attr(attribute)?;
                Some((
                    camel_case(attribute),
                    Value::Str(collapse_whitespace(value)),
                ))
            })
            .collect(),
    )
}

#[derive(Debug, Clone)]
pub(super) struct LogoutService {
    role: usize,
    binding: crate::constants::Binding,
    location: Option<String>,
    response_location: Option<String>,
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

pub(super) fn logout_services(roles: &[SamlElement]) -> Vec<LogoutService> {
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
                    location: location("Location"),
                    response_location: location("ResponseLocation"),
                    asynchronous: endpoint
                        .attr_ns(crate::logout::ASYNC_SLO_NAMESPACE, "supportsAsynchronous")
                        .map(|value| xs_boolean(Some(value)).ok_or(())),
                })
            })
        })
        .collect()
}

impl super::Metadata {
    pub(crate) fn single_logout_services(
        &self,
        binding: crate::constants::Binding,
        direction: super::EndpointDirection,
    ) -> Vec<LogoutDestination> {
        let mut seen = std::collections::HashSet::new();
        self.logout_services
            .iter()
            .filter(|service| service.binding == binding)
            .filter_map(|service| {
                let location = match direction {
                    super::EndpointDirection::Request => service.location.as_ref(),
                    super::EndpointDirection::Response => service
                        .response_location
                        .as_ref()
                        .or(service.location.as_ref()),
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
