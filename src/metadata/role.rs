use crate::constants::namespace;
use crate::error::SamlError;
use crate::xml::any_uri::collapse_whitespace;
use crate::xml::protocol_element::SamlElement;
use crate::xml::xs_boolean;

use super::validity::LifetimeBounds;

#[derive(Clone, Copy)]
pub(crate) enum SsoDescriptorRole {
    Any,
    ServiceProvider,
    IdentityProvider,
}

pub(super) struct SelectedDescriptors<'a> {
    pub(super) algorithm_support: Result<super::AlgorithmSupport, &'static str>,
    pub(super) roles: Vec<&'a SamlElement>,
    pub(super) entity_id: Option<String>,
    pub(super) lifetime_bounds: LifetimeBounds,
    pub(super) signing_flags: SigningFlags,
    pub(super) scope_elements: Vec<SamlElement>,
}

#[derive(Debug, Clone, Default)]
pub(super) struct SigningFlags {
    pub(super) authn_requests_signed: bool,
    pub(super) want_assertions_signed: bool,
    pub(super) want_authn_requests_signed: Option<bool>,
}

impl SsoDescriptorRole {
    pub(crate) fn matches_any(self, entity: &SamlElement) -> bool {
        entity.children.iter().any(|child| self.matches(child))
    }

    fn matches(self, descriptor: &SamlElement) -> bool {
        let name = match self {
            Self::IdentityProvider => "IDPSSODescriptor",
            Self::ServiceProvider => "SPSSODescriptor",
            Self::Any => return descriptor.local_name.contains("SSODescriptor"),
        };
        descriptor.is(namespace::METADATA, name) && lists_saml2(descriptor)
    }

    pub(super) fn descriptors<'a>(
        self,
        element: &'a SamlElement,
        path: &[&'a SamlElement],
    ) -> Result<SelectedDescriptors<'a>, SamlError> {
        let entity = (element.local_name == "EntityDescriptor").then_some(element);
        let (local_name, indexed_endpoint) = match self {
            Self::Any => {
                return Ok(entity.map_or_else(Self::no_descriptors, Self::untyped_descriptors))
            }
            Self::ServiceProvider => ("SPSSODescriptor", "AssertionConsumerService"),
            Self::IdentityProvider => ("IDPSSODescriptor", "ArtifactResolutionService"),
        };
        let entity = entity.ok_or_else(|| SamlError::MissingMetadata(local_name.into()))?;
        let mut lifetime_bounds = LifetimeBounds::from_path(path);
        let is_metadata_entity = entity.is(namespace::METADATA, "EntityDescriptor");
        let entity_id = if is_metadata_entity {
            entity.attr("entityID").map(collapse_whitespace)
        } else {
            None
        };
        let mut scope_elements = Vec::new();
        if matches!(self, Self::IdentityProvider) && is_metadata_entity {
            scope_elements.extend(super::scope::scope_elements(entity).cloned());
        }
        let mut roles = Vec::new();
        let mut signing_flags = SigningFlags::default();
        for descriptor in &entity.children {
            if self.matches(descriptor) {
                match self {
                    Self::ServiceProvider => {
                        signing_flags.authn_requests_signed |=
                            signing_flag(descriptor, "AuthnRequestsSigned")?.unwrap_or_default();
                        signing_flags.want_assertions_signed |=
                            signing_flag(descriptor, "WantAssertionsSigned")?.unwrap_or_default();
                    }
                    Self::IdentityProvider => {
                        let want_authn_requests_signed =
                            signing_flag(descriptor, "WantAuthnRequestsSigned")?;
                        signing_flags.want_authn_requests_signed = signing_flags
                            .want_authn_requests_signed
                            .or(want_authn_requests_signed);
                        scope_elements.extend(super::scope::scope_elements(descriptor).cloned());
                    }
                    Self::Any => {}
                }
                roles.push(descriptor);
                lifetime_bounds.push(descriptor);
            }
        }
        if roles.is_empty() {
            return Err(SamlError::MissingMetadata(local_name.into()));
        }
        for descriptor in &roles {
            super::endpoints::check_indexed_endpoints(descriptor, indexed_endpoint)?;
        }
        Ok(SelectedDescriptors {
            algorithm_support: super::AlgorithmSupport::read(entity, roles.iter().copied()),
            roles,
            entity_id,
            lifetime_bounds,
            signing_flags,
            scope_elements,
        })
    }

    fn untyped_descriptors(entity: &SamlElement) -> SelectedDescriptors<'_> {
        let algorithm_support = super::AlgorithmSupport::read(
            entity,
            entity.children.iter().filter(|child| {
                Self::ServiceProvider.matches(child) || Self::IdentityProvider.matches(child)
            }),
        );
        let roles = entity
            .children
            .iter()
            .filter(|child| Self::Any.matches(child))
            .collect();
        SelectedDescriptors {
            algorithm_support,
            roles,
            entity_id: entity.attr("entityID").map(str::to_owned),
            lifetime_bounds: LifetimeBounds::default(),
            signing_flags: SigningFlags::default(),
            scope_elements: Vec::new(),
        }
    }

    fn no_descriptors<'a>() -> SelectedDescriptors<'a> {
        SelectedDescriptors {
            algorithm_support: Ok(super::AlgorithmSupport::default()),
            roles: Vec::new(),
            entity_id: None,
            lifetime_bounds: LifetimeBounds::default(),
            signing_flags: SigningFlags::default(),
            scope_elements: Vec::new(),
        }
    }
}

fn signing_flag(descriptor: &SamlElement, name: &str) -> Result<Option<bool>, SamlError> {
    if descriptor.attr_ns(namespace::METADATA, name).is_some() {
        return Err(SamlError::Invalid(format!(
            "{} {name} must be unqualified",
            descriptor.local_name
        )));
    }
    descriptor
        .attr(name)
        .map(|value| {
            xs_boolean(Some(value)).ok_or_else(|| {
                SamlError::Invalid(format!(
                    "{} {name} must be an xs:boolean",
                    descriptor.local_name
                ))
            })
        })
        .transpose()
}

pub(super) fn lists_saml2(descriptor: &SamlElement) -> bool {
    descriptor
        .attr("protocolSupportEnumeration")
        .is_some_and(|protocols| {
            protocols
                .split_ascii_whitespace()
                .any(|protocol| protocol == namespace::PROTOCOL)
        })
}
