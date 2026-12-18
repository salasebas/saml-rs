use std::collections::HashSet;
use std::sync::Arc;

use crate::constants::namespace;
use crate::error::SamlError;
use crate::util::Value;
use crate::xml::protocol_element::SamlElement;
use crate::xml::{dom, XmlLimits};

use super::description_read::DescriptionElements;
use super::role::{self, SelectedDescriptors, SsoDescriptorRole};
use super::validity::LifetimeBounds;
use super::{bound_extensions, endpoints, KeyCertificates, Metadata};

const MULTIPLE_ENTITY_DESCRIPTORS: &str = "metadata has more than one EntityDescriptor";

fn entity_descriptor<'n>(
    roots: &'n [dom::Node],
    descriptor_starts: &HashSet<usize>,
) -> Result<Option<&'n dom::Node>, SamlError> {
    let root = match roots {
        [root] => root,
        [] => return Err(SamlError::xml("no document element")),
        _ => return Err(SamlError::xml("multiple document elements")),
    };
    if root.local_name != "EntitiesDescriptor" {
        return Ok(Some(root).filter(|root| root.local_name == "EntityDescriptor"));
    }
    let mut entities = Vec::new();
    collect_entity_descriptors(root, descriptor_starts, &mut entities);
    match entities.as_slice() {
        [entity] => Ok(Some(*entity)),
        [] => Err(SamlError::MissingMetadata("EntityDescriptor".into())),
        _ => Err(SamlError::xml(MULTIPLE_ENTITY_DESCRIPTORS)),
    }
}

fn collect_entity_descriptors<'a>(
    node: &'a dom::Node,
    descriptor_starts: &HashSet<usize>,
    found: &mut Vec<&'a dom::Node>,
) {
    let mut pending = vec![node];
    while let Some(node) = pending.pop() {
        if !descriptor_starts.contains(&node.start) {
            continue;
        }
        if node.local_name == "EntityDescriptor" {
            found.push(node);
        } else {
            pending.extend(node.children.iter().rev());
        }
    }
}

pub(crate) struct ParsedMetadata {
    xml: Arc<str>,
    descriptors: SelectedDescriptors,
    description: DescriptionElements,
    bound_extensions: Vec<SamlElement>,
}

impl ParsedMetadata {
    pub(crate) fn parse(
        xml: &str,
        role: SsoDescriptorRole,
        policy: &crate::XmlPolicy,
    ) -> Result<Self, SamlError> {
        let limits = policy.limits;
        let mut descriptor_starts = HashSet::new();
        let roots = dom::parse_roots_with_element_names(xml, limits, |start, ns, name| {
            if ns == Some(namespace::METADATA)
                && matches!(name, "EntitiesDescriptor" | "EntityDescriptor")
            {
                descriptor_starts.insert(start);
            }
        })?;
        crate::schema::validate(xml, policy.schema_validator)?;
        if roots
            .iter()
            .filter(|n| n.local_name == "EntityDescriptor")
            .count()
            > 1
        {
            return Err(SamlError::xml(MULTIPLE_ENTITY_DESCRIPTORS));
        }

        let entity = entity_descriptor(&roots, &descriptor_starts)?;
        let descriptors = role.descriptors(xml, entity, limits)?;
        Ok(Self {
            xml: Arc::from(xml),
            descriptors,
            description: DescriptionElements::read(xml, entity, limits)?,
            bound_extensions: bound_extensions::read(xml, &roots, entity, limits)?,
        })
    }

    pub(super) fn from_aggregate_entity(
        xml: &Arc<str>,
        path: &[&SamlElement],
        role: SsoDescriptorRole,
        limits: XmlLimits,
    ) -> Result<Self, SamlError> {
        let member = path.last().ok_or_else(role::missing_entity)?;
        let entity_xml = &xml[member.start..member.end];
        let entity = dom::parse_fragment_with_limits(entity_xml, limits)?.root;
        let descriptors =
            role.typed_descriptors(&entity, member, LifetimeBounds::from_path(path))?;
        Ok(Self {
            xml: Arc::clone(xml),
            descriptors,
            description: DescriptionElements::from_entity(member),
            bound_extensions: bound_extensions::from_path(path),
        })
    }

    pub(crate) fn entity_id(&self) -> Result<&str, SamlError> {
        self.descriptors
            .entity_id
            .as_deref()
            .ok_or_else(|| SamlError::MissingMetadata("entityID".into()))
    }

    pub(super) fn into_metadata(self) -> Result<(Metadata, Vec<SamlElement>), SamlError> {
        let descriptors = self.descriptors;
        let key_certificates = KeyCertificates::from_descriptors(&descriptors.namespaced)?;
        let mut meta = Value::Object(Vec::new());
        meta.insert(
            "nameIDFormat",
            Value::Array(
                descriptors
                    .namespaced
                    .iter()
                    .flat_map(|descriptor| &descriptor.children)
                    .filter(|child| child.is(namespace::METADATA, "NameIDFormat"))
                    .map(|format| Value::Str(format.text.to_string()))
                    .collect(),
            ),
        );
        let role_services = |name| {
            descriptors
                .namespaced
                .iter()
                .map(|role| {
                    endpoints::role_endpoints(
                        role,
                        name,
                        &["Binding", "Location", "ResponseLocation"],
                    )
                })
                .collect()
        };
        let metadata = Metadata {
            algorithm_support: descriptors.algorithm_support,
            xml: self.xml,
            meta,
            entity_id: descriptors.entity_id,
            key_certificates,
            logout_services: endpoints::logout_services(&descriptors.namespaced),
            manage_name_id_service_roles: role_services("ManageNameIDService"),
            lifetime_bounds: descriptors.lifetime_bounds,
            signing_flags: descriptors.signing_flags,
            scope_elements: descriptors.scope_elements,
            description: self.description,
            bound_extensions: self.bound_extensions,
        };
        Ok((metadata, descriptors.namespaced))
    }
}
