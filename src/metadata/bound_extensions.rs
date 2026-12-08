use crate::constants::namespace;
use crate::error::SamlError;
use crate::xml::dom::{Node, XmlLimits};
use crate::xml::protocol_element::{parse_saml_with_limits, SamlElement};

use super::{entity_attributes, registration_info};

/// The `mdattr:EntityAttributes` elements and the first
/// `mdrpi:RegistrationInfo` element of each `Extensions` of an entity's
/// `EntityDescriptor` and of every enclosing `EntitiesDescriptor`, outermost
/// group first and the entity last.
pub(super) fn read(
    xml: &str,
    roots: &[Node],
    entity: Option<&Node>,
    limits: XmlLimits,
) -> Result<Vec<SamlElement>, SamlError> {
    let (Some(entity), [root]) = (entity, roots) else {
        return Ok(Vec::new());
    };
    if !has_extensions_on_path(root, entity) {
        return Ok(Vec::new());
    }
    let document = parse_saml_with_limits(xml, limits)?;
    let path = super::role::namespaced_path(&document, entity)?;
    Ok(from_path(&path))
}

pub(super) fn from_path(path: &[&SamlElement]) -> Vec<SamlElement> {
    path.iter()
        .filter(|element| {
            element.is(namespace::METADATA, "EntitiesDescriptor")
                || element.is(namespace::METADATA, "EntityDescriptor")
        })
        .flat_map(|element| &element.children)
        .filter(|child| child.is(namespace::METADATA, "Extensions"))
        .flat_map(|extensions| {
            let entity_attributes = extensions
                .children
                .iter()
                .filter(|extension| extension.is(entity_attributes::NAMESPACE, "EntityAttributes"));
            let registration_info = extensions
                .children
                .iter()
                .find(|extension| extension.is(registration_info::NAMESPACE, "RegistrationInfo"));
            entity_attributes.chain(registration_info)
        })
        .cloned()
        .collect()
}

fn has_extensions_on_path(root: &Node, entity: &Node) -> bool {
    let mut node = root;
    loop {
        if node.child_named("Extensions").is_some() {
            return true;
        }
        match node
            .children
            .iter()
            .find(|child| child.start <= entity.start && entity.end <= child.end)
        {
            Some(child) => node = child,
            None => return false,
        }
    }
}
