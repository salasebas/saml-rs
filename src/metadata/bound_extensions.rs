use crate::constants::namespace;
use crate::xml::protocol_element::SamlElement;

use super::{entity_attributes, registration_info};

/// The `mdattr:EntityAttributes` elements and the first
/// `mdrpi:RegistrationInfo` element of each `Extensions` of an entity's
/// `EntityDescriptor` and of every enclosing `EntitiesDescriptor`, outermost
/// group first and the entity last.
pub(super) fn from_path(
    groups: &[&SamlElement],
    entity: &SamlElement,
    extensions: &super::members::GroupExtensions,
) -> Vec<SamlElement> {
    if !entity.is(namespace::METADATA, "EntityDescriptor") {
        return Vec::new();
    }
    groups
        .iter()
        .flat_map(|group| extensions.for_group(group))
        .chain(
            entity
                .children
                .iter()
                .filter(|child| child.is(namespace::METADATA, "Extensions")),
        )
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
