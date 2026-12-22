use std::sync::Arc;

use crate::constants::namespace;
use crate::error::SamlError;
use crate::xml::any_uri::collapse_whitespace_cow;
use crate::xml::dom;
use crate::xml::fragment::{FragmentIndex, FragmentRoot};
use crate::xml::protocol_element::{parse_saml, SamlElement};

use super::description_read::DescriptionElements;
use super::members::{self, GroupExtensions};
use super::role::{SelectedDescriptors, SsoDescriptorRole};
use super::{bound_extensions, endpoints, KeyCertificates, Metadata};

const MULTIPLE_ENTITY_DESCRIPTORS: &str = "metadata has more than one EntityDescriptor";

pub(crate) struct MetadataDocument<'xml> {
    pub(crate) xml: &'xml str,
    pub(crate) root: SamlElement,
    member_start: Option<usize>,
    extensions: GroupExtensions,
}

impl<'xml> MetadataDocument<'xml> {
    pub(crate) fn parse(xml: &'xml str, policy: &crate::XmlPolicy) -> Result<Self, SamlError> {
        let roots = dom::parse_qualified_roots(xml, policy.limits)?;
        crate::schema::validate(xml, policy.schema_validator)?;
        if roots
            .elements
            .iter()
            .filter(|n| n.local_name == "EntityDescriptor")
            .nth(1)
            .is_some()
        {
            return Err(SamlError::xml(MULTIPLE_ENTITY_DESCRIPTORS));
        }
        let mut extensions = GroupExtensions::default();
        let member_start = match roots.elements.as_slice() {
            [root] if root.local_name == "EntitiesDescriptor" => {
                Some(single_member(root, &mut extensions)?)
            }
            _ => None,
        };
        let root = roots.single()?;
        Ok(Self {
            xml,
            root,
            member_start,
            extensions,
        })
    }

    pub(crate) fn from_mdq(xml: &'xml str) -> Result<Self, SamlError> {
        let root = parse_saml(xml)?;
        if !root.is(namespace::METADATA, "EntityDescriptor") {
            return Err(SamlError::Invalid(
                "MDQ requires an EntityDescriptor root".into(),
            ));
        }
        Ok(Self {
            xml,
            root,
            member_start: None,
            extensions: GroupExtensions::default(),
        })
    }

    pub(crate) fn select(&self, role: SsoDescriptorRole) -> Result<ParsedMetadata<'_>, SamlError> {
        let path;
        let selected = if let Some(start) = self.member_start {
            path = members::path(&self.root, start)?;
            path.as_slice()
        } else {
            &[&self.root]
        };
        ParsedMetadata::from_path(
            MetadataSource::Individual(self.xml),
            selected,
            role,
            &self.extensions,
        )
    }
}

fn single_member(root: &SamlElement, extensions: &mut GroupExtensions) -> Result<usize, SamlError> {
    if !root.is(namespace::METADATA, "EntitiesDescriptor") {
        return Err(SamlError::MissingMetadata("EntityDescriptor".into()));
    }
    let mut members = extensions.index_while_iterating(root);
    let start = members
        .next()
        .ok_or_else(|| SamlError::MissingMetadata("EntityDescriptor".into()))?
        .start;
    if members.next().is_some() {
        return Err(SamlError::xml(MULTIPLE_ENTITY_DESCRIPTORS));
    }
    Ok(start)
}

pub(crate) enum MetadataSource<'a> {
    Individual(&'a str),
    Aggregate(&'a Arc<str>),
}

#[derive(Debug, Clone)]
pub(super) struct MetadataXml {
    pub(super) document: Arc<str>,
    pub(super) index: Option<Arc<FragmentIndex>>,
}

fn fragment_index(
    groups: &[&SamlElement],
    entity: &SamlElement,
    extensions: &GroupExtensions,
) -> FragmentIndex {
    let mut roots = vec![FragmentRoot {
        span: entity.start..entity.end,
        depth: groups.len(),
    }];
    for (i, group) in groups.iter().enumerate() {
        roots.extend(extensions.for_group(group).map(|extension| FragmentRoot {
            span: extension.start..extension.end,
            depth: i + 1,
        }));
    }
    roots.sort_unstable_by_key(|root| root.span.start);
    FragmentIndex {
        ancestors: groups.iter().map(|group| group.start).collect(),
        roots,
    }
}

pub(crate) struct ParsedMetadata<'a> {
    xml: MetadataSource<'a>,
    index: Option<Arc<FragmentIndex>>,
    descriptors: SelectedDescriptors<'a>,
    description: DescriptionElements,
    bound_extensions: Vec<SamlElement>,
}

impl<'a> ParsedMetadata<'a> {
    pub(crate) fn from_path(
        xml: MetadataSource<'a>,
        path: &[&'a SamlElement],
        role: SsoDescriptorRole,
        extensions: &GroupExtensions,
    ) -> Result<Self, SamlError> {
        let (&entity, groups) = path
            .split_last()
            .ok_or_else(|| SamlError::xml("EntityDescriptor is not in the document"))?;
        let descriptors = role.descriptors(entity, path)?;
        Ok(Self {
            index: matches!(xml, MetadataSource::Aggregate(_))
                .then(|| Arc::new(fragment_index(groups, entity, extensions))),
            xml,
            descriptors,
            description: DescriptionElements::from_entity(entity),
            bound_extensions: bound_extensions::from_path(groups, entity, extensions),
        })
    }

    pub(crate) fn entity_id(&self) -> Result<&str, SamlError> {
        self.descriptors
            .entity_id
            .as_deref()
            .ok_or_else(|| SamlError::MissingMetadata("entityID".into()))
    }

    pub(super) fn into_metadata(self) -> Result<(Metadata, Vec<&'a SamlElement>), SamlError> {
        let descriptors = self.descriptors;
        let key_certificates = KeyCertificates::from_descriptors(&descriptors.roles)?;
        let name_id_formats = descriptors
            .roles
            .iter()
            .flat_map(|descriptor| &descriptor.children)
            .filter(|child| child.is(namespace::METADATA, "NameIDFormat"))
            .map(|format| crate::NameIdFormat::from_uri(&collapse_whitespace_cow(&format.text)))
            .collect();
        let metadata = Metadata {
            algorithm_support: descriptors.algorithm_support,
            xml: MetadataXml {
                document: match self.xml {
                    MetadataSource::Individual(xml) => Arc::from(xml),
                    MetadataSource::Aggregate(xml) => Arc::clone(xml),
                },
                index: self.index,
            },
            name_id_formats,
            entity_id: descriptors.entity_id,
            key_certificates,
            logout_services: endpoints::logout_services(&descriptors.roles),
            manage_name_id_service_roles: descriptors
                .roles
                .iter()
                .map(|role| endpoints::role_endpoints(role, "ManageNameIDService"))
                .collect(),
            lifetime_bounds: descriptors.lifetime_bounds,
            signing_flags: descriptors.signing_flags,
            scope_elements: descriptors.scope_elements,
            description: self.description,
            bound_extensions: self.bound_extensions,
        };
        Ok((metadata, descriptors.roles))
    }
}
