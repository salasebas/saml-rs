use std::collections::HashMap;

use crate::constants::namespace;
use crate::error::SamlError;
use crate::xml::protocol_element::SamlElement;

pub(crate) fn path(mut node: &SamlElement, start: usize) -> Result<Vec<&SamlElement>, SamlError> {
    let mut path = Vec::new();
    loop {
        path.push(node);
        if node.start == start {
            return Ok(path);
        }
        let index = node.children.partition_point(|child| child.end <= start);
        node = node
            .children
            .get(index)
            .filter(|child| child.start <= start)
            .ok_or_else(|| SamlError::xml("EntityDescriptor is not in the document"))?;
    }
}

#[derive(Debug, Default)]
pub(crate) struct GroupExtensions(HashMap<usize, Vec<usize>>);

impl GroupExtensions {
    pub(crate) fn index_while_iterating<'a>(
        &'a mut self,
        root: &'a SamlElement,
    ) -> impl Iterator<Item = &'a SamlElement> {
        walk(root, |group, index| {
            self.0.entry(group).or_default().push(index)
        })
    }

    pub(super) fn for_group<'a>(
        &'a self,
        group: &'a SamlElement,
    ) -> impl Iterator<Item = &'a SamlElement> {
        self.0
            .get(&group.start)
            .into_iter()
            .flatten()
            .map(|&i| &group.children[i])
    }
}

struct Group<'a> {
    element: &'a SamlElement,
    next: usize,
}

pub(crate) fn entities(root: &SamlElement) -> impl Iterator<Item = &SamlElement> {
    walk(root, |_, _| {})
}

fn walk<'a>(
    root: &'a SamlElement,
    mut on_extensions: impl FnMut(usize, usize) + 'a,
) -> impl Iterator<Item = &'a SamlElement> {
    let mut groups = vec![Group {
        element: root,
        next: 0,
    }];
    std::iter::from_fn(move || loop {
        let group = groups.last_mut()?;
        let index = group.next;
        let Some(child) = group.element.children.get(index) else {
            groups.pop();
            continue;
        };
        group.next += 1;
        if *child.namespace != *namespace::METADATA {
            continue;
        }
        match child.local_name.as_str() {
            "EntityDescriptor" => return Some(child),
            "EntitiesDescriptor" => groups.push(Group {
                element: child,
                next: 0,
            }),
            "Extensions" => on_extensions(group.element.start, index),
            _ => {}
        }
    })
}
