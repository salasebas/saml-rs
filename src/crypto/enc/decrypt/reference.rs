use super::{namespace, NodeId, XmlDocument, ENC};

fn referenced_id<'a>(doc: &'a XmlDocument<'_>, wrapper: NodeId) -> Option<&'a str> {
    let data = doc.first_child_element_by_name_ns(wrapper, ENC, "EncryptedData")?;
    let [info] = doc.child_elements_by_name_ns(data, namespace::DSIG, "KeyInfo")[..] else {
        return None;
    };
    let mut children = doc
        .children_iter(info)
        .filter(|&id| doc.element(id).is_some());
    let id = retrieval_id(doc, children.next()?)?;
    children
        .all(|method| retrieval_id(doc, method) == Some(id))
        .then_some(id)
}

fn retrieval_id<'a>(doc: &'a XmlDocument<'_>, method: NodeId) -> Option<&'a str> {
    let element = doc.element(method)?;
    if !element.matches_name_ns(namespace::DSIG, "RetrievalMethod")
        || doc
            .children_iter(method)
            .any(|id| doc.element(id).is_some())
        || element
            .attributes
            .iter()
            .any(|a| a.name.namespace_uri.is_some())
        || element.get_attribute("Type")? != "http://www.w3.org/2001/04/xmlenc#EncryptedKey"
    {
        return None;
    }
    element
        .get_attribute("URI")?
        .strip_prefix('#')
        .filter(|id| crate::xml::name::is_ncname(id))
}

fn unique_key(doc: &XmlDocument<'_>, id: &str) -> Option<NodeId> {
    let mut key = None;
    for node in doc.descendants(doc.root()) {
        let Some(element) = doc.element(node) else {
            continue;
        };
        for attribute in &element.attributes {
            if !matches!(
                attribute.name.local_name.as_ref(),
                "Id" | "ID" | "id" | "AssertionID"
            ) || attribute.value != id
            {
                continue;
            }
            if key.is_some()
                || !attribute.name.matches(None, "Id")
                || element
                    .attributes
                    .iter()
                    .filter(|a| a.name.local_name == "Id")
                    .count()
                    != 1
                || !element.matches_name_ns(ENC, "EncryptedKey")
            {
                return None;
            }
            key = Some(node);
        }
    }
    key
}

pub(super) fn shared_key(
    doc: &XmlDocument<'_>,
    wrapper: NodeId,
    coverage: NodeId,
) -> Option<NodeId> {
    let key = unique_key(doc, referenced_id(doc, wrapper)?)?;
    let mut ancestor = doc.parent(key)?;
    loop {
        if ancestor == wrapper
            || doc
                .element(ancestor)?
                .matches_name_ns(namespace::DSIG, "Signature")
        {
            return None;
        }
        if ancestor == coverage {
            return Some(key);
        }
        ancestor = doc.parent(ancestor)?;
    }
}
