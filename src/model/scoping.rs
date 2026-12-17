use crate::config::{validate_entity_id_syntax, EntityId};
use crate::constants::namespace::PROTOCOL;
use crate::error::SamlError;
use crate::xml::any_uri::{collapse_whitespace, is_absolute_uri_reference};
use crate::xml::dom::is_xml_whitespace_char;
use crate::xml::protocol_element::{at_most_one_child, parse_saml_with_limits, SamlElement};
use crate::xml::write::{Prefixes, XmlWriter};
use crate::XmlLimits;

/// Authentication request scope (SAML Core §§3.4.1.2–3.4.1.3).
///
/// This carries data only. Before forwarding, authenticate the request,
/// select a trusted peer independently and enforce Core §3.4.1.5.1.
/// Never proxy at zero. Reduce a positive count by at least one.
/// Set a local limit if absent. Keep all providers in order and append
/// any additions. Preserve the requester chain and append the current issuer.
/// Carry equivalent or stricter constraints, except for NameIDPolicy.
/// Stop if you cannot enforce them. The crate does not implement a proxy.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Scoping {
    /// Remaining proxy hops. Omission imposes no limit from this request.
    pub proxy_count: Option<u32>,
    /// Advisory providers in preference order. An empty vector omits IDPList.
    pub idp_list: Vec<IdpEntry>,
    /// URI of the complete list. Requires at least one entry. Never fetched.
    /// Publish XML rooted at `IDPList` without another `GetComplete`.
    pub get_complete: Option<String>,
    /// Requesters in wire order. These claims grant no authority.
    pub requester_ids: Vec<EntityId>,
}

/// One advisory provider in an authentication request.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct IdpEntry {
    /// ProviderID of the suggested identity provider.
    pub provider_id: EntityId,
    /// Display name supplied by the requester.
    pub name: Option<String>,
    /// Untrusted endpoint hint. Use trusted metadata for routing.
    pub loc: Option<String>,
}

impl IdpEntry {
    /// Suggest a provider without a display name or location.
    pub fn new(provider_id: EntityId) -> Self {
        Self {
            provider_id,
            name: None,
            loc: None,
        }
    }
}

impl Scoping {
    pub(crate) fn validate(&self) -> Result<(), SamlError> {
        if self.get_complete.is_some() && self.idp_list.is_empty() {
            return Err(SamlError::Invalid(
                "GetComplete requires an IDPEntry".into(),
            ));
        }
        for id in &self.requester_ids {
            validate_entity_id_syntax(id.as_str())?;
        }
        for entry in &self.idp_list {
            validate_entity_id_syntax(entry.provider_id.as_str())?;
            if entry.name.as_ref().is_some_and(|s| {
                !s.chars().all(crate::xml::is_xml_char) || s.chars().all(is_xml_whitespace_char)
            }) {
                return Err(SamlError::Invalid(
                    "IDPEntry Name must be valid XML text with a non-whitespace character".into(),
                ));
            }
        }
        for uri in self
            .get_complete
            .iter()
            .chain(self.idp_list.iter().filter_map(|entry| entry.loc.as_ref()))
        {
            if !is_absolute_uri_reference(uri) {
                return Err(SamlError::Invalid(
                    "GetComplete and Loc must be absolute URI references".into(),
                ));
            }
        }
        Ok(())
    }

    pub(crate) fn write(&self, writer: &mut XmlWriter, prefixes: Prefixes<'_>) {
        let count = self.proxy_count.map(|value| value.to_string());
        let attrs = count.as_deref().map(|value| ("ProxyCount", value));
        writer.start(&prefixes.protocol("Scoping"), attrs.as_slice());
        if !self.idp_list.is_empty() {
            writer.start(&prefixes.protocol("IDPList"), &[]);
            for entry in &self.idp_list {
                let mut attrs = vec![("ProviderID", entry.provider_id.as_str())];
                if let Some(name) = &entry.name {
                    attrs.push(("Name", name));
                }
                if let Some(loc) = &entry.loc {
                    attrs.push(("Loc", loc));
                }
                writer.empty(&prefixes.protocol("IDPEntry"), &attrs);
            }
            if let Some(uri) = &self.get_complete {
                writer.text_element(&prefixes.protocol("GetComplete"), &[], uri);
            }
            writer.end(&prefixes.protocol("IDPList"));
        }
        for id in &self.requester_ids {
            writer.text_element(&prefixes.protocol("RequesterID"), &[], id.as_str());
        }
        writer.end(&prefixes.protocol("Scoping"));
    }

    pub(crate) fn read(
        flow: &crate::flow::FlowResult,
        limits: XmlLimits,
    ) -> Result<Option<Box<Self>>, SamlError> {
        if matches!(
            flow.extract.get(crate::xml::fields::authn_request::SCOPING),
            None | Some(crate::util::Value::Null)
        ) {
            return Ok(None);
        }
        let root = parse_saml_with_limits(&flow.saml_content, limits)?;
        let Some(scope) = at_most_one_child(&root, PROTOCOL, "Scoping")? else {
            return Ok(None);
        };
        if scope
            .attrs
            .iter()
            .any(|(ns, name, _)| ns.is_some() && name == "ProxyCount")
        {
            return Err(SamlError::Invalid("ProxyCount must be unqualified".into()));
        }
        let mut result = Self::default();
        if let Some(count) = scope.attr("ProxyCount") {
            result.proxy_count = Some(
                crate::xml::xs_unsigned_int(count)
                    .ok_or_else(|| SamlError::Invalid("ProxyCount must fit in u32".into()))?,
            );
        }
        check_container(scope)?;
        for child in &scope.children {
            if child.is(PROTOCOL, "IDPList")
                && result.idp_list.is_empty()
                && result.requester_ids.is_empty()
            {
                result.read_list(child)?;
            } else if child.is(PROTOCOL, "RequesterID") && child.children.is_empty() {
                result
                    .requester_ids
                    .push(EntityId::try_new(collapse_whitespace(&child.text))?);
            } else {
                return Err(SamlError::Invalid("Invalid Scoping child or order".into()));
            }
        }
        result.validate()?;
        Ok(Some(Box::new(result)))
    }

    fn read_list(&mut self, list: &SamlElement) -> Result<(), SamlError> {
        check_container(list)?;
        for child in &list.children {
            if !child.children.is_empty() || self.get_complete.is_some() {
                return Err(SamlError::Invalid("Invalid IDPList content".into()));
            }
            if child.is(PROTOCOL, "IDPEntry") {
                check_container(child)?;
                self.idp_list.push(IdpEntry {
                    provider_id: EntityId::try_new(collapse_whitespace(
                        &child.required_attr("ProviderID")?,
                    ))?,
                    name: child.attr("Name").map(str::to_owned),
                    loc: child.attr("Loc").map(collapse_whitespace),
                });
            } else if child.is(PROTOCOL, "GetComplete") {
                self.get_complete = Some(collapse_whitespace(&child.text));
            } else {
                return Err(SamlError::Invalid("Unexpected IDPList child".into()));
            }
        }
        if self.idp_list.is_empty() {
            return Err(SamlError::Invalid("IDPList requires an IDPEntry".into()));
        }
        Ok(())
    }
}

fn check_container(element: &SamlElement) -> Result<(), SamlError> {
    if !element.text.chars().all(is_xml_whitespace_char) {
        return Err(SamlError::Invalid(format!(
            "Unexpected text in {}",
            element.local_name
        )));
    }
    Ok(())
}
