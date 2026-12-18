use quick_xml::events::{BytesStart, Event};
use quick_xml::name::{Namespace, NamespaceResolver, ResolveResult};
use quick_xml::{Reader, XmlVersion};

use crate::constants::namespace;
use crate::error::{xml_err, SamlError};
use crate::model::Status;
use crate::xml::dom::{push_normalized_namespaces, reader_err, QualifiedElement, XmlLimits};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Position {
    Root,
    Status,
    TopLevelCode,
    Other,
}

#[derive(Default)]
struct Shape {
    root: String,
    statuses: usize,
    top_level_codes: usize,
    top_level: Option<String>,
    subordinate_codes: usize,
    subordinate: Option<String>,
}

pub(crate) fn read_status(xml: &str, limits: XmlLimits) -> Result<Status, SamlError> {
    limits.check_input_bytes(xml.len())?;
    let mut reader = Reader::from_str(xml);
    let mut resolver = NamespaceResolver::default();
    resolver.set_max_namespace_bindings(limits.max_attributes_per_element);
    let mut open = Vec::new();
    let mut shape = Shape::default();
    loop {
        match reader.read_event().map_err(reader_err)? {
            Event::Start(element) => {
                push_normalized_namespaces(&mut resolver, &element)?;
                let position = shape.observe(&resolver, &element, open.last().copied())?;
                open.push(position);
            }
            Event::Empty(element) => {
                push_normalized_namespaces(&mut resolver, &element)?;
                shape.observe(&resolver, &element, open.last().copied())?;
                resolver.pop();
            }
            Event::End(_) => {
                resolver.pop();
                open.pop();
            }
            Event::DocType(_) => return Err(SamlError::xml("DOCTYPE is not allowed")),
            Event::Eof => break,
            Event::Text(_)
            | Event::CData(_)
            | Event::Comment(_)
            | Event::Decl(_)
            | Event::PI(_)
            | Event::GeneralRef(_) => {}
        }
    }
    shape.status()
}

pub(crate) fn status_from_root(root: &QualifiedElement) -> Result<Status, SamlError> {
    let mut shape = Shape::default();
    shape.read_element(root, None)?;
    shape.status()
}

impl Shape {
    fn status(self) -> Result<Status, SamlError> {
        let top_level = self.top_level.ok_or(SamlError::StatusMissing)?;
        Status::received(&top_level, self.subordinate.as_deref())
    }

    fn read_element(
        &mut self,
        element: &QualifiedElement,
        parent: Option<Position>,
    ) -> Result<(), SamlError> {
        let position = self.record(
            parent,
            &element.local_name,
            &*element.namespace == namespace::PROTOCOL,
            || Ok(element.attr("Value").map(str::to_owned)),
        )?;
        if position != Position::Other {
            for child in &element.children {
                self.read_element(child, Some(position))?;
            }
        }
        Ok(())
    }

    fn observe(
        &mut self,
        resolver: &NamespaceResolver,
        element: &BytesStart<'_>,
        parent: Option<Position>,
    ) -> Result<Position, SamlError> {
        let (resolved, local_name) = resolver.resolve_element(element.name());
        self.record(
            parent,
            local_name.as_ref(),
            matches!(
                resolved,
                ResolveResult::Bound(Namespace(namespace::PROTOCOL))
            ),
            || value(element),
        )
    }

    fn record(
        &mut self,
        parent: Option<Position>,
        local_name: &str,
        protocol: bool,
        value: impl FnOnce() -> Result<Option<String>, SamlError>,
    ) -> Result<Position, SamlError> {
        let Some(parent) = parent else {
            self.root = local_name.to_owned();
            return Ok(Position::Root);
        };
        let is_protocol = |name: &str| protocol && local_name == name;
        match parent {
            Position::Root if is_protocol("Status") => {
                self.statuses = self.statuses.saturating_add(1);
                at_most_one(self.statuses, &self.root, "Status")?;
                Ok(Position::Status)
            }
            Position::Status if is_protocol("StatusCode") => {
                self.top_level_codes = self.top_level_codes.saturating_add(1);
                at_most_one(self.top_level_codes, "Status", "StatusCode")?;
                self.top_level = value()?;
                Ok(Position::TopLevelCode)
            }
            Position::TopLevelCode if is_protocol("StatusCode") => {
                self.subordinate_codes = self.subordinate_codes.saturating_add(1);
                at_most_one(self.subordinate_codes, "StatusCode", "StatusCode")?;
                self.subordinate = Some(value()?.ok_or_else(|| {
                    SamlError::ProtocolProfile(
                        "subordinate StatusCode is missing required attribute Value".into(),
                    )
                })?);
                Ok(Position::Other)
            }
            Position::Root | Position::Status | Position::TopLevelCode | Position::Other => {
                Ok(Position::Other)
            }
        }
    }
}

fn at_most_one(count: usize, parent: &str, child: &str) -> Result<(), SamlError> {
    if count > 1 {
        return Err(SamlError::ProtocolProfile(format!(
            "{parent} allows at most one {child}"
        )));
    }
    Ok(())
}

fn value(element: &BytesStart<'_>) -> Result<Option<String>, SamlError> {
    for attribute in element.attributes() {
        let attribute = attribute.map_err(xml_err)?;
        if attribute.key.prefix().is_none() && attribute.key.local_name().as_ref() == "Value" {
            let value = attribute
                .normalized_value(XmlVersion::Implicit1_0)
                .map_err(xml_err)?;
            return Ok(Some(value.into_owned()));
        }
    }
    Ok(None)
}
