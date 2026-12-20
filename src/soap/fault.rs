use quick_xml::events::Event;
use quick_xml::name::{NamespaceResolver, QName, ResolveResult};
use quick_xml::Reader;

use super::{SoapBodyElement, SoapFaultCode, SOAP_NAMESPACE};
use crate::error::SamlError;
use crate::xml::dom::{self, is_xml_whitespace_char, push_normalized_namespaces, QualifiedElement};
use crate::xml::name::is_ncname;
use crate::xml::XmlLimits;

/// The expanded name of a received SOAP 1.1 fault code.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReceivedSoapFaultCode {
    /// One of the four codes defined by SOAP 1.1.
    Standard(SoapFaultCode),
    /// Any other QName, including a dotted code such as `Client.Authentication`.
    #[non_exhaustive]
    Extension {
        /// Namespace URI, empty for an unqualified name.
        namespace: String,
        /// Local name, including any dotted suffix.
        local_name: String,
    },
}

impl SoapBodyElement {
    /// Read the code from a SOAP 1.1 `Fault` element.
    ///
    /// Returns `Ok(None)` for any other body element. For HTTP 200, pass the
    /// original envelope to the operation's `finish` or `finish_slo` method.
    /// This reader does not authenticate the peer.
    ///
    /// # Examples
    ///
    /// ```
    /// use saml_rs::{ReceivedSoapFaultCode, SoapBodyElement, SoapFault, SoapFaultCode};
    ///
    /// let response = SoapFault::new(SoapFaultCode::Server);
    /// let body = SoapBodyElement::from_envelope(response.envelope())?;
    /// assert_eq!(body.fault_code()?, Some(ReceivedSoapFaultCode::Standard(SoapFaultCode::Server)));
    /// # Ok::<(), saml_rs::SamlError>(())
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Xml`] for malformed fault fields or an invalid
    /// or unresolved QName. The reader treats `detail` contents as opaque.
    pub fn fault_code(&self) -> Result<Option<ReceivedSoapFaultCode>, SamlError> {
        read_fault_code(self.namespace(), self.local_name(), self.xml())
    }
}

pub(crate) fn read_fault_code(
    namespace: &str,
    local_name: &str,
    xml: &str,
) -> Result<Option<ReceivedSoapFaultCode>, SamlError> {
    if namespace != SOAP_NAMESPACE || local_name != "Fault" {
        return Ok(None);
    }
    let mut limits = XmlLimits::default();
    let inherited_bindings = limits.max_attributes_per_element;
    let explicit_xml_binding = 1;
    limits.max_attributes_per_element += inherited_bindings + explicit_xml_binding;
    let fault = dom::parse_qualified_document(xml, limits)?;
    let mut fields = fault.children.iter();
    let code = fields
        .next()
        .filter(|e| e.is("", "faultcode") && e.children.is_empty())
        .ok_or_else(|| SamlError::xml("expected SOAP faultcode"))?;
    fields
        .next()
        .filter(|e| e.is("", "faultstring") && e.children.is_empty())
        .ok_or_else(|| SamlError::xml("expected SOAP faultstring"))?;
    let mut rest = fields.peekable();
    rest.next_if(|e| e.is("", "faultactor") && e.children.is_empty());
    rest.next_if(|e| e.is("", "detail"));
    if rest.next().is_some() || !fault.text.chars().all(is_xml_whitespace_char) {
        return Err(SamlError::xml("unexpected SOAP Fault content"));
    }
    resolve_code(xml, &fault, code).map(Some)
}

fn resolve_code(
    xml: &str,
    fault: &QualifiedElement,
    code: &QualifiedElement,
) -> Result<ReceivedSoapFaultCode, SamlError> {
    let value = code.text.trim_matches(is_xml_whitespace_char);
    let qname = QName(value);
    let (local, prefix) = qname.decompose();
    if !is_ncname(local.into_inner())
        || prefix.is_some_and(|p| p.into_inner() == "xmlns" || !is_ncname(p.into_inner()))
    {
        return Err(SamlError::xml("invalid SOAP faultcode QName"));
    }
    let mut resolver = NamespaceResolver::default();
    for element in [fault, code] {
        let mut reader = Reader::from_str(&xml[element.start..element.end]);
        let Event::Start(start) = reader.read_event().map_err(dom::reader_err)? else {
            return Err(SamlError::xml("expected SOAP fault field start tag"));
        };
        push_normalized_namespaces(&mut resolver, &start)?;
    }
    let (binding, name) = resolver.resolve_element(qname);
    let namespace = match binding {
        ResolveResult::Bound(uri) => uri.into_inner(),
        ResolveResult::Unbound => "",
        ResolveResult::Unknown(_) => return Err(SamlError::xml("unbound SOAP faultcode prefix")),
    };
    let local_name = name.into_inner();
    if namespace == SOAP_NAMESPACE {
        use SoapFaultCode::{Client, MustUnderstand, Server, VersionMismatch};
        if let Some(code) = [Client, Server, VersionMismatch, MustUnderstand]
            .into_iter()
            .find(|code| code.local_name() == local_name)
        {
            return Ok(ReceivedSoapFaultCode::Standard(code));
        }
    }
    Ok(ReceivedSoapFaultCode::Extension {
        namespace: namespace.to_owned(),
        local_name: local_name.to_owned(),
    })
}
