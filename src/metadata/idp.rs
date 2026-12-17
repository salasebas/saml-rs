use std::sync::Arc;

use super::description_read::DescriptionElements;
use super::{as_object_list, Metadata, ParsedMetadata, SsoDescriptorRole};
use crate::constants::{namespace, Binding};
use crate::error::SamlError;
use crate::util::Value;
use crate::xml::protocol_element::SamlElement;
use crate::xml::{xs_unsigned_short, XmlLimits};

/// One `ArtifactResolutionService` endpoint read from IdP metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactResolutionServiceEndpoint {
    index: u16,
    binding: String,
    location: String,
}

impl ArtifactResolutionServiceEndpoint {
    /// Metadata `index`.
    pub fn index(&self) -> u16 {
        self.index
    }

    /// Binding URI. Artifact resolution uses the SOAP binding.
    pub fn binding(&self) -> &str {
        &self.binding
    }

    /// Endpoint location.
    pub fn location(&self) -> &str {
        &self.location
    }

    /// Whether this endpoint's binding is the SAML SOAP binding.
    pub fn is_soap(&self) -> bool {
        self.binding == Binding::Soap.urn()
    }
}

/// Parsed IdP metadata. Use [`Self::as_metadata`] for role-scoped shared fields.
#[derive(Debug, Clone)]
pub struct IdpMetadata {
    inner: Metadata,
    roles: Vec<IdpRole>,
}

/// One selected SAML 2.0 `IDPSSODescriptor`. Each accessor reads its own data.
#[derive(Clone)]
pub struct IdpRole {
    xml: Arc<str>,
    error_url: Option<String>,
    advertised_attributes: Vec<SamlElement>,
    description: DescriptionElements,
    single_sign_on_services: Value,
    name_id_mapping_services: Value,
    assertion_id_request_services: Value,
    artifact_resolution_services: Value,
}

impl std::fmt::Debug for IdpRole {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdpRole")
            .field("error_url", &self.error_url)
            .field("advertised_attributes", &self.advertised_attributes)
            .field("description", &self.description)
            .field("single_sign_on_services", &self.single_sign_on_services)
            .field(
                "assertion_id_request_services",
                &self.assertion_id_request_services,
            )
            .field("name_id_mapping_services", &self.name_id_mapping_services)
            .field(
                "artifact_resolution_services",
                &self.artifact_resolution_services,
            )
            .finish_non_exhaustive()
    }
}

impl IdpRole {
    /// This role's support URL with XML whitespace collapsed, or `None` if absent or blank.
    ///
    /// Use current metadata from a trusted source. Check the destination before
    /// displaying a link, including after optional [`RefedsErrorCode::expand`].
    pub fn error_url(&self) -> Option<&str> {
        self.error_url.as_deref()
    }

    /// Attributes this role can include in SSO assertions, in document order.
    ///
    /// Repeated declarations stay separate. An advertised attribute does not
    /// guarantee release to a user. Each call that reads structured XML values
    /// scans the source document for inherited namespaces. To read all roles
    /// in one pass, use [`IdpMetadata::advertised_attributes`].
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`IdpMetadata::advertised_attributes`] for
    /// malformed declarations on this role only.
    pub fn advertised_attributes(&self) -> Result<crate::Attributes, SamlError> {
        super::entity_attributes::read_attributes(self.advertised_attributes.iter(), &self.xml)
            .map(crate::Attributes::new)
    }

    /// Organization and contacts declared on this role, without entity details.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] for a malformed organization or contact.
    pub fn description(&self) -> Result<super::RoleDescription, SamlError> {
        self.description.role_description()
    }

    /// Untrusted display information for this role, empty if absent.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] for malformed `UIInfo`.
    pub fn ui_info(&self) -> Result<crate::UiInfo, SamlError> {
        crate::UiInfo::read(&self.description.ui)
    }

    /// Discovery suggestions for this role, empty if absent. Ask the user to confirm a match.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] for malformed `DiscoHints`.
    pub fn disco_hints(&self) -> Result<crate::DiscoHints, SamlError> {
        crate::DiscoHints::read(&self.description.ui)
    }
}

impl IdpMetadata {
    /// Selected SAML 2.0 IdP roles in document order, including roles without descriptions.
    pub fn roles(&self) -> &[IdpRole] {
        &self.roles
    }

    /// Attributes the selected SAML 2.0 IdP roles can include in SSO assertions,
    /// in document order. These declarations do not guarantee release to a user.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] for a missing `Name` and
    /// [`SamlError::ProtocolProfile`] when an `AttributeValue` has an invalid
    /// `xsi:nil` boolean or has content with `xsi:nil` set to true.
    /// Propagates errors reading structured attribute values.
    pub fn advertised_attributes(&self) -> Result<Vec<crate::Attribute>, SamlError> {
        super::entity_attributes::read_attributes(
            self.roles
                .iter()
                .flat_map(|role| &role.advertised_attributes),
            self.inner.metadata_xml(),
        )
    }

    /// Scope declarations on the entity and its selected SAML 2.0 IdP roles,
    /// entity first, then role declarations in document order.
    ///
    /// These declarations carry no scope authorization by themselves.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] for nested elements or an invalid or
    /// qualified `regexp` attribute.
    pub fn scopes(&self) -> Result<Vec<super::MetadataScope>, SamlError> {
        super::scope::read_scopes(&self.inner.scope_elements)
    }

    /// One description per selected SAML 2.0 IdP role in document order.
    /// A role without its own details has an empty description.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] for multiple organizations on one role,
    /// missing `xml:lang` or a missing or unknown `contactType`.
    pub fn role_descriptions(&self) -> Result<Vec<super::RoleDescription>, SamlError> {
        self.roles.iter().map(IdpRole::description).collect()
    }

    /// Login and discovery information per selected SAML 2.0 role in document order.
    /// Absent extensions yield empty values. Treat the results as untrusted.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] for malformed UiInfo data.
    pub fn ui_info(&self) -> Result<Vec<crate::UiInfo>, SamlError> {
        self.roles.iter().map(IdpRole::ui_info).collect()
    }

    /// Discovery suggestions per selected SAML 2.0 role in document order.
    /// Absent extensions yield empty values. Treat the results as untrusted.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] for malformed DiscoHints data.
    pub fn disco_hints(&self) -> Result<Vec<crate::DiscoHints>, SamlError> {
        self.roles.iter().map(IdpRole::disco_hints).collect()
    }

    /// Borrow shared metadata fields selected from this SAML 2.0 role.
    pub fn as_metadata(&self) -> &Metadata {
        &self.inner
    }

    /// Parse IdP metadata XML with the default XML limits and no schema
    /// validator.
    ///
    /// Keys, flags, and endpoints are read from the entity's `IDPSSODescriptor`
    /// elements in the SAML metadata namespace whose
    /// `protocolSupportEnumeration` lists `urn:oasis:names:tc:SAML:2.0:protocol`.
    /// Endpoints are the children of those descriptors in the SAML metadata
    /// namespace. A child with the same local name in another namespace is
    /// not an endpoint.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::MissingMetadata`] when the entity has no such
    /// `IDPSSODescriptor`. Returns [`SamlError::Invalid`] when a signing flag
    /// on a selected descriptor has an invalid `xs:boolean` value or uses the
    /// SAML metadata namespace, and when an `ArtifactResolutionService` of a
    /// selected descriptor has no `Binding`, no `Location` or an empty one, no
    /// `index` or one that is not an integer, or an `isDefault` that is not an
    /// `xs:boolean`. XML parsing, resource limits, and IdP-specific metadata
    /// extraction can also fail.
    /// With a crypto provider, the selected roles also have the certificate
    /// limits and errors of [`Metadata::parse`](crate::metadata::Metadata::parse).
    pub fn from_xml(xml: &str) -> Result<Self, SamlError> {
        Self::from_xml_with_policy(xml, &crate::XmlPolicy::default())
    }

    /// Parse IdP metadata XML as [`Self::from_xml`] does, with the XML limits
    /// and optional schema validator of `policy`.
    ///
    /// # Errors
    ///
    /// Returns the errors from [`Self::from_xml`] and any schema validation
    /// error from `policy`.
    pub fn from_xml_with_policy(xml: &str, policy: &crate::XmlPolicy) -> Result<Self, SamlError> {
        Self::from_parsed(ParsedMetadata::parse(
            xml,
            SsoDescriptorRole::IdentityProvider,
            policy,
        )?)
    }

    pub(crate) fn from_aggregate_entity(
        xml: &Arc<str>,
        path: &[&SamlElement],
        limits: XmlLimits,
    ) -> Result<Self, SamlError> {
        Self::from_parsed(ParsedMetadata::from_aggregate_entity(
            xml,
            path,
            SsoDescriptorRole::IdentityProvider,
            limits,
        )?)
    }

    pub(crate) fn from_parsed(parsed: ParsedMetadata) -> Result<Self, SamlError> {
        let (inner, roles) = parsed.into_metadata()?;
        let roles = roles
            .into_iter()
            .map(|mut role| IdpRole {
                xml: Arc::clone(&inner.xml),
                error_url: role
                    .attr("errorURL")
                    .map(crate::xml::any_uri::collapse_whitespace)
                    .filter(|url| !url.is_empty()),
                description: DescriptionElements::from_descriptor(&role),
                single_sign_on_services: super::endpoints::role_endpoints(
                    &role,
                    "SingleSignOnService",
                    &["Binding", "Location"],
                ),
                name_id_mapping_services: super::endpoints::role_endpoints(
                    &role,
                    "NameIDMappingService",
                    &["Binding", "Location", "ResponseLocation"],
                ),
                assertion_id_request_services: super::endpoints::role_endpoints(
                    &role,
                    "AssertionIDRequestService",
                    &["Binding", "Location", "ResponseLocation"],
                ),
                artifact_resolution_services: super::endpoints::role_endpoints(
                    &role,
                    "ArtifactResolutionService",
                    &["Binding", "Location", "index"],
                ),
                advertised_attributes: std::mem::take(&mut role.children)
                    .into_iter()
                    .filter(|child| child.is(namespace::ASSERTION, "Attribute"))
                    .collect(),
            })
            .collect();
        Ok(Self { inner, roles })
    }

    /// First nonblank `errorURL` on a selected SAML 2.0 `IDPSSODescriptor`,
    /// in document order, with `xs:anyURI` whitespace collapsed.
    /// Parsing neither authenticates metadata nor checks
    /// whether the URL is safe to display.
    pub fn error_url(&self) -> Option<&str> {
        self.roles.iter().find_map(IdpRole::error_url)
    }

    /// `WantAuthnRequestsSigned` flag.
    ///
    /// True when the first SAML 2.0 `IDPSSODescriptor` that specifies the
    /// attribute sets it to `true` or `1`. An absent attribute is false.
    pub fn want_authn_requests_signed(&self) -> bool {
        self.inner
            .signing_flags
            .want_authn_requests_signed
            .unwrap_or_default()
    }

    /// First non-empty `SingleSignOnService` `Location` for `binding`, in
    /// document order.
    ///
    /// [`ServiceProvider::start_sso`](crate::ServiceProvider::start_sso) sends
    /// the request to the first `https` location for `binding`, which can be
    /// a later one.
    pub fn single_sign_on_location(&self, binding: Binding) -> Option<String> {
        self.single_sign_on_locations(binding)
            .next()
            .map(str::to_owned)
    }

    /// All non-empty SSO locations for `binding` in document order, including repeats.
    ///
    /// This reads the published strings after XML whitespace collapse, without
    /// validating URLs or preferring HTTPS.
    pub fn single_sign_on_locations(&self, binding: Binding) -> impl Iterator<Item = &str> {
        self.roles.iter().flat_map(move |role| {
            super::published_locations(
                &role.single_sign_on_services,
                binding,
                super::EndpointDirection::Request,
            )
        })
    }

    pub(crate) fn single_sign_on_service_locations(&self, binding: Binding) -> Vec<String> {
        self.single_sign_on_services(binding)
            .map(|endpoint| endpoint.location)
            .collect()
    }

    pub(crate) fn single_sign_on_services(
        &self,
        binding: Binding,
    ) -> impl Iterator<Item = super::RoleLocation> + '_ {
        super::role_locations(
            self.roles.iter().map(|role| &role.single_sign_on_services),
            binding,
            super::EndpointDirection::Request,
        )
    }

    #[cfg(crypto)]
    pub(crate) fn assertion_id_request_service(&self) -> Result<crate::EndpointUrl, SamlError> {
        let mut services = self
            .roles
            .iter()
            .flat_map(|role| as_object_list(&role.assertion_id_request_services))
            .filter(|service| service.get_str("binding") == Some(super::endpoints::URI_BINDING));
        let service = services
            .next()
            .ok_or_else(|| SamlError::MissingMetadata("URI AssertionIDRequestService".into()))?;
        if services.next().is_some() || service.get_str("responseLocation").is_some() {
            return Err(SamlError::Invalid(
                "expected one URI AssertionIDRequestService without ResponseLocation".into(),
            ));
        }
        let location = service.get_str("location").ok_or_else(|| {
            SamlError::Invalid("AssertionIDRequestService has no Location".into())
        })?;
        let endpoint = crate::EndpointUrl::try_new(location)?;
        super::endpoints::assertion_location(&endpoint)?;
        Ok(endpoint)
    }

    pub(crate) fn name_id_mapping_service(&self) -> Result<crate::EndpointUrl, SamlError> {
        let mut services = self
            .roles
            .iter()
            .flat_map(|role| as_object_list(&role.name_id_mapping_services))
            .filter(|service| service.get_str("binding") == Some(Binding::Soap.urn()));
        let service = services
            .next()
            .ok_or_else(|| SamlError::MissingMetadata("SOAP NameIDMappingService".into()))?;
        if services.next().is_some() {
            return Err(SamlError::Invalid(
                "multiple SOAP NameIDMappingService endpoints".into(),
            ));
        }
        if service.get_str("responseLocation").is_some() {
            return Err(SamlError::Invalid(
                "NameIDMappingService forbids ResponseLocation".into(),
            ));
        }
        let location = service
            .get_str("location")
            .ok_or_else(|| SamlError::Invalid("NameIDMappingService has no Location".into()))?;
        let endpoint = crate::EndpointUrl::try_new(location)?;
        super::endpoints::mapping_location(&endpoint)?;
        Ok(endpoint)
    }

    /// `ArtifactResolutionService` endpoints of every selected
    /// `IDPSSODescriptor`, in document order.
    ///
    /// Each `index` is unique within its `IDPSSODescriptor`. An entity with
    /// several SAML 2.0 IdP roles can publish the same `index` in more than
    /// one of them. `Binding` and `Location` are returned after XML Schema
    /// whitespace collapse, also when that leaves them empty.
    /// [`ServiceProvider::resolve_artifact`](crate::ServiceProvider::resolve_artifact)
    /// refuses an artifact whose index names an endpoint without the SOAP
    /// binding or an absolute HTTP(S) location.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] when `index` is not a 16-bit integer, or
    /// when two endpoints of one `IDPSSODescriptor` share an `index`.
    pub fn artifact_resolution_services(
        &self,
    ) -> Result<Vec<ArtifactResolutionServiceEndpoint>, SamlError> {
        Ok(self
            .artifact_resolution_roles()?
            .into_iter()
            .flatten()
            .collect())
    }

    /// The `ArtifactResolutionService` at `index`, looked up in each selected
    /// `IDPSSODescriptor`.
    ///
    /// Returns `None` when no selected role publishes `index`.
    ///
    /// # Errors
    ///
    /// Returns the errors from [`Self::artifact_resolution_services`]. Also
    /// returns [`SamlError::Invalid`] when more than one selected
    /// `IDPSSODescriptor` publishes `index`.
    pub fn artifact_resolution_service(
        &self,
        index: u16,
    ) -> Result<Option<ArtifactResolutionServiceEndpoint>, SamlError> {
        Ok(indexed_service(&self.artifact_resolution_roles()?, index)?.cloned())
    }

    pub(crate) fn artifact_resolve_destination(
        &self,
        index: u16,
    ) -> Result<Option<ArtifactResolutionServiceEndpoint>, SamlError> {
        let roles = self.artifact_resolution_roles()?;
        if let Some(service) = indexed_service(&roles, index)? {
            return Ok(Some(service.clone()));
        }
        let mut candidates = roles.into_iter().filter_map(|role| {
            role.into_iter()
                .find(ArtifactResolutionServiceEndpoint::is_soap)
        });
        match (candidates.next(), candidates.next()) {
            (Some(service), None) => Ok(Some(service)),
            _ => Ok(None),
        }
    }

    fn artifact_resolution_roles(
        &self,
    ) -> Result<Vec<Vec<ArtifactResolutionServiceEndpoint>>, SamlError> {
        self.roles
            .iter()
            .map(|role| role_artifact_resolution_endpoints(&role.artifact_resolution_services))
            .collect()
    }
}

fn indexed_service(
    roles: &[Vec<ArtifactResolutionServiceEndpoint>],
    index: u16,
) -> Result<Option<&ArtifactResolutionServiceEndpoint>, SamlError> {
    let mut published = roles
        .iter()
        .flatten()
        .filter(|service| service.index == index);
    let service = published.next();
    if published.next().is_some() {
        return Err(SamlError::Invalid(format!(
            "ArtifactResolutionService index {index} is published by more than one IDPSSODescriptor"
        )));
    }
    Ok(service)
}

pub(super) fn role_artifact_resolution_endpoints(
    services: &Value,
) -> Result<Vec<ArtifactResolutionServiceEndpoint>, SamlError> {
    let mut endpoints = Vec::new();
    for value in as_object_list(services) {
        let endpoint = artifact_resolution_service_from_value(value)?;
        if endpoints
            .iter()
            .any(|existing: &ArtifactResolutionServiceEndpoint| existing.index == endpoint.index)
        {
            return Err(SamlError::Invalid(format!(
                "duplicate ArtifactResolutionService index {}",
                endpoint.index
            )));
        }
        endpoints.push(endpoint);
    }
    Ok(endpoints)
}

fn artifact_resolution_service_from_value(
    value: &Value,
) -> Result<ArtifactResolutionServiceEndpoint, SamlError> {
    let binding = required_artifact_attribute(value, "Binding")?;
    let location = required_artifact_attribute(value, "Location")?;
    let index_text = required_artifact_attribute(value, "index")?;
    let index = xs_unsigned_short(&index_text).ok_or_else(|| {
        SamlError::Invalid(format!(
            "ArtifactResolutionService index is not a 16-bit integer: {index_text}"
        ))
    })?;
    Ok(ArtifactResolutionServiceEndpoint {
        index,
        binding,
        location,
    })
}

fn required_artifact_attribute(value: &Value, name: &str) -> Result<String, SamlError> {
    value
        .get_str(&name.to_ascii_lowercase())
        .map(str::to_string)
        .ok_or_else(|| SamlError::Invalid(format!("ArtifactResolutionService is missing {name}")))
}

/// Error categories from the [REFEDS errorURL profile §2.2](https://refeds.org/specifications/errorurl-v1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RefedsErrorCode {
    /// The SP lacks attributes needed to identify or personalize for the user.
    IdentificationFailure,
    /// The authentication did not meet the SP's requirements.
    AuthenticationFailure,
    /// The IdP can help resolve an access policy failure.
    AuthorizationFailure,
    /// The user or IdP can remedy another problem.
    OtherError,
}

impl RefedsErrorCode {
    /// Replace every literal `ERRORURL_CODE` in an IdP's `errorURL`.
    ///
    /// Ordinary URLs, percent escapes and optional placeholders stay intact.
    /// This adds no user or session data. Check the resulting destination
    /// against your link policy and escape it for the output context.
    #[must_use]
    pub fn expand(self, error_url: &str) -> String {
        let code = match self {
            Self::IdentificationFailure => "IDENTIFICATION_FAILURE",
            Self::AuthenticationFailure => "AUTHENTICATION_FAILURE",
            Self::AuthorizationFailure => "AUTHORIZATION_FAILURE",
            Self::OtherError => "OTHER_ERROR",
        };
        error_url.replace("ERRORURL_CODE", code)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn metadata_with_services(roles: &[&str]) -> Result<IdpMetadata, SamlError> {
        let descriptors = roles.iter().map(|services| format!(
            r#"<IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
            <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp/login"/>
            {services}</IDPSSODescriptor>"#
        )).collect::<String>();
        IdpMetadata::from_xml(&format!(
            r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp">{descriptors}</EntityDescriptor>"#
        ))
    }

    fn mapping(roles: &[&str]) -> Result<crate::EndpointUrl, SamlError> {
        metadata_with_services(roles)?.name_id_mapping_service()
    }

    #[cfg(crypto)]
    #[test]
    fn assertion_uri_selects_one_query_free_service_across_roles() -> Result<(), SamlError> {
        let uri = r#"<AssertionIDRequestService Binding="urn:oasis:names:tc:SAML:2.0:bindings:URI" Location="https://idp/get"/>"#;
        let soap = uri.replace(":URI", ":SOAP");
        assert!(matches!(
            metadata_with_services(&[&soap])?.assertion_id_request_service(),
            Err(SamlError::MissingMetadata(_))
        ));
        assert_eq!(
            metadata_with_services(&[&soap, uri])?
                .assertion_id_request_service()?
                .as_str(),
            "https://idp/get"
        );
        assert!(matches!(
            metadata_with_services(&[uri, uri])?.assertion_id_request_service(),
            Err(SamlError::Invalid(_))
        ));
        let query = uri.replace("/get", "/get?ID=other");
        assert!(matches!(
            metadata_with_services(&[&query])?.assertion_id_request_service(),
            Err(SamlError::Invalid(_))
        ));
        Ok(())
    }

    #[test]
    fn name_id_mapping_requires_one_soap_service_across_roles(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let soap = r#"<NameIDMappingService Binding="urn:oasis:names:tc:SAML:2.0:bindings:SOAP" Location="https://idp/map"/>"#;
        let post = r#"<NameIDMappingService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp/post"/>"#;
        assert_eq!(mapping(&[post, soap])?.as_str(), "https://idp/map");
        assert!(matches!(
            mapping(&[post]),
            Err(SamlError::MissingMetadata(_))
        ));
        assert!(matches!(mapping(&[soap, soap]), Err(SamlError::Invalid(_))));
        assert!(matches!(
            mapping(&[&soap.repeat(2)]),
            Err(SamlError::Invalid(_))
        ));
        Ok(())
    }

    #[test]
    fn name_id_mapping_rejects_invalid_soap_services() {
        for attributes in [
            "",
            r#"Location="https://idp/map" ResponseLocation="""#,
            r#"Location="http://idp/map""#,
            r#"Location="https://idp/[map]""#,
            r#"Location="https://user@idp/map""#,
            r#"Location="https://idp/map#fragment""#,
        ] {
            let service = format!(
                r#"<NameIDMappingService Binding="urn:oasis:names:tc:SAML:2.0:bindings:SOAP" {attributes}/>"#
            );
            assert!(
                matches!(mapping(&[&service]), Err(SamlError::Invalid(_))),
                "{attributes}"
            );
        }
    }
}
