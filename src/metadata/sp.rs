use super::description_read::DescriptionElements;
use super::endpoints::IndexedService;
use super::{Metadata, MetadataDocument, ParsedMetadata, SsoDescriptorRole};
use crate::constants::Binding;
use crate::error::SamlError;
use crate::xml::protocol_element::SamlElement;
use crate::xml::xs_unsigned_short;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AcsMetadataEndpoint {
    pub(crate) binding: Binding,
    pub(crate) location: String,
    pub(crate) index: Option<u16>,
    pub(crate) is_default: DefaultMarking,
    pub(crate) role: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum DefaultMarking {
    Default,
    Unmarked,
    NotDefault,
}

impl DefaultMarking {
    fn from_attribute(is_default: Option<bool>) -> Self {
        match is_default {
            Some(true) => Self::Default,
            Some(false) => Self::NotDefault,
            None => Self::Unmarked,
        }
    }
}

/// Parsed SP metadata. Use [`Self::as_metadata`] for role-scoped shared fields.
#[derive(Debug, Clone)]
pub struct SpMetadata {
    inner: Metadata,
    roles: Vec<SpRole>,
}

/// One selected SAML 2.0 `SPSSODescriptor`. Each accessor reads its own data.
#[derive(Debug, Clone)]
pub struct SpRole {
    description: DescriptionElements,
    endpoints: Vec<IndexedService>,
    artifact_services: Vec<IndexedService>,
    attribute_services: Vec<SamlElement>,
}

impl SpRole {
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
}

impl SpMetadata {
    /// Selected SAML 2.0 SP roles in document order, including roles without descriptions.
    pub fn roles(&self) -> &[SpRole] {
        &self.roles
    }

    pub(crate) fn artifact_resolution_services(
        &self,
    ) -> Result<Vec<super::ArtifactResolutionServiceEndpoint>, SamlError> {
        let mut endpoints = Vec::new();
        for role in &self.roles {
            endpoints.extend(super::idp::role_artifact_resolution_endpoints(
                &role.artifact_services,
            )?);
        }
        Ok(endpoints)
    }

    pub(crate) fn artifact_resolution_service(
        &self,
        index: u16,
    ) -> Result<Option<super::ArtifactResolutionServiceEndpoint>, SamlError> {
        let mut matches = self
            .artifact_resolution_services()?
            .into_iter()
            .filter(|s| s.index() == index);
        let service = matches.next();
        if matches.next().is_some() {
            return Err(SamlError::Invalid(format!(
                "ambiguous SP ArtifactResolutionService index {index}"
            )));
        }
        Ok(service)
    }

    /// One description per selected SAML 2.0 SP role in document order.
    /// A role without its own details has an empty description.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] for multiple organizations on one role,
    /// missing `xml:lang` or a missing or unknown `contactType`.
    pub fn role_descriptions(&self) -> Result<Vec<super::RoleDescription>, SamlError> {
        self.roles.iter().map(SpRole::description).collect()
    }

    /// Login and discovery information per selected SAML 2.0 role in document order.
    /// Absent extensions yield empty values. Treat the results as untrusted.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] for malformed UiInfo data.
    pub fn ui_info(&self) -> Result<Vec<crate::UiInfo>, SamlError> {
        self.roles.iter().map(SpRole::ui_info).collect()
    }

    /// Borrow shared metadata fields selected from this SAML 2.0 role.
    pub fn as_metadata(&self) -> &Metadata {
        &self.inner
    }

    /// Parse SP metadata XML with the default XML limits and no schema
    /// validator.
    ///
    /// Keys, flags, and endpoints are read from the entity's `SPSSODescriptor`
    /// elements in the SAML metadata namespace whose
    /// `protocolSupportEnumeration` lists `urn:oasis:names:tc:SAML:2.0:protocol`.
    /// Endpoints are the children of those descriptors in the SAML metadata
    /// namespace. A child with the same local name in another namespace is
    /// not an endpoint.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::MissingMetadata`] when the entity has no such
    /// `SPSSODescriptor`. Returns [`SamlError::Invalid`] when a signing flag
    /// on a selected descriptor has an invalid `xs:boolean` value or uses the
    /// SAML metadata namespace, and when an `AssertionConsumerService` of a
    /// selected descriptor has no `Binding`, no `Location` or an empty one, no
    /// `index` or one that is not an integer, or an `isDefault` that is not an
    /// `xs:boolean`. XML parsing, resource limits, and SP-specific metadata
    /// extraction can also fail.
    /// With a crypto provider, the selected roles also have the certificate
    /// limits and errors of [`Metadata::parse`](crate::metadata::Metadata::parse).
    pub fn from_xml(xml: &str) -> Result<Self, SamlError> {
        Self::from_xml_with_policy(xml, &crate::XmlPolicy::default())
    }

    /// Parse SP metadata XML as [`Self::from_xml`] does, with the XML limits
    /// and optional schema validator of `policy`.
    ///
    /// # Errors
    ///
    /// Returns the errors from [`Self::from_xml`] and any schema validation
    /// error from `policy`.
    pub fn from_xml_with_policy(xml: &str, policy: &crate::XmlPolicy) -> Result<Self, SamlError> {
        Self::from_parsed(
            MetadataDocument::parse(xml, policy)?.select(SsoDescriptorRole::ServiceProvider)?,
        )
    }

    pub(crate) fn from_parsed(parsed: ParsedMetadata<'_>) -> Result<Self, SamlError> {
        let (inner, roles) = parsed.into_metadata()?;
        let roles = roles
            .into_iter()
            .map(|role| SpRole {
                description: DescriptionElements::from_descriptor(role),
                artifact_services: super::endpoints::indexed_services(
                    role,
                    "ArtifactResolutionService",
                ),
                endpoints: super::endpoints::indexed_services(role, "AssertionConsumerService"),
                attribute_services: role
                    .children
                    .iter()
                    .filter(|child| {
                        child.is(
                            crate::constants::namespace::METADATA,
                            "AttributeConsumingService",
                        )
                    })
                    .cloned()
                    .collect(),
            })
            .collect();
        Ok(Self { inner, roles })
    }

    pub(crate) fn attribute_consuming_service(
        &self,
        role: usize,
        index: Option<u16>,
    ) -> Result<super::AttributeConsumingServiceSelection, SamlError> {
        super::attribute_services_read::select(
            &self.roles[role].attribute_services,
            self.inner.metadata_xml(),
            index,
        )
    }

    /// `WantAssertionsSigned` flag.
    ///
    /// True when any SAML 2.0 `SPSSODescriptor` sets the attribute to `true`
    /// or `1`. An absent attribute is false.
    pub fn want_assertions_signed(&self) -> bool {
        self.inner.signing_flags.want_assertions_signed
    }

    /// `AuthnRequestsSigned` flag.
    ///
    /// True when any SAML 2.0 `SPSSODescriptor` sets the attribute to `true`
    /// or `1`. An absent attribute is false.
    pub fn authn_requests_signed(&self) -> bool {
        self.inner.signing_flags.authn_requests_signed
    }

    /// Default `AssertionConsumerService` location for `binding`.
    ///
    /// The location comes from the first SAML 2.0 `SPSSODescriptor` that
    /// publishes an endpoint for `binding`. Within that role, the default is
    /// the first endpoint for `binding` with `isDefault` true, otherwise the
    /// first whose `isDefault` is not false, otherwise the first. `true` and
    /// `1` are true. `false` and `0` are false.
    pub fn assertion_consumer_location(&self, binding: Binding) -> Option<String> {
        self.assertion_consumer_service_endpoint(binding)
            .map(|endpoint| endpoint.location)
    }

    pub(crate) fn assertion_consumer_service_endpoint(
        &self,
        binding: Binding,
    ) -> Option<AcsMetadataEndpoint> {
        self.roles.iter().enumerate().find_map(|(role, services)| {
            role_endpoints(role, &services.endpoints)
                .filter(|endpoint| endpoint.binding == binding)
                .min_by_key(|endpoint| endpoint.is_default)
        })
    }

    pub(crate) fn assertion_consumer_service_by_index(
        &self,
        index: u16,
    ) -> Result<Option<AcsMetadataEndpoint>, SamlError> {
        Ok(self
            .indexed_acs(index)?
            .and_then(|(role, endpoint)| acs_metadata_endpoint(role, endpoint)))
    }

    fn indexed_acs(&self, index: u16) -> Result<Option<(usize, &IndexedService)>, SamlError> {
        let mut found = None;
        for (role, services) in self.roles.iter().enumerate() {
            let Some(endpoint) = role_endpoint_at_index(&services.endpoints, index) else {
                continue;
            };
            if found.is_some() {
                return Err(SamlError::Invalid(format!(
                    "AssertionConsumerService index {index} is published by more than one SPSSODescriptor"
                )));
            }
            found = Some((role, endpoint));
        }
        Ok(found)
    }

    pub(crate) fn paos_acs_by_index(&self, index: u16) -> Result<Option<(usize, &str)>, SamlError> {
        Ok(self
            .indexed_acs(index)?
            .filter(|(_, endpoint)| endpoint.binding.as_deref() == Some(super::PAOS_BINDING))
            .and_then(|(role, endpoint)| Some((role, endpoint.location.as_deref()?))))
    }

    pub(crate) fn paos_acs(&self, location: Option<&str>) -> Option<(usize, &str)> {
        self.roles.iter().enumerate().find_map(|(role, services)| {
            let mut endpoints = services
                .endpoints
                .iter()
                .filter(|endpoint| endpoint.binding.as_deref() == Some(super::PAOS_BINDING));
            let selected = match location {
                Some(url) => endpoints.find(|endpoint| endpoint.location.as_deref() == Some(url)),
                None => endpoints
                    .min_by_key(|endpoint| DefaultMarking::from_attribute(endpoint.is_default)),
            }?;
            Some((role, selected.location.as_deref()?))
        })
    }

    pub(crate) fn assertion_consumer_service_locations(&self, binding: Binding) -> Vec<String> {
        self.assertion_consumer_service_endpoints()
            .filter(|endpoint| endpoint.binding == binding)
            .map(|endpoint| endpoint.location)
            .collect()
    }

    pub(crate) fn assertion_consumer_service_at(
        &self,
        binding: Binding,
        location: &str,
    ) -> Option<AcsMetadataEndpoint> {
        self.assertion_consumer_service_endpoints()
            .find(|endpoint| endpoint.binding == binding && endpoint.location == location)
    }

    pub(crate) fn assertion_consumer_service_endpoints(
        &self,
    ) -> impl Iterator<Item = AcsMetadataEndpoint> + '_ {
        self.roles
            .iter()
            .enumerate()
            .flat_map(|(role, services)| role_endpoints(role, &services.endpoints))
    }
}

fn role_endpoints(
    role: usize,
    services: &[IndexedService],
) -> impl Iterator<Item = AcsMetadataEndpoint> + '_ {
    services
        .iter()
        .filter_map(move |value| acs_metadata_endpoint(role, value))
}

fn role_endpoint_at_index(services: &[IndexedService], index: u16) -> Option<&IndexedService> {
    services
        .iter()
        .find(|value| endpoint_index(value) == Some(index))
}

fn acs_metadata_endpoint(role: usize, value: &IndexedService) -> Option<AcsMetadataEndpoint> {
    let binding = Binding::from_urn(value.binding.as_deref()?)?;
    let location = value.location.clone()?;
    Some(AcsMetadataEndpoint {
        binding,
        location,
        index: endpoint_index(value),
        is_default: DefaultMarking::from_attribute(value.is_default),
        role,
    })
}

fn endpoint_index(value: &IndexedService) -> Option<u16> {
    value.index.as_deref().and_then(xs_unsigned_short)
}

#[cfg(test)]
mod tests {
    use super::SpMetadata;
    use crate::constants::Binding;

    #[test]
    fn paos_selection_keeps_the_publishing_role_and_excludes_browser_indexes(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let metadata = SpMetadata::from_xml(
            r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://sp.example.org">
                <SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
                    <AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://sp.example.org/post" index="0"/>
                </SPSSODescriptor>
                <SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
                    <AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:PAOS" Location="https://sp.example.org/first" index="1"/>
                    <AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:PAOS" Location="https://sp.example.org/default" index="2" isDefault="true"/>
                </SPSSODescriptor>
            </EntityDescriptor>"#,
        )?;
        let first = "https://sp.example.org/first";
        assert_eq!(
            metadata.paos_acs(None),
            Some((1, "https://sp.example.org/default"))
        );
        assert_eq!(metadata.paos_acs(Some(first)), Some((1, first)));
        assert_eq!(metadata.paos_acs_by_index(1)?, Some((1, first)));
        assert_eq!(metadata.paos_acs_by_index(0)?, None);
        assert_eq!(metadata.paos_acs(Some("https://sp.example.org/post")), None);
        assert_eq!(metadata.assertion_consumer_service_by_index(1)?, None);
        Ok(())
    }

    fn sp_with_acs(endpoints: &str) -> Result<SpMetadata, crate::error::SamlError> {
        let xml = format!(
            r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://sp.example.com"><SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">{endpoints}</SPSSODescriptor></EntityDescriptor>"#
        );
        SpMetadata::from_xml(&xml)
    }

    #[test]
    fn assertion_consumer_service_follows_indexed_default() -> Result<(), Box<dyn std::error::Error>>
    {
        let second_default = sp_with_acs(
            r#"<AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://sp.example.com/first" index="0"/>
               <AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://sp.example.com/second" index="1" isDefault="true"/>"#,
        )?;
        assert_eq!(
            second_default
                .assertion_consumer_location(Binding::Post)
                .as_deref(),
            Some("https://sp.example.com/second")
        );

        let false_then_omitted = sp_with_acs(
            r#"<AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://sp.example.com/first" index="0" isDefault="false"/>
               <AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://sp.example.com/redirect" index="1" isDefault="true"/>
               <AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://sp.example.com/second" index="2"/>"#,
        )?;
        assert_eq!(
            false_then_omitted
                .assertion_consumer_location(Binding::Post)
                .as_deref(),
            Some("https://sp.example.com/second")
        );
        assert_eq!(
            false_then_omitted
                .assertion_consumer_location(Binding::Redirect)
                .as_deref(),
            Some("https://sp.example.com/redirect")
        );

        let all_false = sp_with_acs(
            r#"<AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://sp.example.com/first" index="0" isDefault="0"/>
               <AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://sp.example.com/second" index="1" isDefault="false"/>"#,
        )?;
        assert_eq!(
            all_false
                .assertion_consumer_location(Binding::Post)
                .as_deref(),
            Some("https://sp.example.com/first")
        );

        let numeric_true = sp_with_acs(
            r#"<AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://sp.example.com/first" index="0" isDefault="0"/>
               <AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://sp.example.com/second" index="1" isDefault="1"/>"#,
        )?;
        assert_eq!(
            numeric_true
                .assertion_consumer_location(Binding::Post)
                .as_deref(),
            Some("https://sp.example.com/second")
        );

        for value in ["false", "0"] {
            let foreign_false = sp_with_acs(&format!(
                r#"<AssertionConsumerService xmlns:ext="urn:example" Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://sp.example.com/first" index="0" ext:isDefault="{value}"/>
                   <AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://sp.example.com/second" index="1"/>"#,
            ))?;
            assert_eq!(
                foreign_false
                    .assertion_consumer_location(Binding::Post)
                    .as_deref(),
                Some("https://sp.example.com/first"),
                "ext:isDefault={value}"
            );
        }

        for attributes in [
            r#"ext:isDefault="false" isDefault="true""#,
            r#"isDefault="true" ext:isDefault="false""#,
        ] {
            let qualified_and_unqualified = sp_with_acs(&format!(
                r#"<AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://sp.example.com/first" index="0"/>
                   <AssertionConsumerService xmlns:ext="urn:example" Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://sp.example.com/second" index="1" {attributes}/>"#,
            ))?;
            assert_eq!(
                qualified_and_unqualified
                    .assertion_consumer_location(Binding::Post)
                    .as_deref(),
                Some("https://sp.example.com/second"),
                "{attributes}"
            );
        }

        for is_default in [
            " true ",
            " 1 ",
            "&#x9;&#xA;&#xD;true&#xD;&#xA;&#x9;",
            "&#x9;&#xA;&#xD;1&#xD;&#xA;&#x9;",
        ] {
            let whitespace_true = sp_with_acs(&format!(
                r#"<AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://sp.example.com/first" index="0"/>
                   <AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://sp.example.com/second" index="1" isDefault="{is_default}"/>"#,
            ))?;
            assert_eq!(
                whitespace_true
                    .assertion_consumer_location(Binding::Post)
                    .as_deref(),
                Some("https://sp.example.com/second"),
                "isDefault={is_default}"
            );
        }

        for is_default in [
            " false ",
            " 0 ",
            "&#x9;&#xA;&#xD;false&#xD;&#xA;&#x9;",
            "&#x9;&#xA;&#xD;0&#xD;&#xA;&#x9;",
        ] {
            let whitespace_false = sp_with_acs(&format!(
                r#"<AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://sp.example.com/first" index="0" isDefault="{is_default}"/>
                   <AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://sp.example.com/second" index="1"/>"#,
            ))?;
            assert_eq!(
                whitespace_false
                    .assertion_consumer_location(Binding::Post)
                    .as_deref(),
                Some("https://sp.example.com/second"),
                "isDefault={is_default}"
            );
        }
        Ok(())
    }

    #[test]
    fn imported_endpoint_with_a_blank_field_or_an_index_out_of_range_stays_in_its_role(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let second = r#"<AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://sp.example.com/second" index="1"/>"#;
        let out_of_range = sp_with_acs(&format!(
            r#"<AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://sp.example.com/first" index="65536" isDefault="true"/>{second}"#
        ))?;
        assert_eq!(
            out_of_range
                .assertion_consumer_service_endpoint(Binding::Post)
                .map(|endpoint| (endpoint.location, endpoint.index)),
            Some(("https://sp.example.com/first".to_string(), None))
        );

        let blank_location = sp_with_acs(&format!(
            r#"<AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location=" &#x9; " index="0" isDefault="true"/>{second}"#
        ))?;
        assert_eq!(
            blank_location
                .assertion_consumer_location(Binding::Post)
                .as_deref(),
            Some("")
        );

        let blank_binding = sp_with_acs(&format!(
            r#"<AssertionConsumerService Binding=" " Location="https://sp.example.com/first" index="0" isDefault="true"/>{second}"#
        ))?;
        assert_eq!(
            blank_binding
                .assertion_consumer_location(Binding::Post)
                .as_deref(),
            Some("https://sp.example.com/second")
        );
        Ok(())
    }
}
