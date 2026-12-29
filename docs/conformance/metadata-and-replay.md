# Metadata and replay

`SpConfigBuilder::build` calls `generate_sp_metadata` to write SP metadata.
`IdpConfigBuilder::build` calls `generate_idp_metadata` for the IdP.
Use `generate_metadata_aggregate` to publish several local entities on an
authenticated channel. Keep this unsigned group separate from each entity's
well-known metadata location (Metadata §4.1.1).

`from_signed_metadata` on `IdpDescriptor`, `SpDescriptor`, `AttributeAuthority`,
and `MetadataAggregate` applies `MetadataTrustPolicy::RequireSignature`.
Both peer descriptors also accept an `XmlPolicy` through
`from_signed_metadata_with_xml_policy`. To choose a different trust policy,
use `from_metadata_xml` or, for an aggregate, `MetadataAggregate::from_xml`.

Set `ReplayPolicy::RequireCache` in
`SamlValidationContext` to reject repeated message, assertion, and artifact
keys. The [role validation defaults](../guides/validation-presets.md)
set neither policy.

Normative text is [SAML Metadata 2.0](https://docs.oasis-open.org/security/saml/v2.0/saml-metadata-2.0-os.pdf)
and its [schema](https://docs.oasis-open.org/security/saml/v2.0/saml-schema-metadata-2.0.xsd),
Core 2.0 §2.5.1.5 for `OneTimeUse`, and Profiles 2.0 §4.1.4.5 for bearer
assertion replay, as corrected by [Approved Errata 05](https://docs.oasis-open.org/security/saml/v2.0/errata05/os/).
The extension rows cite the
[SAML V2.0 Metadata Extension for Entity Attributes](https://docs.oasis-open.org/security/saml/Post2.0/sstc-metadata-attr.html)
(MDAttr, Committee Specification 01), [RFC 8409](https://www.rfc-editor.org/rfc/rfc8409),
the [SAML V2.0 Identity Assurance Profiles](https://docs.oasis-open.org/security/saml/Post2.0/sstc-saml-assurance-profile.html),
the [SAML V2.0 Subject Identifier Attributes Profile](https://docs.oasis-open.org/security/saml-subject-id-attr/v1.0/cs01/saml-subject-id-attr-v1.0-cs01.html),
the [REFEDS Security Contact Metadata Extension](https://wiki.refeds.org/spaces/STAN/pages/44957728/Security%2BContact%2BMetadata%2BExtension%2BSchema),
the [Login and Discovery User Interface](https://docs.oasis-open.org/security/saml/Post2.0/sstc-saml-metadata-ui/v1.0/sstc-saml-metadata-ui-v1.0.pdf)
(MDUI), [Algorithm Support](https://docs.oasis-open.org/security/saml/Post2.0/sstc-saml-metadata-algsupport-v1.0-cs01.pdf),
and [Registration and Publication Information](https://docs.oasis-open.org/security/saml/Post2.0/saml-metadata-rpi/v1.0/cs01/saml-metadata-rpi-v1.0-cs01.pdf)
(RPI) specifications. The [saml2int](https://kantarainitiative.github.io/SAMLprofiles/saml2int.html)
rows name their requirement. The key rows cite
[XML Signature](https://www.w3.org/TR/2008/REC-xmldsig-core-20080610/) and the
[SAML V2.0 Metadata Interoperability Profile](https://docs.oasis-open.org/security/saml/Post2.0/sstc-metadata-iop-os.html)
(Metadata IOP).

<a id="signature-on-the-document-root"></a>

The statuses apply to builds with a crypto provider. Without one, only
`MetadataTrustPolicy::Unverified` permits imports. The SP cannot verify XML
signatures, accept successful SSO responses, or store bearer assertion IDs.

## Support

The publisher writes the metadata of the crate's own identity provider or
service provider. The consumer imports a peer's metadata through the
descriptor imports and `MetadataAggregate`.

### Metadata documents

| Feature | Section | Publisher | Consumer |
| --- | --- | --- | --- |
| `EntityDescriptor` as the document root, with its `entityID` | Metadata §2.3, §2.3.2 | Supported | Supported |
| A flat `EntitiesDescriptor` group | Metadata §2.3.1 | Supported | Supported |
| Nested `EntitiesDescriptor` groups | Metadata §2.3.1 | Not supported | Supported |
| `Organization` and `ContactPerson` of an entity | Metadata §2.3.2.1, §2.3.2.2 | Supported | Supported |
| `Organization` and `ContactPerson` of an SSO role | Metadata §2.4.1 | Supported | Supported |
| `AdditionalMetadataLocation` | Metadata §2.3.2.3 | Supported | Supported |
| `IDPSSODescriptor` with `SingleSignOnService` and `WantAuthnRequestsSigned` | Metadata §2.4.3 | Supported | Supported |
| One SOAP [`NameIDMappingService`](name-id-mapping.md) in an `IDPSSODescriptor` | Metadata §2.4.3 | Supported | Supported |
| [`AssertionIDRequestService` for HTTP URI](assertion-uri.md) in an `IDPSSODescriptor` | Metadata §2.4.3 | Supported | [Partial](assertion-uri.md#issued-assertions) |
| `AttributeProfile` in an `IDPSSODescriptor` | Metadata §2.4.3 | Not supported | Not supported |
| `saml:Attribute` with no values or text values in an `IDPSSODescriptor` | Metadata §2.4.3 | Supported | Supported |
| `saml:Attribute` with a null value or element content in an `AttributeValue` in an `IDPSSODescriptor` | Metadata §2.4.3, Core §2.7.3.1.1 | Not supported | Supported |
| `SPSSODescriptor` with `AssertionConsumerService`, `AuthnRequestsSigned`, and `WantAssertionsSigned` | Metadata §2.4.4 | Supported | Supported |
| `AttributeConsumingService` and `RequestedAttribute` with no values or text values | Metadata §2.4.4.1, §2.4.4.2 | Supported | Supported |
| `RequestedAttribute` with null or element content in an `AttributeValue` | Metadata §2.4.4.2, Core §2.7.3.1.1 | Not supported | Supported |
| `SingleLogoutService`, `ManageNameIDService`, and `NameIDFormat` in an SSO role | Metadata §2.4.2 | Supported | Supported |
| `ArtifactResolutionService` in an `IDPSSODescriptor` | Metadata §2.4.2 | Supported | Supported |
| `ArtifactResolutionService` in an `SPSSODescriptor` | Metadata §2.4.2 | Supported | Supported |
| `AuthnAuthorityDescriptor` and `PDPDescriptor` | Metadata §2.4.5 and §2.4.6 | Not supported | Not supported |
| `AttributeAuthorityDescriptor` | Metadata §2.4.7 | Not supported | [Partial](attribute-query.md#partial-support) |
| `AffiliationDescriptor` | Metadata §2.5 | Not supported | Not supported |
| A role that extends `RoleDescriptorType` | Metadata §2.4.1 | Not supported | Not supported |
| `errorURL` on an IdP role | Metadata §2.4.1 | Supported | Supported |
| `errorURL` on an SP role | Metadata §2.4.1 | Supported | Not supported |
| `ResponseLocation` on a browser `SingleLogoutService` | Metadata §2.2.2, E41 | Supported | Supported |
| `ResponseLocation` on an HTTP-Redirect `ManageNameIDService` | Metadata §2.2.2, E41 | Supported | Supported |
| `index` on an `AssertionConsumerService` and an `ArtifactResolutionService`, and `isDefault="true"` on an `AssertionConsumerService` | Metadata §2.2.3, E37 | Supported | Supported |
| `isDefault="false"` on an `AssertionConsumerService` | Metadata §2.2.3, E37 | Not supported | Supported |
| `KeyDescriptor` with an X.509 certificate and a `use` of `signing` or `encryption` | Metadata §2.4.1.1, E62, E68 | Supported | Supported |
| `KeyDescriptor` without `use`, for signing and encryption | Metadata §2.4.1.1, E62 | Not supported | Supported |
| A certificate chain in the `ds:X509Data` of a `KeyDescriptor` | Metadata §2.4.1.1, XML Signature §4.4.4 | Not supported | [Partial](#certificate-chains-in-one-x509data) |
| A credential supplied by `ds:KeyValue` or `ds:KeyName` alone | Metadata §2.4.1.1, E69 | Not supported | Not supported |
| `EncryptionMethod` in a `KeyDescriptor` | Metadata §2.4.1.1, Algorithm Support §2.3 | [Partial](#encryption-methods) | [Partial](#encryption-methods) |
| `validUntil` | Metadata §2.3.1, §2.3.2, §2.4.1, E76, E94 | Supported | Supported |
| `cacheDuration` | Metadata §2.3.1, §2.3.2, §2.4.1, §4.3.1, E76, E94 | Supported | [Partial](#cache-duration) |
| Signature on the `EntitiesDescriptor` root | Metadata §3, §4.3.3.2 | Not supported | Supported |
| Signature on the `EntityDescriptor` root | Metadata §3, §4.3.3.2 | Supported | Supported |
| Signature on a member `EntityDescriptor` in a signed aggregate | Metadata §2.3.2, §3 | Not supported | Supported |
| Signature on a nested group, role, or affiliation | Metadata §3 | Not supported | Not supported |
| Publication and resolution at the well-known location | Metadata §4.1 | Not supported | Not supported |
| Publication and resolution through DNS | Metadata §4.2 | Not supported | Not supported |

### Metadata extensions

| Feature | Section | Publisher | Consumer |
| --- | --- | --- | --- |
| `saml:Attribute` with text values in `mdattr:EntityAttributes` | MDAttr §2.2, §2.3 | Supported | Supported |
| `saml:Attribute` with a null value or element content in an `AttributeValue`, in `mdattr:EntityAttributes` | MDAttr §2.2, Core §2.7.3.1.1 | Not supported | Supported |
| `saml:Assertion` in `mdattr:EntityAttributes` | MDAttr §2.3, §2.4 | Not supported | Not supported |
| Entity category, entity category support, and assurance certification attributes | RFC 8409 §3, §4, Identity Assurance §3 | Supported | Supported |
| `subject-id:req` | Subject Identifier §3.5.1 | Supported | Supported |
| `shibmd:Scope` | Subject Identifier §3.5.2 | Supported | Supported |
| REFEDS security contact | REFEDS Security Contact | Supported | Supported |
| `mdui:UIInfo` and `mdui:DiscoHints` | MDUI §2.1, §2.2 | [Partial](#login-and-discovery-information) | [Partial](#login-and-discovery-information) |
| `alg:DigestMethod` and `alg:SigningMethod` | Algorithm Support §2.4, §2.5 | [Partial](#signature-and-digest-preferences) | [Partial](#signature-and-digest-preferences) |
| `registrationAuthority` of `mdrpi:RegistrationInfo` | RPI §2.1 | Not supported | Supported |
| `registrationInstant` and `mdrpi:RegistrationPolicy` of `mdrpi:RegistrationInfo`, `mdrpi:PublicationInfo`, and `mdrpi:PublicationPath` | RPI §2.1 to §2.3 | Not supported | Not supported |

### Replay detection

| Feature | Section | Identity provider | Service provider |
| --- | --- | --- | --- |
| Refuse a replayed bearer assertion delivered by HTTP-POST | Profiles §4.1.4.5 | — | Supported |
| `OneTimeUse` condition | Core §2.5.1.5 | Not supported | Supported |

Replay of a protocol message `ID` is library policy. Artifact single use is
in [Artifact resolution](artifact-resolution.md).

## Partial support

### Metadata Query Protocol

`MdqResolver` implements the single-entity lookup in the
[MDQ draft §3.2.1](https://datatracker.ietf.org/doc/html/draft-young-md-query-26#section-3.2.1)
and the [SAML profile draft](https://datatracker.ietf.org/doc/html/draft-young-md-query-saml-25).
It encodes the original entity ID as one path segment under `entities/`.
The application sends the GET with `Accept: application/samlmetadata+xml`,
checks the HTTP response and limits redirects, response size and lookup volume.

Use `MdqResolver::new` for one entity or `MdqFederation::new` to configure
the base URL, signing certificates and maximum validity once. Each call to
`federation.resolver(entity)?` starts with empty caches, even for the same
entity. Keep the resolver for later queries and replace it when trust changes.

Each resolver binds one federation base URL, entity ID and set of signing
certificates. Import requires a single matching `EntityDescriptor`, a pinned
root signature and a root `validUntil` within the caller's maximum lifetime
(saml2int SDP-MD03). These are local trust requirements. For example,
[UK federation](https://www.ukfederation.org.uk/content/Documents/MDQ)
publishes a separate MDQ signing key.

The resolver keeps one verified descriptor per role until its
[`refresh_at` deadline](#metadata-validity) (Metadata §4.3.1, E94).
A failed fetch or import never extends that deadline. The application
owns eviction, retries and any caching of HTTP errors. Transformed
identifiers and aggregate responses are outside this subset.

The [rotation trial](../../examples/mdq-client/README.md#rotate-one-tenants-idp-signing-key)
covers key overlap (E68), nested deadlines (E76) and failed refreshes (E94).

### Login and discovery information

The SP and IdP builders and raw generators omit MDUI by default. Set
`ui_info` to publish localized names, descriptions, keywords, information
and privacy URLs, and logos. Only an IdP can publish `disco_hints` with IPv4
or IPv6 CIDR blocks, domains and geographic URIs. Empty inputs omit the
container. Each localized field except logos allows one value per language.

Use `roles()` on a descriptor or parsed role metadata to read each selected
SAML 2.0 role in document order. Each role has `description()` and `ui_info()`.
IdP roles also have `disco_hints()`, `error_url()` and `advertised_attributes()`.
A missing support URL gives `None`. A missing container gives an empty value.
An error in one field leaves other fields and roles readable.
Foreign extension children remain in the original XML
but the typed values omit them. The crate limits positive logo dimensions
to 32 bits and accepts only HTTP, HTTPS and data URLs for UI information.
MDUI §2.3 discourages other schemes. Callers must sanitize values for display,
decide which resources to load and treat discovery hints as suggestions.
The crate checks the geographic URI scheme and leaves coordinate and DNS
interpretation to the caller.

### Cache duration

- **Supported:** IdP and SP descriptors calculate a [refresh deadline](#metadata-validity)
  from the original retrieval time. Calendar years and months use UTC.
- **Not supported:** fractions finer than one nanosecond, calendar calculations
  outside the supported date range, or deadlines the platform cannot represent
  exactly. In these cases `refresh_at` and `deadlines` return an error. `MdqResolver` rejects
  the response because it cannot schedule a refresh. Direct descriptor import succeeds
  if the document passes the other checks.

### Encryption methods

- **Supported:** publish and read algorithm URIs in preference order per
  X.509 encryption key descriptor. The publisher supplies the list and must
  ensure each key transport or agreement algorithm fits the key.
- **Not supported:** algorithm parameters, automatic publication of supported
  algorithms, and selection based on peer declarations.

### Signature and digest preferences

- **Supported:** SP and IdP metadata generators and readers preserve each list
  in preference order, including unfamiliar algorithm URIs and signing key
  size limits. `algorithm_support()` returns the entity and each selected
  SAML 2.0 SSO role separately. An empty list gives no information.
- **Supported with crypto:** `SpConfig::with_peer_signing` and
  `IdpConfig::with_peer_signing` select RSA SHA-2 and a separate SHA-2 digest
  for one trusted peer. For each type, the selected role takes precedence
  over the entity. The first method that fits the local list and the actual
  RSA key wins. An absent list uses local order (Algorithm Support §2.5).
  Use the resulting configuration only for that peer.
- **Supported with crypto:** `signing_for_role` on either selected peer
  applies the same selection to outgoing login messages. The result binds
  the descriptor and the role index. Endpoint selection and the policy
  that decides whether to sign stay unchanged.
- **Not supported:** algorithm-specific child elements, automatic selection
  across peers and negotiation for other key types.

### Peer credentials

E69 leaves the contents of `KeyDescriptor`'s `ds:KeyInfo` and their
trust semantics to the relying party or another profile. It prescribes
no certificate validity, extension, or revocation checks.

The SP reads the IdP's certificates and the IdP reads the SP's.
Each role publishes X.509 certificates for its configured uses.
A peer that publishes only a key name or public key must also supply
`ds:X509Data` for certificate-based verification or encryption.
A name alongside a certificate does not change its use. The
[ITfoxtec SP fixture](../../tests/fixtures/interop/itfoxtec-4.23.1/sp.xml)
includes both. The [import test](../../tests/metadata_x509data_keys.rs#L60)
swaps the names while keeping the signing and encryption keys distinct.

The [attribute requester](attribute-query.md#partial-support) imports
the authority's endpoint, lifetime and signing certificates from the selected
role. It selects keys and checks chain limits when a reply carries a signature.
The caller supplies the pins for a signed metadata document separately.

### Certificate chains in one X509Data

- **Supported:** a chain in any order, with or without its root, whose
  links between certificates of two public keys pass bergshamra's checks.
  In such a link, the issuer's name and key verify the issued certificate
  under the build's signature policy. The issuer has `basicConstraints`
  with `cA` true and, when it has `keyUsage`, `keyCertSign`. Neither
  certificate has an unrecognized critical extension.
- **Not supported:** a link between two public keys that fails a check, such
  as an issuer without `basicConstraints`, or a SHA-1 signature on the
  issued certificate on a build without `crypto-legacy-algorithms`. When the
  chain needs that link to reach the key, import refuses the `ds:X509Data`.

## Rules

<a id="metadata-publisher-generate_sp_metadata-generate_idp_metadata"></a>

### Metadata publisher: `generate_sp_metadata`, `generate_idp_metadata`, `generate_metadata_aggregate`

Code: `src/metadata/ui.rs`, `src/metadata/generate.rs`, `src/metadata/description.rs`, `src/metadata/lifetime.rs`, `src/metadata/entity_attributes.rs`, `src/metadata/scope.rs`, `src/config/provider.rs`

#### Roles, endpoints, and keys

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Group one or more `EntityDescriptor` elements in input order | Optional | Metadata §2.3.1 | `generate_metadata_aggregate` |
| Write at most one nonempty `UIInfo` per role and one nonempty `DiscoHints` per IdP role inside role extensions | Mandatory | MDUI §2.1, §2.2 | `ui_info`, `disco_hints` |
| Require distinct languages per localized field and positive logo dimensions. Logo language is optional. Support IPv4 and IPv6 CIDR blocks | Mandatory | MDUI §2.1.2 to §2.1.7, §2.2.2 | When publishing MDUI |
| Sign the root when no other context authenticates the metadata | Recommended | Metadata §3 | `ServiceProvider::signed_metadata_xml`, `IdentityProvider::signed_metadata_xml`. Supply the publisher credential explicitly. `metadata_xml` stays unsigned for authenticated channels |
| Put an enveloped signature first in `EntityDescriptor` with one reference to its generated `ID` | Mandatory | Metadata §2.3.2, §3.1.1, §3.1.2 | `signed_metadata_xml` |
| Use exclusive canonicalization for `SignedInfo` and the reference, with only the enveloped signature and exclusive canonicalization transforms | Recommended | Metadata §3.1.3, §3.1.4 | `signed_metadata_xml` |
| Require at least 2048 bits for the RSA signing key | Mandatory | XML Signature 1.1 §6.4.2 | `signed_metadata_xml` |
| Include `urn:oasis:names:tc:SAML:2.0:protocol` in `protocolSupportEnumeration` on both `IDPSSODescriptor` and `SPSSODescriptor` | Mandatory | Metadata §2.4.1 | Always |
| Omit `ResponseLocation` from `ArtifactResolutionService` and `SingleSignOnService` | Mandatory | Metadata §2.4.2, §2.4.3 | Always |
| Publish a separate absolute URI reference for browser logout responses on the same `SingleLogoutService` as the request `Location`. Omit `ResponseLocation` when both messages use `Location` by default | Optional | Metadata §2.2.2, E41, Core §1.3.2 | `SloEndpoint::with_response_location`, `Endpoint::response_location` |
| Publish a separate absolute `ResponseLocation` on an HTTP-Redirect `ManageNameIDService`. The logout field has no effect here | Optional | Metadata §2.2.2, E41 | `ManageNameIdService::redirect_with_response_location`, `SpConfigBuilder::manage_name_id_redirect_service_with_response_location`, `Endpoint::manage_name_id_response_location` |
| Write role descriptor children in schema order: `Extensions` (IdP scopes), `KeyDescriptor`, `Organization`, `ContactPerson`, `ArtifactResolutionService`, `SingleLogoutService`, `ManageNameIDService`, `NameIDFormat`, then `SingleSignOnService` or `AssertionConsumerService` | Mandatory | Metadata §2.4.1 to §2.4.4 | Always |
| Advertise attributes the IdP can include in SSO assertions after its SSO endpoints. These declarations leave the attributes issued to users unchanged | Optional | Metadata §2.4.3 | `IdpMetadataInput::advertised_attributes`, `IdpConfigBuilder::advertised_attributes` |
| Publish `AttributeConsumingService` entries after the assertion consumer endpoints, in input order. The request index can also refer to a service registered elsewhere | Optional | Metadata §2.4.4, Core §3.4.1 | `SpMetadataInput::attribute_consuming_services`, `SpConfigBuilder::attribute_consuming_service` |
| Give each service a unique index, at least one language-qualified human-readable name and at least one named requested attribute. Set `isDefault` to true on at most one service | Mandatory | Metadata §2.4.4 to §2.4.4.2, E87, E88 | Always |
| Preserve explicit false and omitted flags. Write localized descriptions, requested text values, `FriendlyName` and `NameFormat` when supplied. An omitted format means unspecified | Optional | Metadata §2.4.4.1, §2.4.4.2, E89 | `AttributeConsumingService`, `RequestedAttribute` |
| Write at least one `SingleSignOnService` in an `IDPSSODescriptor` and one `AssertionConsumerService` in an `SPSSODescriptor` | Mandatory | `IDPSSODescriptorType`, `SPSSODescriptorType`, Metadata §2.4.3, §2.4.4 | Always |
| Write an absolute URI reference as each endpoint's `Location` | Mandatory | Metadata §2.2.2, Core §1.3.2 | Always |
| Write a unique `index` on each `AssertionConsumerService`, and on each `ArtifactResolutionService` of either SSO role | Mandatory | Metadata §2.2.3 | Always |
| Write `isDefault` only on indexed endpoints. The generator supports the flag on `AssertionConsumerService` | Mandatory | Metadata §2.2.2, §2.2.3 | `Endpoint::is_default` |
| Write each `NameIDFormat` as an absolute URI reference | Mandatory | Metadata §2.4.2, Core §1.3.2 | Always |
| Write `errorURL` on the SSO role descriptor | Optional | Metadata §2.4.1 | `error_url` on `SpConfigBuilder` and `IdpConfigBuilder` |
| Publish an `EncryptionMethod` for each configured URI after `ds:KeyInfo`, in caller preference order | Mandatory | Algorithm Support §2.3 | `X509Credential::with_encryption_method` appends one URI, `with_encryption_methods` replaces the list, or set `encryption_keys` on either metadata input |
| Publish several signing and several encryption `KeyDescriptor` elements | Optional | Metadata §2.4.1, E68 | `Credentials::with_additional_signing_certificate`, `Credentials::with_decryption_credential` |
| Check that every published `ds:X509Certificate` contains nonempty standard base64. The caller supplies the X.509 certificate bytes | Mandatory | Metadata §2.4.1.1, XML Signature §4.4.4, XML Schema Datatypes §3.2.16 | Always |

[Shibboleth SP 3.6.1](https://codeberg.org/Shibboleth/cpp-sp/src/tag/3.6.1/shibsp/handler/impl/SAML2Logout.cpp#L660-L668)
and [OpenSAML Java 5.3.0](https://codeberg.org/Shibboleth/java-opensaml/src/tag/5.3.0/opensaml-saml-api/src/main/java/org/opensaml/saml/common/binding/SAMLBindingSupport.java#L162-L179)
send responses to a nonempty `ResponseLocation` and fall back to `Location`.
The [SWAMID metadata in PySAML2 7.5.5](https://github.com/IdentityPython/pysaml2/blob/v7.5.5/tests/swamid-2.0.xml#L55055)
shows a service provider with distinct HTTP-Redirect routes.

<a id="organization-and-contacts"></a>

#### Organization, contacts and additional metadata

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Write the role's `Organization` and contacts after its keys and before its services. Omit both by default | Optional | Metadata §2.4.1 | `role_description` on both builders and raw metadata inputs |
| Write entity-level `Organization`, then `ContactPerson`, after the role descriptors | Mandatory | Metadata §2.3.2 | `organization`, `contact`, `contacts` on `SpConfigBuilder` and `IdpConfigBuilder` |
| Write each `AdditionalMetadataLocation` after the contacts in caller order. Require absolute URI references for the namespace and location | Mandatory | Metadata §2.3.2, §2.3.2.3, Core §1.3.2 | `additional_metadata_locations` on either builder or metadata input |
| Write at least one name, display name, and URL, each with an `xml:lang` that matches the XML Schema 1.0 [language pattern](https://www.w3.org/TR/xmlschema-2/#language), in an `Organization`. Require an absolute `OrganizationURL` and `errorURL` | Mandatory | Metadata §2.2.4, §2.2.5, §2.3.2.1, Core §1.3.2 | Always |
| Write a `ContactPerson` with one of the five `contactType` values and only `mailto:` email addresses | Mandatory | Metadata §2.3.2.2 | Always |
| Write at least one child element in each `ContactPerson`: a company, given name, surname, email address, or telephone number. An empty contact carries no information. Import accepts a contact with none | Recommended | Metadata §2.3.2.2, E82 | Always |
| Publish the REFEDS security contact | Optional | REFEDS Security Contact | `ContactType::Security` |

#### Lifetime

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Write `validUntil`, `cacheDuration`, or both on the root `EntityDescriptor` or `EntitiesDescriptor` | Mandatory | Metadata §2.3.1, §2.3.2 | `MetadataLifetime` |
| Write lifetime attributes only on the root element | Recommended | Metadata §2.3.1, §2.3.2 | Default |
| Allow an explicit member lifetime to shorten the group limits. The shorter bound applies for each attribute | Optional | Metadata §2.3.1, §2.3.2, E76 | `SpMetadataInput::lifetime`, `IdpMetadataInput::lifetime` |

#### Entity attributes

`Attribute::from(SubjectIdRequirement)` supplies the `subject-id:req` name,
format, and value. The generator applies the `subject-id:req` rules to every
attribute with that name and the `uri` or `unspecified` `NameFormat`, or none,
as `EntityAttributes::subject_id_requirement` reads them.

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Publish entity attributes as `saml:Attribute` children of one `mdattr:EntityAttributes` in the entity's `Extensions`. Only [LDAP constructors](identifiers.md#ldap-directory-values) declare `xsi:type` on text values, a `NameID` value is refused, and a set `FriendlyName` is written | Optional | MDAttr §2.3 | `SpMetadataInput::entity_attributes`, `IdpMetadataInput::entity_attributes`, the builders' `entity_attribute` and `entity_attributes` |
| Write at most one `EntityAttributes` in one `Extensions` | Mandatory | MDAttr §2.3 | Always |
| Write that `Extensions` after any `ds:Signature` and before the role descriptors | Mandatory | Metadata §2.3.2, `EntityDescriptorType` | Always |
| Write them in the entity's `Extensions`, not in the SP role's `Extensions` that saml2int SDP-SP39 uses | Optional | MDAttr §2.3, Subject Identifier §3.5.1 | Always |
| Reject a generated `NameFormat` that is not an absolute URI reference, a `basic` name that is not an XML name, a `uri` name that is not an absolute URI reference, a `Name`, `FriendlyName`, or nonempty value with no non-whitespace character, or text XML cannot carry | Mandatory | Core §1.3.1, §1.3.2, §8.2.2, §8.2.3 | Always |
| Write `subject-id:req` with the `uri` `NameFormat` and exactly one value: `subject-id`, `pairwise-id`, `none`, or `any` | Mandatory | Subject Identifier §3.5.1, §4.2 | Always |
| Omit `xsi:type` from the `subject-id:req` value | Recommended | Subject Identifier §3.5.1 | Always |

#### Signature and digest declarations

Code: `src/metadata/algorithms.rs`, `src/metadata/role.rs`

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Publish verification methods in the entity or role `Extensions`, or both | Recommended | Algorithm Support §2.4 | `entity_algorithm_preferences`, `role_algorithm_preferences` |
| Identify each method by its `Algorithm` URI and list methods of each type in preference order | Mandatory | Algorithm Support §2.4 | Always |
| Bound supported signing key sizes in bits | Optional | Algorithm Support §2.4 | `SigningMethod::min_key_size`, `SigningMethod::max_key_size` |

#### IdP scope declarations

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Support publishing scopes in the IdP role's `Extensions` | Mandatory | Subject Identifier §3.5.2, §4.1, `RoleDescriptorType` | `IdpConfigBuilder::scopes`, `IdpMetadataInput::scopes` |
| Write `regexp` explicitly on every declaration, as metadata that is signed needs | Recommended | Subject Identifier §3.5.2.2 | Always |
| Write each literal scope in lowercase, and refuse one with an uppercase ASCII letter | Recommended | Subject Identifier §3.3.1, §3.5.2 | Unless `IdpConfigBuilder::allow_uppercase_scopes` or `IdpMetadataInput::allow_uppercase_scopes` is set |

### Identity provider and service provider: decryption with published keys

Code: `src/crypto/keys.rs`, `src/crypto/enc/decrypt.rs`

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Allow decryption with any locally configured key published for encryption. Keys are tried in the order added | Recommended | E68 | `Credentials::with_decryption_credential` |

### Metadata consumer: signature and digest selection

Code: `src/config/builders/signing.rs`, `src/crypto/sign.rs`

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Intersect peer methods and signing key limits with local capabilities | Mandatory | Algorithm Support §2.5 | `with_peer_signing` or `signing_for_role` |
| For each method type, use role declarations before entity declarations without combining lists | Mandatory | Algorithm Support §2.5 | `with_peer_signing` or `signing_for_role` |
| Select the first permitted method in peer order | Recommended | Algorithm Support §2.5 | `with_peer_signing` or `signing_for_role` |
| Use local order for each absent list | Optional | Algorithm Support §2.5 | `with_peer_signing` or `signing_for_role` |

### Metadata consumer: signed metadata

Code: `src/config/metadata_trust.rs`, `src/config/metadata_signature_shape.rs`, `src/crypto/verify.rs`, `src/config/descriptors.rs`, `src/config/descriptors/aggregate.rs`

The descriptor imports read a document that the caller already holds.
`Metadata::parse`, `IdpMetadata::from_xml`, and `SpMetadata::from_xml` apply
no trust policy and no `validUntil` check.

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Establish trust in metadata before relying on it | Recommended | Metadata §4 | Pass a `MetadataTrustPolicy` or use a signed constructor for `MetadataTrustPolicy::RequireSignature` |
| Import metadata without a signature | Optional | Metadata §3 | `MetadataTrustPolicy::Unverified` |
| Verify the root signature against caller-pinned certificates, and reject unsigned metadata or a signature that no pinned certificate verifies | Optional | Metadata §4.3.3.2 | `MetadataTrustPolicy::RequireSignature` |
| Accept an otherwise valid signature without `ds:KeyInfo` | Mandatory | Core §5.4.6, Metadata §3.1.6, E91, XMLDSig §4.4 | Always |
| A signed metadata element has an enveloped signature and an `ID`. Its single `ds:Reference` names that `ID` and covers the element and its children | Mandatory | Metadata §3.1.1, §3.1.2, §4.3.3.2 | `MetadataTrustPolicy::RequireSignature` |
| Reject a transform other than enveloped signature or exclusive canonicalization, with or without comments | Optional | Metadata §3.1.4 | `MetadataTrustPolicy::RequireSignatureAllowingInclusiveCanonicalization` also accepts inclusive canonicalization |
| Reject a `ds:Object` in a metadata signature | Recommended | Metadata §3.1.5 (E91) | All `RequireSignature` variants. `Unverified` skips the check |

The `ds:Object` rule for message signatures is in
[inbound XML signature verification](xml-security-algorithms.md#inbound-xml-signature-verification).
The transform order and count and the other checks that every received
signature shares are in
[reference and coverage processing](xml-security-algorithms.md#reference-and-coverage-processing).

<a id="reading-peer-metadata"></a>
<a id="federation-aggregate-import"></a>

### Metadata consumer: entities and roles

Code: `src/metadata/ui.rs`, `src/metadata/read.rs`, `src/metadata/role.rs`, `src/metadata/description_read.rs`, `src/metadata/description.rs`, `src/config/descriptors/aggregate.rs`

`SpMetadata`, `IdpMetadata`, and the descriptor imports built on them read
only the role that the peer acts in. `Metadata::parse` has no role and reads
every SSO role descriptor, whatever its namespace or
`protocolSupportEnumeration`. `MetadataAggregate` applies the same trust
policy and role selection as the single-entity import.

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Count the members of a metadata group as its direct `md:EntityDescriptor` children and those of its direct `md:EntitiesDescriptor` groups. `Extensions` content adds none | Mandatory | Metadata §2.3.1, `EntitiesDescriptorType` | Always |
| Select a member of an `md:EntitiesDescriptor` by its `entityID` before reading its SAML 2.0 roles | Optional | Metadata §2.3.1, §2.3.2 | `MetadataAggregate::idp_descriptor`, `MetadataAggregate::sp_descriptor` |
| Read UI information from selected role extensions and discovery hints from IdP role extensions only | Optional | MDUI §2.1, §2.2 | `ui_info()`, `disco_hints()` |
| Support IPv4 and IPv6 CIDR blocks | Mandatory | MDUI §2.2.2 | `disco_hints()` |
| Read one description per selected SAML 2.0 role in document order, including empty descriptions. Keep entity and role organizations and contacts separate | Optional | Metadata §2.4.1 | `roles()` and `role_descriptions()` on `SpMetadata`, `IdpMetadata`, `SpDescriptor` and `IdpDescriptor` |
| Read direct `saml:Attribute` children of the selected SAML 2.0 IdP roles in document order. They describe SSO capabilities separately from entity attributes and user claims | Optional | Metadata §2.4.3 | `advertised_attributes()` on `IdpRole`, `IdpMetadata` and `IdpDescriptor` |
| Read `NameIDFormat` only from a child of a selected role descriptor in the metadata namespace | Mandatory | Metadata §2.4.2, `SSODescriptorType`, Namespaces in XML 1.0 §6.2 | Always |
| Read the entity's `AdditionalMetadataLocation` pairs in document order with XML whitespace collapsed in both URIs | Optional | Metadata §2.3.2.3, XML Schema Part 2 §4.3.6 | `additional_metadata_locations()` on `Metadata`, `SpDescriptor` and `IdpDescriptor` |
| Read the IdP support URI with `xs:anyURI` whitespace collapsed, without expanding it | Optional | Metadata §2.4.1, XML Schema Part 2 §4.3.6 | `error_url()` on `IdpRole`, `IdpMetadata` and `IdpDescriptor` |
| Replace all literal `ERRORURL_CODE` occurrences with a defined code. Leave optional placeholders unchanged | Optional | [REFEDS errorURL 1.0 §§2.1–2.3](https://refeds.org/specifications/errorurl-v1) | `RefedsErrorCode::expand` |

### Metadata consumer: keys

Code: `src/metadata/key_certificates.rs`, `src/crypto/keys.rs`, `src/flow.rs`, `src/crypto/verify.rs`

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Read the keys of a peer from the `KeyDescriptor` elements of the role it acts in. Verify its signatures and encrypt to it with that role's keys | Mandatory | Metadata §2.4.1 | Always |
| Verify with the keys of a `KeyDescriptor` whose `use` is `signing` or absent, and encrypt with the keys of one whose `use` is `encryption` or absent | Mandatory | Metadata §2.4.1.1, E62 | Always |
| Read the `Algorithm` attributes of direct `md:EncryptionMethod` children in document order with the certificates of each encryption or shared descriptor | Optional | Metadata §2.4.1.1, Algorithm Support §2.3 | `encryption_key_descriptors` on `Metadata`, `SpDescriptor`, or `IdpDescriptor` |
| Check the configured data and transport algorithms against the methods on each candidate key in role order | Mandatory | Algorithm Support §2.5 | `AlgorithmPolicy::peer_encryption_methods = PeerEncryptionMethods::RequireCompatible` |
| Read one key from each `ds:X509Data`: the validation key that its certificates contain or chain to. A certificate of that chain gives no other key | Mandatory | XML Signature §4.4, §4.4.4, Metadata IOP §2.6.1 | Always |
| Read `use` only from the unqualified attribute. A prefixed attribute named `use` is another attribute | Mandatory | Metadata §2.4.1.1, `KeyDescriptorType`, Namespaces in XML 1.0 §6.2 | Always |
| Read a certificate only from a `ds:X509Certificate` in a `ds:X509Data` of the `ds:KeyInfo` of a `KeyDescriptor`, each in its own namespace. An element of the same local name in another namespace holds no key | Mandatory | Metadata §2.4.1.1, `KeyDescriptorType`, XML Signature §4.4, §4.4.4 | Always |
| Try the keys of every `KeyDescriptor` published for the same use when verifying | Recommended | E68 | Always |

<a id="typed-metadata-accessors"></a>

### Metadata consumer: endpoints

Code: `src/metadata/endpoints.rs`, `src/metadata/mod.rs`, `src/metadata/idp.rs`, `src/metadata/sp.rs`, `src/config/descriptors.rs`

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Read an endpoint only from a child of a selected role descriptor in the metadata namespace. A child with the same local name in another namespace is not an endpoint | Mandatory | Metadata §2.4.2, §2.4.3, §2.4.4, `SSODescriptorType`, `IDPSSODescriptorType`, `SPSSODescriptorType`, E37 | Always |
| Read the standard `Binding`, `Location`, `ResponseLocation`, `index`, and `isDefault` attributes only when unqualified. A prefixed attribute with the same local name belongs to another namespace | Mandatory | Metadata §2.2.2, §2.2.3, Namespaces in XML 1.0 §6.2 | Always |
| Choose the default of an indexed set as the first endpoint with `isDefault` true, else the first without `isDefault` false, else the first | Mandatory | Metadata §2.2.3, E37 | Always |
| Read each logout endpoint's nonempty `ResponseLocation` as its published response URL, falling back to its own `Location` | Optional | Metadata §2.2.2, E41 | `single_logout_response_location`, `SingleLogoutService::effective_response_location` |

<a id="attribute-services"></a>

### Metadata consumer: requested attributes

Code: `src/api/idp.rs`, `src/metadata/sp.rs`, `src/metadata/attribute_services_read.rs`

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Read the selected service's localized names, descriptions and requested attributes, including values and `isRequired`. Preserve an absent `NameFormat`, which means unspecified | Optional | Metadata §2.4.4.1, §2.4.4.2, E89 | `IdentityProvider::attribute_consuming_service` |
| Choose the first service with `isDefault` true, else the first with the flag absent, else the first service | Mandatory | Metadata §2.4.4, E87 | When resolving the default |

<a id="metadata-validity"></a>

### Metadata consumer: validity

Code: `src/metadata/validity.rs`, `src/metadata/refresh.rs`, `src/config/descriptors/deadlines.rs`, `src/metadata/role.rs`, `src/config/descriptors.rs`

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| For each role, take the earliest unqualified `validUntil` on the role, its entity, or any enclosing group. A prefixed attribute such as `ext:validUntil` does not set this limit | Mandatory | Metadata §2.3.1, §2.3.2, §2.4.1, §4.3.2, E76, E94, Namespaces in XML 1.0 §6.2 | Always |
| Refuse a typed flow at or after the effective `validUntil`, without clock skew. A flow that takes `SamlValidationContext` uses its clock, and any other flow uses the provider clock from `with_clock` | Mandatory | E94 | Always |
| Read `24:00:00` as midnight of the next day in the supplied timezone | Mandatory | XML Schema 1.0 §3.2.7.1 | Always |
| When caching metadata, compute the shortest unqualified `cacheDuration` across the selected roles, entity and enclosing groups from the original retrieval time | Mandatory | Metadata §4.3.1, E76, E94, XML Schema Part 2 §3.2.6 and Appendix E | `refresh_at` and `deadlines` on both descriptors |
| Keep using a descriptor whose `cacheDuration` has elapsed | Optional | E94 | Always |

### Metadata consumer: entity attributes and scopes

Code: `src/metadata/entity_attributes.rs`, `src/metadata/registration_info.rs`, `src/metadata/bound_extensions.rs`, `src/metadata/scope.rs`, `src/metadata/role.rs`, `src/model/attribute_value.rs`

These rules make no saml2int claim. The application decides which
attributes to release by entity category.

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Read the `saml:Attribute` children of every `mdattr:EntityAttributes` in the `Extensions` of the `EntityDescriptor` and of each enclosing `EntitiesDescriptor`, outermost group first, as attributes of the entity, from the document `RequireSignature` verified. Import adds no rejection | Optional | MDAttr §2.2, §2.3 | `Metadata::entity_attributes`, `SpDescriptor::entity_attributes`, `IdpDescriptor::entity_attributes` |
| Read each `AttributeValue` by the service provider's [attribute value rules](identifiers.md#service-provider-attribute-values): a null value apart from the empty string, and element content never as its text | Mandatory | MDAttr §2.2, Core §2.7.3.1.1 | Always |
| Return entity category and category support values in order | Optional | RFC 8409 §3.1, §4.1 | `EntityAttributes::entity_categories`, `EntityAttributes::entity_category_support` |
| Combine the values of every matching attribute into one list | Recommended | RFC 8409 §3.1, §4.1 | Always |
| Compare the values as opaque strings, with no order between versions | Mandatory | RFC 8409 §3.2, §4.2 | Always |
| Return assurance certification framework URIs in order, such as REFEDS Sirtfi's `https://refeds.org/sirtfi` | Optional | Identity Assurance §§3.2–3.5 | `EntityAttributes::assurance_certifications` |
| Read the `registrationAuthority` of the `mdrpi:RegistrationInfo` in the `Extensions` of the `EntityDescriptor` or of an enclosing `EntitiesDescriptor`, which applies to every entity below it. Import adds no rejection, and no trust policy reads the value | Optional | RPI §2.1 | `Metadata::registration_authority`, `SpDescriptor::registration_authority`, `IdpDescriptor::registration_authority` |
| Read direct `shibmd:Scope` declarations in the entity's `Extensions` and in the selected SAML 2.0 IdP roles' `Extensions`, so a relying party can accept scoped values by their authorized scopes | Mandatory | Subject Identifier §3.5.2, §4.2 | `IdpMetadata::scopes`, `IdpDescriptor::scopes` |
| Preserve the scope text and the `regexp` flag. Treat an omitted flag as false | Mandatory | Subject Identifier §3.5.2.1 | Always |

For the use of scope declarations after login, see
[scoped attributes](web-browser-sso-acceptance.md#scoped-attributes).

<a id="replay"></a>

### Service provider: SSO replay

Code: `src/model/validation.rs`, `src/model/sso.rs`, `src/assertion_acceptance.rs`

With `ReplayPolicy::RequireCache`, receive operations store message,
assertion, and artifact keys in the caller's `ReplayCache` and reject
duplicates. `ReplayPolicy::NoCache` prevents SSO acceptance over HTTP-POST.
Where the binding permits it, `NoCache` skips storage but keeps signature,
issuer, correlation, destination, and time checks.

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Require a caller-owned cache for every HTTP-POST SSO acceptance, including an HTTP-POST-SimpleSign `Response` without `Signature`, which is processed as HTTP-POST. A duplicate bearer assertion `ID` or a storage failure prevents acceptance | Mandatory | Profiles §4.1.4.5, CS-01 §2.10 | `ReplayPolicy::RequireCache` |
| For HTTP-POST, retain the unqualified `ID` of each bearer assertion for as long as its `SubjectConfirmationData@NotOnOrAfter` lets the service provider accept it, including allowed skew. The [bearer deadline](web-browser-sso-acceptance.md#bearer-deadline-policies) ends both together | Mandatory | Profiles §4.1.4.3, §4.1.4.5, E26, E92, `AssertionType`, Namespaces in XML 1.0 §6.2 | `SamlValidationContext::with_clock_skew` |
| Treat `OneTimeUse` as always valid | Mandatory | Core §2.5.1.5 | Always |
| Report whether the consumed assertion carries `OneTimeUse` | Optional | Core §2.5.1.5 | `SsoSession::is_one_time_use` |

The [SSO replay policies](#sso-replay-deadlines) set the deadline of each
stored key. Other replay rules appear in
[Artifact resolution](artifact-resolution.md), [Name identifier mapping](name-id-mapping.md), and
[Name identifier management](name-id-management.md). The `ReplayCache`
contract defines the result when an assertion deadline passes before storage.

## Library policies

### Attribute release

Code: `src/metadata/attribute_services.rs`, `src/model/attributes.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Match the application's authorized text values by name, effective format and exact text, ignoring XML types. Return `None` if any required request has no match. Issuance applies no automatic filter | The SP can narrow what the application permits. The caller can decline login when the service would lack a required value. Use this only when text alone identifies a value | Metadata §2.4.4.2, Core §2.7.3.1, E89 | `AttributeConsumingService::filter_text_attributes` |

### MDUI publication and import

Code: `src/metadata/ui.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Restrict UI URLs to HTTP, HTTPS and data | Exclude script schemes before passing values to the application | MDUI §2.3 | Generation and `ui_info()` |
| Limit positive pixel dimensions to `u32` | Represent practical sizes without truncation | MDUI §2.1.5 | Generation and `ui_info()` |
| Reject empty or repeated containers, invalid language tags, duplicate languages per field except for logos, and missing or nonpositive logo dimensions | Keep role data unambiguous and avoid inventing a language or image size | MDUI §2.1, §2.2 | `ui_info()` and `disco_hints()` |
| Validate imported MDUI on request | Unused display data does not affect SSO | MDUI §2.1, §2.2 | `ui_info()` and `disco_hints()` |

### Algorithm declarations

Code: `src/metadata/algorithms.rs`, `src/config/builders/signing.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Require absolute algorithm URIs and positive key sizes that fit in `u32`, with the minimum at most the maximum | A relative reference cannot identify the method independently of a base URI. A bounded integer represents practical key sizes without truncation. An inverted interval admits no key. | Algorithm Support §2.4 | Generation and `algorithm_support()` |
| Reject a declared list without a permitted match and require at least 2048 RSA bits | Falling back could ignore a key limit or select a method the peer cannot verify. The minimum also applies when the peer omits limits. | Algorithm Support §2.5, §2.6, XMLDSig 1.1 §6.4.2 | `with_peer_signing` or `signing_for_role` |
| Refuse to issue a login message when the selected SSO endpoint or ACS belongs to another role | The other role can advertise different algorithms or key limits. A signing choice must not change the destination. | Algorithm Support §2.5 | `signing_for_role` |
| Report invalid declarations only when the caller reads them | An unused extension need not prevent import of the peer's endpoints and keys. | Algorithm Support §2.5 | `algorithm_support()` |

<a id="generating-metadata"></a>

<a id="metadata-publisher-generate_sp_metadata-generate_idp_metadata-1"></a>

### Metadata publisher: `generate_sp_metadata`, `generate_idp_metadata`, `generate_metadata_aggregate`

Code: `src/metadata/generate.rs`, `src/metadata/lifetime.rs`, `src/metadata/entity_attributes.rs`, `src/model/attributes.rs`, `src/model/endpoint.rs`, `src/config/descriptors.rs`, `src/config/builders.rs`, `src/crypto/keys.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Keep the configured order of the endpoints in each group | A peer takes the first suitable endpoint and the first indexed default (Metadata §2.2.3, E37), so the caller's order is its preference. | Metadata §2.2.3, E37 | Always |
| Refuse a `SingleLogoutService` response URL outside HTTP-Redirect, HTTP-POST and HTTP-POST-SimpleSign | These bindings carry browser logout responses. SOAP returns the reply on the request exchange. | Bindings §3.2.3.4, Metadata §2.2.2 | Always |
| Give an `AssertionConsumerService` without an explicit index its position as `index`, or the smallest unused value when an explicit index holds that position | Metadata §2.2.3 leaves the values open, and positions keep the numbers that peers stored until the caller sets an index. | Metadata §2.2.3 | `Endpoint::index` |
| Take each endpoint that `SpConfigBuilder` and `IdpConfigBuilder` publish as an `EndpointUrl`, an absolute HTTP or HTTPS URL without control characters or surrounding whitespace. The generators take any absolute URI reference as the location of an `Endpoint` | Every binding the builders publish delivers its message to the endpoint in an HTTP request, so a peer could send nothing to an endpoint with another scheme. The library uses the original URL text for delivery and comparisons. | Metadata §2.2.2 | Always |
| Publish an `ArtifactResolutionService` with an `EndpointUrl` and the SOAP binding | Artifact resolution uses a synchronous binding, and SOAP over HTTP is the one the crate implements for it. | Metadata §2.2.2, Bindings §3.6 | `IdpConfigBuilder::artifact_resolution_service`, `SpConfigBuilder::artifact_resolution_service` |
| Write `validUntil` in UTC truncated to whole seconds, and refuse one outside the years 0001 to 9999 | Truncation never extends the validity the caller chose, and the import reads only four-digit years. | Metadata §2.3.2, XML Schema 1.0 Part 2 §3.2.7 | `MetadataLifetime` |
| Refuse duplicate entity IDs when writing a group | `MetadataAggregate` cannot select an unambiguous member for that ID. | Metadata §2.3.1 | `generate_metadata_aggregate` |
| Write `cacheDuration="PT86400S"` on the root when no lifetime is configured | A daily refresh target without a fixed expiration suits metadata generated once at config build. | Metadata §2.3.1, §2.3.2, E94 | `generate_metadata_aggregate` or `metadata_lifetime` on `SpConfigBuilder` and `IdpConfigBuilder` |
| Keep a decryption credential out of the encryption descriptors in SP and IdP metadata | Peers with cached metadata can still encrypt for the old key. Peers that refresh see only the keys still offered for encryption. | Metadata §2.4.1.1, E68 | `Credentials::with_local_decryption_credential` |
| With a crypto provider, load all certificates and check each PEM private key against its certificate. An [external signer](xml-security-algorithms.md#external-signing) proves the match when it signs | Peers use the published certificates to verify signatures and encrypt messages. | Metadata §2.4.1.1 | `SpConfigBuilder::build`, `IdpConfigBuilder::build` |
| Reject an entity or requested attribute with a value that is not `AttributeValue::Text`, such as a null value read from imported metadata | The generators write each value as text, so such a value fails generation instead of being published as an empty string. | MDAttr §2.3, Metadata §2.4.4.2, Core §2.7.3.1.1 | Always |
| Refuse two `subject-id:req` attributes that require different identifiers | The profile sets no rule for a second attribute. Conflicting requirements make `EntityAttributes::subject_id_requirement` fail. | Subject Identifier §3.5.1 | Always |

<a id="metadata-trust"></a>

### Metadata consumer: signed metadata

Code: `src/config/metadata_trust.rs`, `src/config/metadata_signature_shape.rs`, `src/crypto/verify.rs`, `src/config/descriptors.rs`, `src/config/descriptors/aggregate.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Leave a signature that is present unverified, and report no signed metadata | The caller selected `Unverified` after authenticating the document through another channel. | Metadata §4.3.3.2 | `MetadataTrustPolicy::Unverified` |
| Verify a metadata signature only with caller-pinned certificates. A certificate in the document's `ds:KeyInfo` or `KeyDescriptor` is no trust anchor for it | A key that the document publishes proves nothing about who published it, so the trust anchor comes from outside the document. | Metadata §3.1.6 (E91), E69 | `MetadataTrustPolicy::RequireSignature` |
| Process a role's `KeyDescriptor` certificates only if the required root signature verifies | An unauthenticated document could otherwise make the consumer check certificate chains for every published key. | Metadata §4.3.3.2 | Every `MetadataTrustPolicy` that requires a signature |
| Require one signature directly on the root. Only `MetadataAggregate` also accepts one signature directly on each member `EntityDescriptor`. Check each signature against the same pins and its own parent | The caller authorizes the pinned keys to sign the entire federation. A member signature cannot establish trust in the root. | Metadata §3.1.2 | `MetadataTrustPolicy::RequireSignature` |
| Exclude a member whose signature fails verification and report its collapsed entity ID. Keep duplicate IDs ambiguous. Signature placement, reference shape, and resource checks still apply to the entire document | A failed member signature does not invalidate other members covered by the verified root. Callers can detect a partial import. | Metadata §3, §3.1.2 | `MetadataAggregate::excluded_entity_ids` |
| Reject an MD5 or RIPEMD-160 signature or digest algorithm and an RSA signing key under 2048 bits. See [weak algorithms and keys](xml-security-algorithms.md#weak-algorithms-and-keys) | The certificates a verified document publishes are then trusted for its messages, so the trust root must not use weak algorithms. | Metadata §3.1.1 (E81) | `MetadataTrustPolicy::RequireSignatureAllowingWeakAlgorithms` |
| Under a signature-requiring policy, require the signature to cover the aggregate root and reuse that verification for lookups | A member signature cannot authenticate its enclosing groups or sibling members. | Metadata §3.1.2 | `MetadataTrustPolicy::Unverified` when the caller already trusts the entire document |
| Verify a pinned root signature for scope authorization under a certificate the SP pins as a trusted third-party registration authority | It distinguishes the authority's signature from a generic metadata publisher's signature. | Subject Identifier §3.5.2, saml2int SDP-SP17, Metadata §3.1.1–§3.1.6 (E91) | `MetadataTrustPolicy::RequireRegistrationAuthoritySignature` |

### Metadata consumer: entities and roles

Code: `src/metadata/read.rs`, `src/metadata/role.rs`, `src/metadata/description_read.rs`, `src/metadata/description.rs`, `src/config/metadata_trust.rs`, `src/config/descriptors/aggregate.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Import a document with exactly one entity through the single-entity constructors | Those constructors require unambiguous input without searching an aggregate. | Metadata §2.3.1 | Use `MetadataAggregate` for several members |
| Apply [XML Schema whitespace collapse](https://www.w3.org/TR/xmlschema-2/#rf-whiteSpace) to the published `entityID` during typed import and aggregate lookup | Padding does not change the `xs:anyURI` value that identifies the peer. | Metadata §2.2.1, §2.3.2, `entityIDType`, XML Schema Part 2 §4.3.6 | Always |
| Report a malformed additional metadata location only when the caller reads the list. Never fetch the referenced document | A peer can use the entity's roles independently of these references. The application controls retrieval and trust for each document. | Metadata §2.3.2.3, §4.2.1 | `additional_metadata_locations()` |
| Collapse XML whitespace in `NameIDFormat` | An indented `xs:anyURI` identifies the same format as one without indentation. | Metadata §2.4.2, XML Schema Part 2 §3.2.17, §4.3.6 | Always |
| Select the first SP preference whose URI the IdP advertises. Report absent declarations separately from no match | Metadata lists supported formats without ranking them. The caller decides whether to request a match or leave the choice to the IdP. | Metadata §2.4.2, Core §3.4.1.1, E15 | `IdpDescriptor::select_name_id_format` |
| Require the expected `EntityId` to equal the whitespace-collapsed `entityID` character for character, with no URI normalization or case folding | Federations register entity identifiers as opaque strings, so a normalized match could bind the caller to another registered entity. | Metadata §2.3.2, `entityIDType` | Always |
| Require an `md:EntitiesDescriptor` root when loading an aggregate | The aggregate looks up members of a group, and a document whose root is one `EntityDescriptor` has the single-entity import. | Metadata §2.3.1 | `IdpDescriptor::from_metadata_xml`, `SpDescriptor::from_metadata_xml` |
| Refuse an aggregate lookup with no match or several members with the requested ID | Selecting a different member or one of several matches can bind the caller to the wrong keys and endpoints. | Metadata §2.2.1, §2.3.1 | Always |
| Enumerate SAML 2.0 IdPs in document order. Report ambiguous IDs once and apply the named lookup to each candidate | Applications can filter institutions without a second inventory or a separate trust decision. | Metadata §2.3.1, §2.3.2, §2.4.1 | `MetadataAggregate::idp_descriptors` for inspection, `MetadataAggregate::unexpired_idp_descriptors(now)` to skip expired IdPs |
| Require explicit XML resource limits when loading an aggregate | Feeds vary in size and callers choose their parsing budget. | — | `XmlLimits` |
| Read keys, signing flags, `NameIDFormat`, endpoints, and role-level `validUntil` only from role descriptors in the metadata namespace that list `urn:oasis:names:tc:SAML:2.0:protocol`. Refuse an entity with none | A role published for another protocol must not supply keys, flags, or endpoints for SAML 2.0 messages. | Metadata §2.4.1 | Always |
| Read several such roles of one kind together | A key, an endpoint, or an index that only a later role publishes still works. | Metadata §2.3.2 | Always |
| Read `AuthnRequestsSigned` as true when any SAML 2.0 `SPSSODescriptor` sets it. The identity provider then [refuses an unsigned request](web-browser-sso-acceptance.md#identity-provider) | E7 makes the identity provider refuse an unsigned request from a service provider whose metadata sets the flag, and the request does not name a role. | Metadata §2.3.2, §2.4.4, E7 | Always |
| Read `WantAssertionsSigned` as true when any selected `SPSSODescriptor` sets it | An IdP serving these roles together honors each role's request for signed assertions. | Metadata §2.3.2, §2.4.4 | Always |
| Read `WantAuthnRequestsSigned` from the first SAML 2.0 `IDPSSODescriptor` that specifies it | When only a later role publishes the flag, it still applies, like a key or an endpoint that only a later role publishes. | Metadata §2.4.3 | Always |
| Read the first nonblank `errorURL` among selected IdP roles | A later role can supply the support link when an earlier one omits it. Document order breaks ties as for the signing flag. | Metadata §2.4.1 | `IdpMetadata::error_url` |

### Metadata consumer: keys

Code: `src/metadata/key_certificates.rs`, `src/crypto/keys.rs`, `src/flow.rs`, `src/crypto/verify.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Verify a certificate-based message signature with the signing keys of the peer's role. A certificate embedded in the message neither selects nor restricts the key | The sender chooses what the message embeds, so only keys from the peer's metadata authenticate it. | Metadata §2.4.1.1, E69 | Always |
| Reject a message signed with a key that only the peer's other role publishes | Metadata §2.4.1 gives each role the keys the entity uses in that role, so when the two roles run in separate deployments with separate keys, one deployment's key does not authenticate the other's messages. | Metadata §2.4.1 | Always |
| Ignore a `KeyDescriptor` whose `use` is neither value | `KeyTypes` defines no other purpose, so such a key authorizes neither use, and the rest of the role stays usable. | Metadata §2.4.1.1, `KeyTypes` | Always |
| Accept a `KeyDescriptor` that carries a prefixed attribute named `use`, and read its purpose from the unqualified `use` alone. With no unqualified `use`, the key serves both uses, including a key marked `md:use="encryption"` | The key purposes then match those of consumers that read only the unqualified attribute, and the metadata's author chooses its keys either way. | `KeyDescriptorType`, E62 | Always |
| Select the unique public key in a multi-certificate `ds:X509Data` that issued no certificate for another key and that every other key reaches through issuer links. Ignore certificate order | XML Signature §4.4.4 specifies neither certificate order nor a selection method. Each issuer signs the next certificate in the chain. | XML Signature §4.4.4 | Always |
| Reject a multi-certificate `ds:X509Data` at import if no key or several keys qualify | Trusting an issuer or an unrelated key as the peer's key could let its holder sign for the peer or decrypt the peer's messages. | XML Signature §4.4.4, Metadata IOP §2.5.1 | Always |
| Refuse at import a `ds:X509Data` of several certificates when one of them does not load | The certificate that does not load can be the entity certificate, and without it the issuer would become the key. | XML Signature §4.4.4 | Always |
| Refuse at import a `ds:X509Data` of more than 8 certificates | Finding the key can require checking every pair of certificates. The limit bounds that work. | — | Always |
| With a crypto provider, refuse more than 32 certificates in distinct multi-certificate `ds:X509Data` groups across the selected roles per import or aggregate lookup | The total bounds pairwise issuer checks even when a peer publishes many groups. Import reuses the selected key for identical certificate texts in the same order. Single-certificate groups need no issuer checks. | Metadata §2.4.1.1, E68 | Always |
| Read a key from each `ds:X509Data` of a `ds:KeyInfo`, even when they hold different keys | A peer that adds a rollover key in a second `ds:X509Data` keeps working, as with OpenSAML and PySAML2. | XML Signature §4.4 | Always |

OpenSAML
[5.2.3](https://codeberg.org/Shibboleth/java-opensaml/src/tag/5.2.3/opensaml-saml-impl/src/main/java/org/opensaml/saml/saml2/metadata/impl/KeyDescriptorUnmarshaller.java#L54),
ruby-saml
[1.18.0](https://github.com/SAML-Toolkits/ruby-saml/blob/v1.18.0/lib/onelogin/ruby-saml/idp_metadata_parser.rb#L352-L362),
and SimpleSAMLphp
[saml2 5.0.0](https://github.com/simplesamlphp/saml2/blob/v5.0.0/src/XML/md/KeyDescriptor.php#L115)
read only the unqualified `use` and keep the descriptor.

OpenSAML 5.2.3
[`InlineX509DataProvider`](https://codeberg.org/Shibboleth/java-opensaml/src/tag/5.2.3/opensaml-xmlsec-impl/src/main/java/org/opensaml/xmlsec/keyinfo/impl/provider/InlineX509DataProvider.java#L209-L263)
reads one key from each `ds:X509Data`: its sole certificate, one that a hint
such as `X509SubjectName` names, or else its first certificate. Shibboleth SP
xmltooling 3.3.0
[`InlineKeyResolver`](https://codeberg.org/Shibboleth/cpp-xmltooling/src/tag/3.3.0/xmltooling/security/impl/InlineKeyResolver.cpp#L370-L380)
and SimpleSAMLphp 2.4.2
[`SAMLParser`](https://github.com/simplesamlphp/simplesamlphp/blob/v2.4.2/src/SimpleSAML/Metadata/SAMLParser.php#L1175-L1206)
read the first certificate of a `KeyDescriptor`, and PySAML2 7.5.5
[keeps the last one](https://github.com/IdentityPython/pysaml2/blob/v7.5.5/src/saml2/xmldsig/__init__.py#L995-L996)
of each `ds:X509Data`. crewjam/saml 0.5.1
[`getIDPSigningCerts`](https://github.com/crewjam/saml/blob/v0.5.1/service_provider.go#L378-L394)
and ruby-saml 1.18.0
[`certificates`](https://github.com/SAML-Toolkits/ruby-saml/blob/v1.18.0/lib/onelogin/ruby-saml/idp_metadata_parser.rb#L350-L381)
verify with every certificate.

<a id="metadata-endpoint-policies"></a>

### Metadata consumer: endpoints

Code: `src/metadata/sp.rs`, `src/metadata/idp.rs`, `src/metadata/endpoints.rs`, `src/xml/schema_value.rs`, `src/config/descriptors.rs`, `src/config/descriptors/endpoints.rs`, `src/artifact.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Resolve attribute requests only in the role that would receive the assertion | Indices belong to one role. Another role can use the same index for different attributes. | Metadata §2.4.4.1, Core §3.4.1 | `IdentityProvider::attribute_consuming_service` |
| Report an unknown index with the default listed separately | A caller can distinguish an explicit request from a fallback and consult another trusted mapping. | Core §3.4.1, E87 | `AttributeConsumingServiceSelection::UnknownIndex` |
| Fail lookup for missing, invalid or duplicate indices or invalid default flags in that role. Require localized names and named attributes and check boolean flags on the selected service. Import stays unchanged | Skipping malformed entries could change the selection or lose an attribute requirement. | Metadata §2.4.4.1, §2.4.4.2 | `IdentityProvider::attribute_consuming_service` |
| Collapse XML whitespace in `Binding` and `Location`, and in `ResponseLocation` on logout and name identifier management services | Padding an `xs:anyURI` changes neither the binding nor the endpoint address. | Metadata §2.2.2, XML Schema Part 2 §3.2.17, §4.3.6 | Always |
| List every matching SSO and logout endpoint with a nonempty location in document order, including repeats | A later URL can receive a message. Repeated request URLs can have different response URLs. | Metadata §2.2.2, E41 | `single_sign_on_locations`, `single_logout_services` |
| Ignore surrounding XML whitespace in `index` and `isDefault` on artifact resolution and assertion consumer services | Padding changes neither the integer index nor the boolean flag. | Metadata §2.2.3, XML Schema Part 2 §4.3.6 | Always |
| Select a default `AssertionConsumerService` within one SAML 2.0 `SPSSODescriptor`: the first one that publishes the binding | E37 defines the default within one role, and Metadata §2.3.2 leaves the choice among roles undefined. | Metadata §2.2.3, §2.3.2, E37 | Always |
| For an `AssertionConsumerServiceIndex`, take the first match in document order within each selected `SPSSODescriptor`, across all bindings | The index names an endpoint. Choosing it before checking the binding keeps the response binding and `isDefault` from changing the destination. | Core §3.4.1, Metadata §2.2.3 | Always |
| Refuse an index that more than one selected `SPSSODescriptor` publishes | The request names the index but not the role, so a guessed endpoint could receive an assertion the requester did not route there. | Core §3.4.1, Metadata §2.2.3, §2.3.2 | Always |
| Refuse the import when an `AssertionConsumerService` of a selected SP role or an `ArtifactResolutionService` of a selected IdP role has no `Binding`, no `Location` or an empty one, no `index` or one that is not an integer, or an `isDefault` that is not an `xs:boolean` | Reading such an endpoint leniently or skipping it could change which endpoint the default and index lookups select. | Metadata §2.2.2, §2.2.3, E37 | Always |
| Import such an endpoint when its `Binding` is empty, its `Binding` or `Location` holds only whitespace, or its `index` is an integer outside 0 to 65535. An assertion consumer service reads such an `index` as none, and the artifact resolution accessors refuse such an `index` | The rest of the peer's metadata stays usable, and a lookup reads such an endpoint without the value, skips it, or refuses it. | Core §1.3.2, Metadata §2.2.2, §2.2.3 | Always |
| Import an `AssertionConsumerService` whose `Binding` the crate does not support, and skip it in a lookup by binding or URL | This keeps other endpoints usable when a peer publishes an unknown binding. Browser SSO also skips the separate [PAOS consumer](ecp.md#provider-metadata). | Metadata §2.2.2, §2.2.3 | Always |
| Look up an artifact's `EndpointIndex` in each selected `IDPSSODescriptor`, and refuse an index that more than one of them publishes | The artifact names its issuer and index but not the role, so a guessed role could receive an `ArtifactResolve` for an artifact it did not issue. | Metadata §2.2.3, §2.3.2, Bindings §3.6.4 | `IdpMetadata::artifact_resolution_service`, `IdpDescriptor::artifact_resolution_service` |
| Reject duplicate `ArtifactResolutionService` indexes within one `IDPSSODescriptor`. The accessors then return no endpoint of that entity | Metadata §2.2.3 makes an `index` unique within one role so that a message can name the endpoint by it, and an `EndpointIndex` that names two endpoints would leave the `ArtifactResolve` destination to a guess. | Metadata §2.2.3 | `IdpMetadata::artifact_resolution_services`, `IdpMetadata::artifact_resolution_service`, `IdpDescriptor::artifact_resolution_service` |
| Return an `ArtifactResolutionService` whose `Binding` or `Location` is empty after whitespace collapse. Artifact resolution refuses only an artifact that selects it | A peer that publishes one such endpoint still has its artifacts resolved at its other endpoints. | Core §1.3.2, Metadata §2.2.2 | `IdpMetadata::artifact_resolution_services` |
| Return a selected endpoint as an `EndpointUrl`. The accessor rejects non-HTTP(S) URLs, control characters and surrounding whitespace after XML whitespace collapse | The library uses the original text in HTTP redirects and endpoint comparisons. Metadata §2.2.2 and §2.2.3 use `anyURI` without that restriction. | Metadata §2.2.2, §2.2.3 | Always |

[Shibboleth SP 3.6.0](https://codeberg.org/Shibboleth/cpp-sp/src/tag/3.6.0/shibsp/binding/impl/ArtifactResolver.cpp)
looks up the artifact's index only in the first `IDPSSODescriptor` that is
currently valid and supports SAML 2.0, a role it takes from
[OpenSAML-C 3.3.1](https://codeberg.org/Shibboleth/cpp-opensaml/src/tag/3.3.1/saml/saml2/metadata/Metadata.h#L594).

[SimpleSAMLphp 2.3.5](https://github.com/simplesamlphp/simplesamlphp/blob/v2.3.5/src/SimpleSAML/Metadata/SAMLParser.php#L545-L546)
reads only the first `SPSSODescriptor` that supports SAML 2.0, and its
[identity provider](https://github.com/simplesamlphp/simplesamlphp/blob/v2.3.5/modules/saml/src/IdP/SAML2.php#L198-L253)
looks up the `AssertionConsumerServiceIndex` and the default for a
`ProtocolBinding` in that role.
[OpenSAML 5.1.3](https://codeberg.org/Shibboleth/java-opensaml/src/tag/5.1.3/opensaml-saml-impl/src/main/java/org/opensaml/saml/common/binding/impl/SAMLMetadataLookupHandler.java#L181)
also resolves a single role descriptor for the peer.

### Metadata consumer: validity

Code: `src/metadata/validity.rs`, `src/metadata/role.rs`, `src/config/descriptors.rs`, `src/config/descriptors/aggregate.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Bound all roles of one kind by the earliest `validUntil` of them | The descriptor reads those roles together. | E76 | Always |
| Report the document root deadline separately from the effective role deadline | Operators can alert before a selected peer expires even when the aggregate remains valid. | E76, E94 | `root_valid_until` on aggregates and descriptors, `effective_valid_until` on descriptors |
| Cap the refresh deadline at the effective `validUntil` and treat nonpositive durations as due on retrieval | A caller can schedule an earlier fetch without extending validity. | E94 | `refresh_at` and `deadlines` |
| Return an error for malformed durations or deadlines the platform cannot represent exactly, including fractions finer than nanoseconds | Rounding up could delay a refresh. Import and expiry checks remain independent. | XML Schema Part 2 §3.2.6 | `refresh_at` and `deadlines` |
| Require an `xs:dateTime` value with an explicit timezone | A value that is not an `xs:dateTime` names no instant, and XML Schema 1.0 §3.2.7.4 leaves the order of a value without a timezone against an instant indeterminate, so neither decides the expiry. | XML Schema 1.0 Part 2 §3.2.7.1, §3.2.7.4 | Always |
| Of schema-valid years, accept only local years 0001 to 9999, including after midnight rollover. Reject a leap second outside the last minute of a UTC month | The RFC 3339 parser the library uses reads four-digit years and accepts a leap second only in that minute. | XML Schema 1.0 Part 2 §3.2.7.1 | Always |
| Refuse metadata whose root element has no `validUntil`, or one more than a caller-chosen interval after the caller's time. A `validUntil` below the root does not count | It implements saml2int SDP-MD03, which bounds how long a captured document stays usable after a key revocation. | Metadata §2.3.1, §2.3.2, saml2int SDP-MD03 | `require_root_valid_until` on `MetadataAggregate`, `IdpDescriptor`, `SpDescriptor` |

### Metadata consumer: entity attributes and scopes

Code: `src/metadata/entity_attributes.rs`, `src/model/attributes.rs`, `src/metadata/registration_info.rs`, `src/metadata/bound_extensions.rs`, `src/metadata/scope.rs`, `src/model/attribute_value.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Ignore `EntityAttributes` in a role descriptor's `Extensions` or nested in another extension element | MDAttr §2.3 leaves its meaning undefined outside the `Extensions` of an entity or group. | MDAttr §2.3 | Always |
| Match a well-known entity attribute by its `Name` with the URI `NameFormat`, no `NameFormat`, or `unspecified`, and ignore `FriendlyName` | Core §2.7.3.1 gives an absent `NameFormat` the unspecified meaning, and the Shibboleth `EntityAttributes` predicate matches such an attribute. | RFC 8409 §§3.1, 4.1, Identity Assurance §3.3, Subject Identifier §3.5.1 | Always |
| Include the values that an enclosing `EntitiesDescriptor` binds | RFC 8409 §3.1 defines the attribute only in the entity's own `Extensions`, and MDAttr §2.3 binds a group's attributes to each member. | RFC 8409 §3.1, MDAttr §2.3 | Always |
| Reject a read `subject-id:req` without exactly one value, with a value that is not the text of one of the four, or repeated with a different requirement. Import does not reject it | The profile requires one of four text values. Conflicting attributes leave the reader without a single requirement. | Subject Identifier §3.5.1 | `EntityAttributes::subject_id_requirement` |
| Leave a value that is not text out of `entity_categories`, `entity_category_support`, and `assurance_certifications` | A null or structured value names no category or framework, so the entity is never counted in one that its metadata did not name as text. | RFC 8409 §3.1, §4.1, Identity Assurance §3 | Always |
| Report element content as `AttributeValue::NameId` or `AttributeValue::Structured`, as the [service provider policy](identifiers.md#service-provider-attribute-value-policies) does | A structured entity attribute value keeps its content and stays apart from text. | MDAttr §2.2, Core §2.7.3.1.1 | Always |
| Fail `entity_attributes` for an `AttributeValue` whose `xsi:nil` is not an `xs:boolean`, or is true on an element with content, as the [service provider rule](identifiers.md#service-provider-attribute-values) refuses it. Import does not reject it | Such a value can be read as null or as its content, and either reading guesses which value the publisher meant. | Core §2.7.3.1.1, XML Schema Part 1 §3.3.4 | Always |
| Ignore `RegistrationInfo` in a role descriptor's `Extensions` or nested in another extension element | RPI §2.1 leaves its meaning undefined outside the `Extensions` of an entity or group. | RPI §2.1 | Always |
| When more than one `RegistrationInfo` applies to the entity, read the nearest: the entity's, then the innermost group's, and the first within one `Extensions`. Import does not reject the document | RPI §2.1 rules out more than one but sets no reader behaviour, and OpenSAML Java 5.3.0's registration authority predicate reads the elements in this order. | RPI §2.1 | Always |
| Reject a read of the registrar when `RegistrationInfo` has no `registrationAuthority`. Import does not reject it | The schema requires the attribute, and without it no registrar is named. | RPI §2.1.1 | `Metadata::registration_authority` |
| Return `registrationAuthority` as published, with no whitespace collapse | The schema types it `string`, not `anyURI`. | RPI §2.1.1 | Always |
| Reject a read of the scopes when a `shibmd:Scope` has a child element, a qualified `regexp`, or a `regexp` that is not an `xs:boolean`. Import does not reject it | The scope is the text of the element and the flag says whether that text is a regular expression, so a child or a flag that cannot be read leaves open which scope the publisher declared. | Subject Identifier §3.5.2.1 | `IdpMetadata::scopes`, `IdpDescriptor::scopes`, `SsoSession::scoped_attribute_violations` and `SsoSession::check_attribute_scopes` with `AttributeScopePolicy::RegistrationAuthority` |

<a id="sso-replay-deadlines"></a>

### Service provider: SSO replay

Code: `src/model/sso.rs`, `src/assertion_acceptance.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| For each direct assertion, use its latest UTC bearer deadline, but no later than 24 hours after its own `IssueInstant`. Ignore an unparseable deadline if another parses. Storage fails when the selected assertion has bearer deadlines and none of them parses. Another assertion with no bearer deadline that parses, or whose latest one has passed, takes the selected assertion's deadline | It keeps the identifier at least as long as the confirmation that satisfied the checks, and no longer than the [bearer deadline](web-browser-sso-acceptance.md#bearer-deadline-policies). | Profiles §4.1.4.3 | Always |
| Store nothing and refuse the response when a deadline is more than 48 hours ahead, before skew | One message from a trusted identity provider would otherwise hold cache entries for as long as it chooses, and a full cache refuses every later login. | Profiles §4.1.4.5 | `ReplayPolicy::RequireCache` |
| Commit the response and all assertion keys together in memory. Custom caches can opt into atomic writes | A repeated session assertion must leave no new response key. | — | `ReplayCache::check_and_store_sso` |
| Also store the unqualified `ID` of the `Response` until the earliest of `Conditions@NotOnOrAfter`, the bearer confirmation, and each `SessionNotOnOrAfter`, plus skew | The response follows the [protocol message ID rule](#protocol-message-ids), and the response is not accepted after that deadline. | — | `ReplayPolicy::RequireCache` |
| Store bearer assertion `ID`s for HTTP-POST-SimpleSign with `Signature` or HTTP-Artifact when a cache is supplied | Profiles §4.1.4.5 states the duty for HTTP POST only, and Security considerations §7.1.1.4 defers replay countermeasures to the binding. | Profiles §4.1.4.5 | `ReplayPolicy::RequireCache` |

<a id="protocol-message-ids"></a>

### Receive operations: protocol message IDs

Code: `src/model/validation.rs`, `src/api/idp.rs`, `src/api/sp.rs`, `src/api/slo.rs`, `src/name_id_management.rs`, `src/name_id_management/redirect.rs`, `src/api/name_id_management/redirect.rs`

These rows cover the `ID` of an `AuthnRequest`, a `LogoutRequest`, a
`LogoutResponse`, and an SSO `Response`. The same rules apply to name
identifier management and mapping requests.

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Store a request `ID` only after authentication and every check that refuses it before storage. Store a response `ID` only for `Success`. A message refused or failed before storage is not stored, so its repeat is validated again from the start | An unsigned `ID` stops no replay because anyone can mint a new one, and a refusal changes no state. | — | `ReplayPolicy::RequireCache` |
| Store a `LogoutRequest`, `ManageNameIDRequest`, or `NameIDMappingRequest` `ID` before decrypting its identifier, so an undecryptable request counts as stored. Store the IDs of an SSO response whose assertion matches an `OutstandingLogout` before refusing it | The receiver has read the content and acted on it once, so a repeat must not reach decryption or acceptance again. | Core §3.7.3.1 | `ReplayPolicy::RequireCache` |
| Store the authenticated `AuthnRequest` ID until one microsecond after `IssueInstant` plus `max_age` and the past tolerance. Reject a late write atomically with `ReplayCache::check_and_store_live` | Every delivery has the same deadline. The extra microsecond covers the inclusive upper bound, even when verification delays storage. | — | `ServiceProviderPeer::receive_login(max_age)`, `IdentityProvider::receive_login(max_age)` |
| With a caller-supplied validation context, store the `ID` of an authenticated `AuthnRequest` that `receive_sso` returns, and of a `Success` `LogoutResponse` in `finish_slo`, for `with_replay_retention` | Web Browser SSO and Single Logout require no identifier cache for these messages, so the cache is the caller's choice. | — | `ReplayPolicy::RequireCache` |
| Keep the `LogoutRequest` ID until `NotOnOrAfter` or 24 hours after `IssueInstant`, whichever is earlier, plus skew. The [request expires](single-logout.md#logout-deadline-policies) at the same instant. Without `NotOnOrAfter`, keep it until one microsecond past the inclusive age limit, or for `with_replay_retention` if no limit applies | Single Logout requires no identifier cache, so the cache is the caller's choice. | Core §3.7.1 | `ReplayPolicy::RequireCache` |
| Refuse to store a message without a derived deadline when `with_replay_retention` is unset or zero | The library has no acceptance deadline for such a message, so a default retention could expire while the message is still accepted. | — | `SamlValidationContext::with_replay_retention` |

`finish_slo` and `finish_name_id_management_redirect` borrow the pending
request. The application must use each pending request once. If the store
removes the request before the call, the response needs no cache. If the
store can return the request again, as a client-side session can, cache
the response ID.

<a id="onetimeuse-application-duties"></a>

## Application duties

saml-rs keeps no assertion of its own, and the `ReplayCache` stores only
identifiers. The returned `SsoSession` holds typed values from the consumed
assertion. The library discards the full response XML before returning the
session. The application's `OneTimeUse` duties still apply to those values.

| Duty | Level | Section |
| --- | --- | --- |
| Supply standalone descriptions. Sanitize and encode URLs for their display context and decide which resources to load | Mandatory | MDUI §2.1.3, §2.3 |
| Ask the user to confirm an IdP suggested by discovery hints | Recommended | MDUI §2.2 |
| When caching peer metadata, store the copy and its original retrieval time. Base the next fetch on `cacheDuration`. After a failed refresh, pass the original time to `refresh_at` | Mandatory | Metadata §4.3.1, E94 |
| Set each `namespace` to the XML namespace of the referenced document's root element. When publishing at the well-known location, use `AdditionalMetadataLocation` to describe other entities | Mandatory | Metadata §2.3.2.3, §4.1.1 |
| Give the entity an `entityID` that no other entity in the deployment uses | Mandatory | Metadata §2.2.1 |
| When publishing entity categories, use `http://macedir.org/entity-category` as the attribute `Name`. For category support, use `http://macedir.org/entity-category-support`. Set `AttributeNameFormat::Uri` for both and supply URI values | Mandatory | RFC 8409 §3.1, §4.1 |
| Choose HTTP or HTTPS category and category support URIs that resolve to human-readable definitions | Recommended | RFC 8409 §3.1, §4.1 |
| Under `MetadataTrustPolicy::Unverified`, establish trust in the document through another channel, such as a file the operator provisions, before the import | Recommended | Metadata §4 |
| In a saml2int deployment, pass each scope of the subject identifiers the identity provider issues to `IdpConfigBuilder::scopes` as a `MetadataScope` with `regexp: false` | Mandatory | saml2int SDP-IDP14 |
| In a saml2int deployment, read the service provider's `subject-id:req` with `EntityAttributes::subject_id_requirement` and issue what it requires | Mandatory | saml2int SDP-IDP15 |
| When the identity provider cannot or will not meet that requirement, omit the identifier or answer with an error | Optional | saml2int SDP-IDP16 |
| For HTTP-POST SSO, pass a `ReplayCache` whose storage every node that accepts HTTP-POST responses shares, such as `InMemoryReplayCache` in a single process. It atomically refuses a duplicate bearer assertion `ID` and keeps each key until the `expires_at` it receives | Mandatory | Profiles §4.1.4.5 |
| Do not keep an assertion that carries `OneTimeUse`, or the information it carries in another form, for future use. `SsoSession::is_one_time_use` reports the condition on the consumed assertion only | Mandatory | Core §2.5.1.5 |
| Use an assertion that carries `OneTimeUse` immediately | Recommended | Core §2.5.1.5 |

<a id="not-implemented"></a>

## Not supported

- Publication and resolution through the well-known location or DNS
  (optional, Metadata §4.1 and §4.2). Resolving an incoming entity ID
  could let an unauthenticated sender choose the URL the server fetches.
  Metadata §4.3.3 allows a signature, a signed DNS zone, or TLS to establish
  trust in the document. None establishes federation membership.

  The crate makes no network requests. The application serves the XML
  from `metadata_xml`, fetches peer metadata from a trusted source, and
  passes the document to a descriptor import.
- Trust processing for Metadata §4 publication and resolution: document
  integrity at the publisher (Mandatory, Metadata §4.3.3), a signature on
  each published document (Recommended, Metadata §4.3.3.2), validation of a
  signature present on a resolved document at the consumer (Mandatory,
  Metadata §4.3.3.2), and server-authenticated TLS for retrieval
  (Recommended, Metadata §4, §4.3.3.3). The caller chooses a
  `MetadataTrustPolicy` for the document it fetched.
- `saml:Assertion` in `mdattr:EntityAttributes`, at the publisher and the
  consumer. A relying party that reads one processes it by the Core rules
  (MDAttr §2.3). A publisher signs each one (MDAttr §2.4) and puts none in a
  group's `EntityAttributes` (MDAttr §2.3), both Mandatory. Reading its
  attributes as the entity's would trust a claim whose issuer, signature,
  and conditions the import never checks, because the metadata signature
  shows only that the publisher relayed it. `Metadata::entity_attributes`
  returns none of them. A `MetadataTrustPolicy` that requires a signature
  refuses a document that holds a signed one, under the
  [signature placement policy](#metadata-trust). `Unverified` ignores a signed
  one, and every policy ignores an unsigned one.
- The generators omit `EncryptionMethod` unless the caller supplies methods.
  Algorithm Support §2.3 recommends advertising data encryption and key
  transport or agreement algorithms for asymmetric keys.
  By default, senders ignore peer methods for compatibility with existing
  deployments. This leaves §2.5 unmet. With `RequireCompatible`, both roles
  try only keys whose declarations allow the configured algorithms. A missing
  class imposes no restriction. An unrecognized URI requires explicit matches
  for both classes. A method with parameters cannot establish a match, and a
  missing Algorithm attribute disqualifies the descriptor. The sender keeps
  its local OAEP parameters and cannot verify that the peer supports them
  from a bare URI. If all keys conflict, encryption fails.
- The registration and publication elements `mdrpi:RegistrationInfo`,
  `mdrpi:PublicationInfo`, and `mdrpi:PublicationPath` (RPI §2.1 to §2.3)
  at the publisher, and all of them except `registrationAuthority` at the
  consumer. The generators write none of them, and no API reads the rest.
