# Update metadata readers and generators

[Upgrade guide](README.md)

Import the contents of `metadata::sp`, `metadata::idp`, and
`metadata::generate` directly from `saml_rs::metadata`. These submodules
are now private. The compatibility crates re-export the same API.

## Read peer descriptors

Replace `idp.metadata().get_single_sign_on_service(Binding::Post)` with
`idp.single_sign_on_location(SsoRequestBinding::Post)?`. Both descriptors
now hide `metadata()`. Call the methods below directly on the descriptor.

| Old getter | New method | Descriptor argument |
| --- | --- | --- |
| `get_single_sign_on_service` | `single_sign_on_location` | `SsoRequestBinding` |
| `get_assertion_consumer_service` | `assertion_consumer_location` | `SsoResponseBinding` |
| `get_single_logout_service` | `single_logout_location` | `LogoutBinding` |
| `get_single_logout_response_service` | `single_logout_response_location` | `LogoutBinding` |

Descriptor lookups return `Ok(Some(EndpointUrl))` or `Ok(None)` for a missing
endpoint. A selected URL outside absolute HTTP or HTTPS fails at lookup with
`SamlError::Invalid`. SOAP logout responses use the original HTTP exchange.

Call `peer.organization()?`, `peer.contacts()?`, and `peer.name_id_formats()`
directly. Formats now return `Vec<NameIdFormat>` in document order, including
duplicates. XML whitespace collapses before mapping. Unknown values become
`NameIdFormat::Custom`. Use `format.as_uri()` for the normalized string.

## Update raw readers

Remove the extractor argument from `Metadata::parse(xml)`. For custom limits,
replace `parse_with_limits` and both readers' `from_xml_with_limits` calls
with `parse_with_policy` and `from_xml_with_policy`. The default policy has no schema validator. Reuse the
original policy when you reparse a descriptor's XML.

```rust
use saml_rs::{SamlError, XmlLimits, XmlPolicy, metadata::IdpMetadata};

fn read_idp(xml: &str, limits: XmlLimits) -> Result<IdpMetadata, SamlError> {
    let mut policy = XmlPolicy::default();
    policy.limits = limits;
    IdpMetadata::from_xml_with_policy(xml, &policy)
}
```

`IdpMetadata` and `SpMetadata` no longer implement `Deref` to `Metadata`.
Pass `raw.as_metadata()` for a borrowed view of the selected role.
Keep endpoint and signing flag calls on the reader. Raw endpoint getters
use the new names above.

| Before | After |
| --- | --- |
| `get_metadata()` | `metadata_xml()` |
| `get_entity_id()` | `entity_id()` |
| `get_name_id_format()` | `name_id_formats()` |
| `get_support_bindings()` | `single_logout_bindings()` for nonempty logout request locations |
| `is_want_authn_requests_signed()` | `want_authn_requests_signed()` |
| `is_want_assertions_signed()` | `want_assertions_signed()` |
| `is_authn_request_signed()` | `authn_requests_signed()` |
| `get_x509_certificate(use_)` | `x509_certificates(use_).first()` |
| `metadata.export_metadata(path)?` | `std::fs::write(path, metadata.metadata_xml())?` |

`x509_certificates(use_)` borrows a `&[String]` of raw values, including
issuers. Use `.to_vec()` for ownership. For signature checks,
[verify the peer at import](metadata.md).

## Publish metadata

Rename `metadata::SpMetadataConfig` to `metadata::SpMetadataInput` and
`metadata::IdpMetadataConfig` to `metadata::IdpMetadataInput`. Both inputs
are non-exhaustive. Start with `default()` and assign fields.

```rust
use saml_rs::constants::Binding;
use saml_rs::metadata::{Endpoint, SpMetadataInput, generate_sp_metadata};

let mut input = SpMetadataInput::default();
input.entity_id = "https://sp.example.com/metadata".into();
input.assertion_consumer_services = vec![Endpoint::new(Binding::Post, "https://sp.example.com/acs")];
let xml = generate_sp_metadata(&input)?;
Ok::<(), saml_rs::SamlError>(())
```

Append `s` to these field names on reads and writes.

| Input | Old fields |
| --- | --- |
| Both | `name_id_format`, `single_logout_service`, `manage_name_id_service` |
| SP | `assertion_consumer_service` |
| IdP | `single_sign_on_service`, `artifact_resolution_service` |

The crate-root config readers keep their names. Replace
`config.metadata.name_id_format` with `config.metadata().name_id_formats()`.
The builder still appends one format with `name_id_format(format)`.

For publication, replace `metadata::ArtifactResolutionEndpoint` with
`saml_rs::ArtifactResolutionService::new(index, EndpointUrl::try_new(url)?)`.
The URL must use HTTP or HTTPS. The raw reader still returns
`metadata::ArtifactResolutionServiceEndpoint` for any binding.
Resolution requires SOAP.

Remove `elements_order` and imports of `constants::elements_order`, including
`DEFAULT`, `SHIBBOLETH`, and `ONELOGIN`. Both generators use schema order
with `SingleLogoutService` before `NameIDFormat`. Lists preserve input order.
Leave optional lists empty to omit them, including SP `name_id_formats`.

Without an explicit lifetime, the root now has `cacheDuration="PT86400S"`.
This suggests a daily refresh without setting expiry. Override it with
`MetadataLifetime::CacheDuration(duration)` in `lifetime` or `metadata_lifetime()`.

## Handle generation errors at build time

Move error handling from `Saml::sp` and `Saml::idp` to `build()?`.
`ServiceProvider::new` and `IdentityProvider::new` take the built config
and return the provider directly.

- Supply at least one SP assertion consumer service or IdP single sign-on
  service. Otherwise the generator returns `SamlError::MissingMetadata`.
- Use absolute URIs for custom NameID formats and endpoint locations.
  Encode path brackets as `%5B` and `%5D` even if `EndpointUrl` accepts them.
- Give each ACS and each artifact resolution service a unique index within
  its list, from 0 through 65535. Keep `validUntil` in years 0001 through 9999.
- Set `TemplatePolicy` fields `tag_prefix_protocol` and `tag_prefix_assertion`
  to distinct XML NCNames other than `xml` and `xmlns`.
- Give each published contact a company, given name, surname, email address,
  or phone number. Use lowercase ASCII letters in literal IdP scopes to
  match issued identifiers. Regular expressions retain their case.
- Pass X.509 certificates as PEM or base64 DER in `signing_certs` and
  `encrypt_certs`. Omit empty entries. Malformed base64 returns
  `SamlError::Base64`. Empty certificates and other invalid settings return
  `SamlError::Invalid`. With crypto enabled, builders also load certificates
  and check any accompanying private key.
