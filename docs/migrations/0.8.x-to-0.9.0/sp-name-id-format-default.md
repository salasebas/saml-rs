# Configure the NameID format your service provider requests

[How to upgrade from 0.8 to 0.9](README.md)

This change affects a service provider built with `SpConfig::builder` that
configures no NameID format. It used to request and advertise `emailAddress`.
Now its generated metadata has no `NameIDFormat`, and `start_sso` writes a
`NameIDPolicy` without `Format`. `generate_sp_metadata` with an empty
`SpMetadataInput::name_id_formats` also writes no `NameIDFormat` now.
The 0.9 request also takes the new `AllowCreate` default from
[Keep AllowCreate false in AuthnRequests](allow-create-default.md):

```xml
<!-- 0.8 -->
<samlp:NameIDPolicy Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress" AllowCreate="false"/>
<!-- 0.9 -->
<samlp:NameIDPolicy AllowCreate="true"/>
```

The identity provider now issues the format it chooses for the service
provider. Errata E15 binds an identity provider to a requested format other
than `unspecified` or `encrypted`, so the old default made an identity provider
that issues no email identifiers refuse every login. A Shibboleth IdP 5.3.0
with its shipped configuration issues only transient identifiers, so it
answered the old request with `InvalidNameIDPolicy`.

No code fails to compile. Your application must change only if it reads the
`NameID` value as an email address, or as the key of stored accounts that
an identity provider issued in the `emailAddress` format.

## Keep requesting email addresses

Configure the format to request it and publish it in the metadata as before:

```diff
 let config = SpConfig::builder(entity_id, acs)
+    .name_id_format(NameIdFormat::EmailAddress)
     .credentials(credentials)
     .build()?;
```

A direct caller of `generate_sp_metadata` sets
`input.name_id_formats = vec![name_id_format::EMAIL_ADDRESS.into()]` instead.
Publish the regenerated metadata to the identity providers and federations
that import it.

## Identify the user without a requested format

Check which format the identity provider issues before relying on it:

```rust
# use saml_rs::{Attributes, FormField, IdpDescriptor, Inbound, NameId, NameIdFormat, PendingAuthnRequest, SamlValidationContext, ServiceProvider};
# fn link_by_email(email: &str) {}
# fn link_by_name_id(name_id: &NameId) {}
# fn link_by_attribute(attributes: &Attributes) {}
# fn run(sp: ServiceProvider, idp: IdpDescriptor, pending: PendingAuthnRequest, form_fields: Vec<FormField>, validation: SamlValidationContext<'_>) -> Result<(), saml_rs::SamlError> {
let session = sp.finish_sso(&idp, &pending, Inbound::post(form_fields), validation)?;
if let Some(name_id) = session.name_id() {
    match name_id.format() {
        Some(NameIdFormat::EmailAddress) => link_by_email(name_id.value()),
        Some(NameIdFormat::Persistent) => link_by_name_id(name_id),
        _ => link_by_attribute(session.attributes()),
    }
}
# Ok(()) }
```

`link_by_email`, `link_by_name_id`, and `link_by_attribute` come from your
application.

[SSO generation rules](../../conformance/web-browser-sso-generation.md#service-provider-start_sso)
