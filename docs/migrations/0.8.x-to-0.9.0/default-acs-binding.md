# Answer at the default ACS of the selected binding

This change affects an identity provider that sends an unsolicited response,
or answers an AuthnRequest that names no `AssertionConsumerServiceURL`,
`AssertionConsumerServiceIndex`, or `ProtocolBinding`. No code fails to
compile.

saml-rs now takes the default assertion consumer service among the service
provider's endpoints of the binding you select, with the `isDefault` rule of
SAML metadata. Before, it took the default among all the endpoints of the
first SAML 2.0 role, whatever their binding. It returned `SamlError::Invalid`
when that default used another binding or a binding that saml-rs does not
send, such as PAOS.

For example, some service providers list their HTTP-Artifact endpoint first:

```xml
<md:AssertionConsumerService index="1"
    Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Artifact"
    Location="https://sp.example.org/Shibboleth.sso/SAML2/Artifact"/>
<md:AssertionConsumerService index="2"
    Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
    Location="https://sp.example.org/Shibboleth.sso/SAML2/POST"/>
```

```rust
use saml_rs::{IdentityProvider, NameId, RespondSso, SamlError, SpDescriptor, SsoAssertion};
use std::time::SystemTime;

fn initiate(
    idp: &IdentityProvider,
    sp: &SpDescriptor,
    name_id: NameId,
    authenticated_at: SystemTime,
) -> Result<(), SamlError> {
    let response = idp.initiate_sso(
        sp,
        SsoAssertion::new(name_id, authenticated_at),
        RespondSso::post(),
    )?;
    // 0.8: Err(SamlError::Invalid("response binding conflicts with default AssertionConsumerService"))
    // 0.9: posts to https://sp.example.org/Shibboleth.sso/SAML2/POST
    Ok(())
}
```

The Shibboleth IdP, as shipped, answers this service provider at the same
HTTP-POST endpoint.

`respond_sso`, `respond_sso_refusal`, `sso_assertion_location`, and the
artifact variants choose the endpoint the same way. Every call that succeeded
before still uses the same endpoint.

When the service provider publishes no endpoint of the selected binding, the
call now returns `SamlError::MissingMetadata("AssertionConsumerService")`
instead of `SamlError::Invalid`. If you try another response binding after an
error, try it on any error, not only on `SamlError::Invalid`. Such a loop now
answers at the first binding in your order that the service provider
publishes, even when the service provider marks an endpoint of a later
binding with `isDefault="true"`.
