# Sign AuthnRequests for identity providers that want them signed

This change affects a service provider that keeps
`AuthnRequestSigningPolicy::DoNotSign`, the default, and calls
`ServiceProvider::start_sso` for an identity provider whose metadata sets
`WantAuthnRequestsSigned`. No code fails to compile.

`start_sso` now returns an unsigned request for that identity provider. In
0.8, it returned `SamlError::Invalid` with
`ERR_METADATA_CONFLICT_REQUEST_SIGNED_FLAG` and built no request.

SAML Metadata §2.4.3, as changed by Approved Errata E7, obliges neither the
service provider to sign the request nor the identity provider to reject an
unsigned one. The identity provider decides what to do with the unsigned
request. When it refuses, the login fails at the identity provider, or
`finish_sso` returns `SamlError::StatusNotSuccess` for its error response.

To sign for these identity providers and send unsigned requests to the
others, set `SignWhenIdpWants`:

```rust
use saml_rs::{AuthnRequestSigningPolicy, SpValidationPolicy};

let mut validation = SpValidationPolicy::default();
validation.authn_request_signing = AuthnRequestSigningPolicy::SignWhenIdpWants;
```

Pass `validation` to `SpConfig::builder(..).validation(..)`. `build()` then
returns `SamlError::MissingKey` without a signing credential.

Remove code that matched the `Invalid` message. To keep the refusal for an
identity provider that you import with `IdpDescriptor::from_metadata_xml`,
read the flag before you call `start_sso`. Parse the descriptor's
`metadata_xml` with `saml_rs::metadata::IdpMetadata::from_xml`, and refuse
when `want_authn_requests_signed` returns `true`. A descriptor from
`MetadataAggregate::idp_descriptor` returns the whole aggregate from
`metadata_xml`. `IdpMetadata::from_xml` refuses an aggregate with more than
one `EntityDescriptor`.

Over HTTP-POST-SimpleSign, the unsigned request is a form without the
`SigAlg` and `Signature` fields.
