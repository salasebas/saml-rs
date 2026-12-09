# Sign AuthnRequests for identity providers that want them signed

This change affects a service provider that calls `ServiceProvider::start_sso`
for an identity provider whose metadata sets `WantAuthnRequestsSigned`, and
does not set `AuthnRequestSigningPolicy::Sign`. No code fails to compile.

In 0.8, `start_sso` returned `SamlError::Invalid` with
`ERR_METADATA_CONFLICT_REQUEST_SIGNED_FLAG` for that identity provider and
built no request. It now returns a request:

| Policy | Request to that identity provider |
| --- | --- |
| `SignWhenIdpWants`, the new default, with the key of the signature algorithm | Signed |
| `SignWhenIdpWants` without the key | Unsigned |
| `DoNotSign`, the 0.8 `DoNotSignForCompatibility` | Unsigned |

The key is the signing credential, or the HMAC secret for an HMAC algorithm. A
build without a crypto provider has no key it can sign with. Requests to an
identity provider that does not set the flag stay unsigned, as in 0.8. The
service provider metadata still publishes `AuthnRequestsSigned="false"`.

SAML Metadata §2.4.3, as changed by Approved Errata E7, obliges neither the
service provider to sign the request nor the identity provider to reject an
unsigned one. When the identity provider refuses an unsigned request, the
login fails at the identity provider, or `finish_sso` returns
`SamlError::StatusNotSuccess` for its error response.

To sign for these identity providers, give the service provider a signing
credential. To make `build()` return `SamlError::MissingKey` without the key,
sign every request with `Sign`. `Sign` also publishes
`AuthnRequestsSigned="true"`.

```rust
use saml_rs::{AuthnRequestSigningPolicy, SpValidationPolicy};

let mut validation = SpValidationPolicy::default();
validation.authn_request_signing = AuthnRequestSigningPolicy::Sign;
```

Pass `validation` to `SpConfig::builder(..).validation(..)`. To send every
request unsigned, set `AuthnRequestSigningPolicy::DoNotSign` instead.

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
