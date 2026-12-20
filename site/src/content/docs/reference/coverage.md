---
title: Coverage
description: SAML 2.0 messages and bindings by role, including the limits of HTTP-Artifact and SOAP.
---

## Messages and bindings

Check the [feature matrix](conformance/idp-sp-operational-modes.md#feature-matrix)
and the binding notes below it for support by role. To configure a browser flow, follow the
[SP login](../guides/service-provider-sso.md#choose-the-request-binding-and-the-response-acs),
[IdP response](../guides/identity-provider-sso.md#choose-a-binding),
[logout](../guides/single-logout.md), or
[NameID management](../guides/name-id-management.md) guide.

## Enhanced Client/Proxy login

Run `cargo run -p saml-rs --example paos` from the repository root.
The [PAOS example](https://github.com/salasebas/saml-rs/blob/main/examples/paos.rs)
configures both endpoints and passes the login through a simulated client.
Browser login defaults stay the same.

Supply transport, peer trust, and replay storage. Check the client's
`Accept` and `PAOS` headers before starting login. Keep the pending request
with that client. For `SamlError::PaosRequestRefused`, call
`respond_paos_login_refusal`. Create a session only after `finish_paos_login`
succeeds. See the [provider rules and limits](conformance/ecp.md).

## Supported SOAP exchanges

The application handles HTTP transport for each exchange.

- **Artifact resolution.** For [request artifacts](conformance/web-browser-sso-artifact.md#request-artifacts), the IdP calls `resolve_request_artifact` and the SP answers over confidential, mutually authenticated SOAP. For response artifacts, the SP calls `resolve_artifact`. The IdP answers with `answer_artifact_resolve`. To establish a session, `finish_sso` requires a signature on the [response or each assertion](conformance/web-browser-sso-artifact.md#service-provider-receipt).
- **Single Logout.** Both roles can initiate logout and answer requests.
- **NameID management.** Only `IdentityProvider` can initiate or answer SOAP requests.
- **[NameID mapping](conformance/name-id-mapping.md).** The SP calls `start_name_id_mapping` on the selected IdP and forwards the encrypted result of `finish` to the target SP. The IdP selects the authenticated requester with `idp.service_provider(&requester)` and calls `answer_name_id_mapping` with the target SP.
- **[Attribute query](conformance/attribute-query.md).** Select `sp.attribute_authority(&aa)` and call `query(subject, name)?` for one attribute or `query_many(subject, &names)?` for several in one SOAP request. Pass the response and the actual channel protection to `query.finish(xml, channel)?`. Use `query.finish_with_fault(xml, channel)?` when you need the SOAP fault code.

## Assertion retrieval by URI

Set `SpValidationPolicy::assertion_signatures` to
`AssertionSignaturePolicy::RequireSigned` and share the SP metadata with the IdP.
If only the response is signed, `issued_assertion()` returns `None`.


Publish the HTTPS endpoint only when your IdP serves it. Keep each signed
assertion in a private store for that issuer. Never replace an entry or reuse
its ID. Delete it at the exclusive deadline, even if nobody requests it.

```rust
use saml_rs::{Credentials, EndpointUrl, IdentityProvider, IssuedAssertion,
              Outbound, SamlError, SsoResponse};
use std::collections::HashMap;
use std::time::SystemTime;

fn provider(keys: Credentials) -> Result<IdentityProvider, SamlError> {
    IdentityProvider::builder("https://idp.example.org")
        .sso_post("https://idp.example.org/login")
        .credentials(keys)
        .assertion_id_request_service(EndpointUrl::try_new("https://idp.example.org/get")?)
        .build()
}

fn retain(store: &mut HashMap<String, IssuedAssertion>,
          login: &Outbound<SsoResponse>, now: SystemTime) -> Result<(), SamlError> {
    store.retain(|_, entry| now < entry.not_on_or_after());
    if let Some(entry) = login.issued_assertion()? {
        if now < entry.not_on_or_after() {
            store.entry(entry.id().as_str().to_owned()).or_insert(entry);
        }
    }
    Ok(())
}
```

Schedule the same expiry sweep independently of login traffic. Authenticate
and authorize the SP before lookup. Parse the raw query with
`AssertionId::from_uri_query` and call
[`idp.service_provider(&sp).resolve_assertion(&id, entry)?`](conformance/assertion-uri.md).
Return 404 for a missing or withheld entry. On success send the XML unchanged
with `entry.headers()`.

At the SP, use a trusted IdP descriptor and the original login session.
Supply a client that performs one mutually authenticated HTTPS GET, refuses
redirects and non-200 responses, bounds download size and time, and returns
the IdP identity authenticated by the channel. Keep URLs and bodies out of
logs and caches.

```rust
use saml_rs::{EntityId, IdpDescriptor, ServiceProvider, SsoSession};

fn retrieve(
    sp: &ServiceProvider, idp: &IdpDescriptor, session: &SsoSession,
    get: impl FnOnce(&str) -> Result<(String, EntityId), Box<dyn std::error::Error>>,
) -> Result<String, Box<dyn std::error::Error>> {
    let request = sp.identity_provider(idp).start_assertion_retrieval(session)?;
    let (body, authenticated_idp) = get(request.url())?;
    request.finish(&body, &authenticated_idp)?;
    Ok(body)
}
```

The SP accepts only the original standalone bytes with a valid assertion
signature. Retrieval never creates or renews a session.

## Metadata and identifiers

Both roles generate descriptors and import peer metadata. [Federation metadata](conformance/metadata-and-replay.md#metadata-documents) can contain many peers. `MetadataAggregate::from_xml` indexes an `EntitiesDescriptor` for lookup by entity ID. With `MetadataTrustPolicy::RequireSignature`, the importer verifies the root against pinned certificates and excludes members whose signatures fail verification.

The [IdP sets the discovery cookie](../guides/identity-provider-sso.md#discovery-cookie).
The [SP can suggest a trusted IdP or use an external chooser](../guides/service-provider-sso.md#choose-an-identity-provider).
The crate neither runs a discovery service nor relays `AuthnRequest` through a common-domain server.

[Identifiers](conformance/identifiers.md) include transient and persistent NameIDs, `subject-id`, and `pairwise-id`. Accepted attributes retain their name format.

## Unsupported profiles

See [unsupported exchanges by role](conformance/idp-sp-operational-modes.md#exchanges-not-implemented).
The crate does not claim full [IdP or SP conformance](conformance/idp-sp-operational-modes.md#exchanges-not-implemented). See [security checks](security.md) and [algorithms by build](conformance/xml-security-algorithms.md) for validation and cryptography limits.

The [conformance records](conformance.md) list the rules for each supported flow.
