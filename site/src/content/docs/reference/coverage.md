---
title: Coverage
description: SAML 2.0 messages and bindings by role, including the limits of HTTP-Artifact and SOAP.
---

## Messages and bindings

A service provider (SP) requests sign-in. An identity provider (IdP) issues the response.

| Exchange | Sender | Binding |
| --- | --- | --- |
| [Sign-in request](../guides/service-provider-sso.md) | SP | HTTP-Redirect, HTTP-POST, HTTP-POST-SimpleSign |
| [Sign-in response](../guides/identity-provider-sso.md) | IdP | HTTP-POST, HTTP-POST-SimpleSign, HTTP-Artifact |
| [Single Logout](../guides/single-logout.md) | Either role | HTTP-Redirect, HTTP-POST, HTTP-POST-SimpleSign, SOAP |
| [Change or terminate a NameID](../guides/name-id-management.md) | Either role | HTTP-Redirect. The IdP also supports SOAP |

## Supported SOAP exchanges

The application handles HTTP transport for all three exchanges.

- **Artifact resolution.** The SP calls `resolve_artifact`. The IdP answers with `answer_artifact_resolve`. To establish a session, `finish_sso` requires a signature on the [response or each assertion](conformance/web-browser-sso-artifact.md#service-provider-receipt).
- **Single Logout.** Both roles can initiate logout and answer requests.
- **NameID management.** Only `IdentityProvider` can initiate or answer SOAP requests.

## Metadata and identifiers

Both roles generate descriptors and import peer metadata. [Federation metadata](conformance/metadata-and-replay.md#metadata-documents) can contain many peers. `MetadataAggregate::from_xml` indexes an `EntitiesDescriptor` for lookup by entity ID. With `MetadataTrustPolicy::RequireSignature`, the importer verifies the root against pinned certificates and excludes members whose signatures fail verification.

The IdP creates the [discovery cookie](conformance/identity-provider-discovery.md). Your application sets it. The SP does not read it.

[Identifiers](conformance/identifiers.md) include transient and persistent NameIDs, `subject-id`, and `pairwise-id`. Accepted attributes retain their name format.

## Unsupported profiles

- HTTP-Artifact for sign-in requests or logout messages.
- NameID management over SOAP at the SP, or over HTTP-POST or HTTP-Artifact at either role.
- Authentication, attribute, and authorization decision queries.
- Requests by assertion ID and NameID mapping.
- Enhanced Client/Proxy SSO and its PAOS binding.

The crate does not claim full [IdP or SP conformance](conformance/idp-sp-operational-modes.md#exchanges-not-implemented). See [security checks](security.md) and [algorithms by build](conformance/xml-security-algorithms.md) for validation and cryptography limits.

The [conformance records](conformance.md) list the rules for each supported flow. Run `cargo doc -p saml-rs --open` from the repository root to read the API reference for `main`.
