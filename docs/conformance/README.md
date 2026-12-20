# Conformance

Each record covers a specific role, flow, and binding. Rule rows list the
requirement, its level, the source section, and any controlling option.
Library policies also state the reason.

- [Approved Errata 05 by correction](approved-errata.md) maps each OASIS correction to the affected roles, records and tests.
- [Validation defaults](https://samlrs.pages.dev/explanation/validation-presets/) lists the settings for `SpValidationPolicy::default()` and `IdpValidationPolicy::default()`.
- [Standards conformance](https://github.com/salasebas/saml-rs/blob/main/docs/standards-conformance.md#find-the-rule) explains how to apply the sources and [when the crate may depart from a requirement](https://github.com/salasebas/saml-rs/blob/main/docs/standards-conformance.md#depart-from-a-requirement).
- The [SOAP envelope rules](artifact-resolution.md#soap-envelope-rules) apply to all supported SOAP exchanges.

## Operations with a selected peer

If you select a peer with `sp.identity_provider(&idp)` or
`idp.service_provider(&sp)`, the same rules apply.

For browser login requests and responses, pass an existing `Inbound` to
`.inbound(input, cache)` or use the method for the binding. Both roles
accept `recipient_endpoint` and `clock_skew` before validation.

- The SP starts login with `login` and finishes it with `finish_login`.
  For IdP-initiated login, use `accept_unsolicited_login`. Both acceptance
  paths take `outstanding_logouts` before you choose a binding.
- The IdP receives a request with `receive_login(max_age)` and answers with
  `respond_login` or `respond_login_refusal`. It starts an unsolicited login
  with `initiate_login`. See [request replay](metadata-and-replay.md#receive-operations-protocol-message-ids).
- For [Enhanced Client/Proxy SSO](ecp.md), the SP calls `start_paos_login`
  and `finish_paos_login`. The IdP calls `receive_paos_login` and
  `respond_paos_login` or `respond_paos_login_refusal`. Both roles receive
  SOAP envelopes directly.
- For HTTP-Artifact, the SP selects `soap` or `signed_soap` on `resolve_artifact`.
  The IdP answers with `answer_artifact_resolve`. The SP checks the login
  response after resolution.
- For assertion retrieval, authenticate and authorize the SP before you select
  it and call `resolve_assertion`. The SP calls `start_assertion_retrieval` on
  the selected IdP and `finish` after GET. Retrieval creates no session.
- For attribute queries, select the authority with `sp.attribute_authority(&aa)`.
  The SP reads its clock at `query` or `query_many` and again at `finish`.
  For a standalone collection, call `AttributeAuthority::query_many` and
  `MultiAttributeQuery::finish` with your own send and receipt times.
- Both roles accept `.inbound(input)` on `receive_logout` and `finish_logout`.
  The SP starts logout with `logout(&session)` or `logout_subject(&subject)`.
  For [asynchronous logout](single-logout.md#asynchronous-single-logout), the SP
  can check `async_logout_support` before calling `async_logout`. The IdP uses
  `receive_logout_with_async` to handle both kinds of request.
- For name identifier mapping, the SP calls `start_name_id_mapping` and then
  `finish`. The IdP selects the authenticated requester and passes the
  target SP to `answer_name_id_mapping`. Only the target can decrypt the result.
- Both roles can change or terminate an identifier over HTTP-Redirect. Use
  `receive_name_id_management`, `respond_name_id_management`, and
  `finish_name_id_management` on the selected peer. Only the IdP supports
  SOAP. It finishes a SOAP exchange with `StartedNameIdManagement::finish`.

## Login with issuer lookup

At a shared URL, call `idp.receive_login(max_age).resolve_with(lookup)` or
`sp.accept_unsolicited_login().resolve_with(lookup)`, then `inbound(input, cache)`.
Both accept `recipient_endpoint` and `clock_skew`. The lookup selects a configured
descriptor before validation. The [SSO acceptance rules](web-browser-sso-acceptance.md)
for `receive_sso_with_resolver` and `accept_unsolicited_sso_with_resolver` apply.
The SP accepts only unsolicited HTTP-POST on this path.

## Records by operation

| Record | Public entry points and scope |
| --- | --- |
| [Request Initiation](request-initiation.md) | `RequestInitiation::from_query`, `RequestInitiation::start_sso` and `SpConfigBuilder::request_initiator` |
| [SSO generation](web-browser-sso-generation.md) | `ServiceProvider::start_sso`. `IdentityProvider::respond_sso`, `respond_sso_refusal`, and `initiate_sso` |
| [SSO acceptance](web-browser-sso-acceptance.md) | `IdentityProvider::receive_sso` and `receive_sso_with_resolver`. `ServiceProvider::finish_sso`, `finish_sso_with_outstanding_logout`, `accept_unsolicited_sso`, and `accept_unsolicited_sso_with_outstanding_logout` with `Inbound::post` or `Inbound::simple_sign`, and `accept_unsolicited_sso_with_resolver` with `Inbound::post` |
| [HTTP-Artifact request](web-browser-sso-artifact.md#request-artifacts) | `ServiceProvider::start_sso_artifact` and `answer_artifact_resolve`. `IdentityProvider::resolve_request_artifact` and `RequestArtifactResolution::finish` |
| [HTTP-Artifact response](web-browser-sso-artifact.md) | `IdentityProvider::respond_sso_artifact`, `respond_sso_refusal_artifact`, and `initiate_sso_artifact`. `ServiceProvider::finish_sso`, `finish_sso_with_outstanding_logout`, `accept_unsolicited_sso`, and `accept_unsolicited_sso_with_outstanding_logout` with `Inbound::artifact` |
| [Enhanced Client/Proxy SSO](ecp.md) | `IdentityProviderPeer::start_paos_login`, `finish_paos_login`, and `finish_paos_login_with_outstanding_logouts` over PAOS. `ServiceProviderPeer::receive_paos_login`, `respond_paos_login`, and `respond_paos_login_refusal` over SOAP |
| [Attribute query](attribute-query.md) | `AttributeAuthority::from_signed_metadata`, `AttributeAuthority::from_metadata_xml`, `AttributeAuthority::query` and `AttributeQuery::finish` over SOAP |
| [Assertion retrieval by URI](assertion-uri.md) | `Outbound::issued_assertion`, `AssertionId::from_uri_query`, `IdentityProvider::resolve_assertion`, `IdentityProviderPeer::start_assertion_retrieval` and `AssertionRetrieval::finish` |
| [Artifact resolution over SOAP](artifact-resolution.md) | `IdentityProvider::issue_artifact` and `answer_artifact_resolve`. `ServiceProvider::resolve_artifact`, `resolve_artifact_with_signed_request`, and `ArtifactResolution::finish` |
| [Single Logout](single-logout.md) | `start_slo`, `receive_slo`, `respond_slo`, `respond_slo_refusal`, and `finish_slo` on both roles, over HTTP-Redirect, HTTP-POST, HTTP-POST-SimpleSign, and [SOAP](single-logout.md#soap-binding). `ServiceProvider::async_slo_support`, `ServiceProvider::start_async_slo`, and `IdentityProvider::receive_slo_with_async` for [asynchronous logout](single-logout.md#asynchronous-single-logout) over HTTP-Redirect, HTTP-POST, and HTTP-POST-SimpleSign |
| [Name identifier management](name-id-management.md) | `IdentityProvider::start_name_id_management`, `receive_name_id_management`, and `respond_name_id_management`, and `StartedNameIdManagement::finish`, over SOAP. `start_name_id_management_redirect`, `receive_name_id_management_redirect`, `respond_name_id_management_redirect`, and `finish_name_id_management_redirect` on both roles |
| [Browser bindings](browser-bindings.md) | `Outbound`, `PostForm::to_html_document`, `Inbound::redirect`, `Inbound::post`, `Inbound::post_pairs`, `Inbound::simple_sign`, `Inbound::simple_sign_pairs`, `Inbound::unverified_relay_state`, `DeliveredArtifact`, `RelayState`, and `Artifact` encoding, shared by every browser flow |
| [Name identifier mapping](name-id-mapping.md) | `IdentityProviderPeer::start_name_id_mapping`, `StartedNameIdMapping::finish`, `ServiceProviderPeer::answer_name_id_mapping` and `IdentityProvider::answer_name_id_mapping` over SOAP |
| [Identity Provider Discovery](identity-provider-discovery.md) | `IdentityProvider::common_domain_cookie`, `ServiceProvider::suggested_idp_from_cookie`, and external discovery |
| [Identifiers](identifiers.md) | `NameId`, `AttributeNameFormat`, `AttributeValue`, [LDAP directory values](identifiers.md#ldap-directory-values), subject identifier attributes, and generated IDs |
| [Metadata and replay](metadata-and-replay.md) | Peer descriptor and aggregate imports, `MetadataTrustPolicy`, and `ReplayPolicy` |
| [XML security algorithms](xml-security-algorithms.md) | `AlgorithmPolicy`, `XmlSignatureProfile`, and signature coverage |
| [XML schema validation](xml-schema-validation.md) | `SchemaValidator` on typed flows and explicit metadata imports |
| [XML input limits and encoding](xml-input.md) | `XmlLimits`, the XML declaration, line ends and attribute-value whitespace, and the character encoding of received XML |
| [Common message fields](common-message-fields.md) | `Consent`, `StatusDetail`, status code depth, and `Extensions` on every typed message |
| [IdP and SP operational modes](idp-sp-operational-modes.md) | Each Conformance operational mode, the Table 2 feature matrix with a status for each role, what blocks each mode, and the exchanges not implemented |
