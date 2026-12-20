# Approved Errata 05 by correction

The [OASIS approved text of 1 May 2012](https://docs.oasis-open.org/security/saml/v2.0/errata05/os/saml-v2.0-errata05-os.odt)
has **85 corrections**, 20 more than the reported 65. Each heading under
Approved Errata counts once, even when it changes several documents.
The introduction explains why proposals can leave holes. E3, E5, E9,
E16, E23, E44, E67, E72, E73 and E80 have no heading. E65 is a status
code correction. Another 25 corrections follow it.

## Scope and outstanding work

These counts describe the index. The linked records define support by role,
binding and provider. A test demonstrates the named case only. A dash means
the row cites no runtime test. No test here proves deployment policy.

| Disposition | Count | Meaning |
| --- | ---: | --- |
| Applied | 45 | The crate implements the rule for the stated scope. The row links a test. |
| Limited | 7 | The crate handles part of the scope. The row identifies the boundary to assess. |
| Caller | 4 | The application owns the decision or action. Tests cover only the crate's part. |
| Excluded | 7 | The correction concerns a feature the crate lacks or a profile OASIS deprecated. |
| Matrix | 3 | The correction identifies which features are required, optional or inapplicable for each role. |
| Text | 19 | The correction clarifies a name, reference, example or description without adding a separate implementation requirement. |

The seven limits concern assertion retrieval (E24), session selection (E26),
key references (E43), algorithms (E50), key formats
(E69), inherited lifetimes (E76) and cache duration syntax (E94).

The seven exclusions cover ECP client discovery (1), authorization decisions (2),
holder of key (1) and the legacy LDAP rules and their XACML example (3).
E53 points to the [replacement X.500/LDAP profile](https://docs.oasis-open.org/security/saml/Post2.0/sstc-saml-attribute-x500-cs-01.pdf).
The [LDAP readers and writers](identifiers.md#ldap-directory-values) follow
§§2.4 and 2.5 of that profile. E39 concerns only the XACML example.
E48 agrees with the replacement on the binary payload.

The index does not establish full conformance. In particular, keep the
[encryption limits](xml-security-algorithms.md) in view when peers use
several key references. For E93, the CBC advice also covers query responses.
The [attribute requester](attribute-query.md) does not implement the issuer's
signing duty. For E65 see also [proxy restrictions](web-browser-sso-acceptance.md)
and [mapping responses](name-id-mapping.md).

## Index

Login covers SP and IdP browser SSO, including POST and Artifact responses.
Browser includes Redirect, POST and Artifact where the operation supports them.
SLO covers both roles over browser bindings and SOAP. Management covers
Redirect at both roles and SOAP at the IdP. [ECP](ecp.md) covers the SP
and IdP over PAOS and SOAP. The enhanced client is separate.
Metadata, identifier, signature and encryption rules span bindings unless
the row narrows the scope. L and T refer to original PDF lines and tables.

| ID | Document and clause | Scope and record | Disposition | Rule and responsibility | Test evidence |
| --- | --- | --- | --- | --- | --- |
| E0 | Core L2660 | [SLO](single-logout.md) | Text | Reason codes point to §3.7.3. | — |
| E1 | Bindings 3.4.3 | [Redirect](browser-bindings.md) | Applied | A query signature covers RelayState when present. | [`flow_conformance_redirect_signature_rejects_mismatched_relay_state`](https://github.com/salasebas/saml-rs/blob/b26e856a3ced11eabf61c060240f6ad12179c1fe/src/tests/flow_conformance.rs#L361) |
| E2 | Bindings 3.6.7 | [Artifact](web-browser-sso-artifact.md) | Applied | Receivers publish delivery URLs. Senders publish indexed SOAP resolution services. | [`shibboleth_resolves_the_indexed_artifact_once`](https://github.com/salasebas/saml-rs/blob/b26e856a3ced11eabf61c060240f6ad12179c1fe/tests/shibboleth.rs#L19) |
| E4 | Bindings 3.6.4 | [Artifact](browser-bindings.md) | Applied | Both ends use type 0x0004. Earlier artifact formats have no mapping. | [`artifact_rejects_a_legacy_type_code_even_at_the_expected_length`](https://github.com/salasebas/saml-rs/blob/b26e856a3ced11eabf61c060240f6ad12179c1fe/tests/typed_bindings.rs#L15) |
| E6 | Core 3.4.1.1 | [Login](web-browser-sso-generation.md) | Applied | An encrypted policy requires the IdP to encrypt the identifier. It leaves the inner format open. Read with E15. | [`respond_sso_refuses_plaintext_for_an_encrypted_name_id_request`](https://github.com/salasebas/saml-rs/blob/b26e856a3ced11eabf61c060240f6ad12179c1fe/tests/authn_request_receipt.rs#L1159) |
| E7 | Metadata 2.4.3 | [Login](metadata-and-replay.md) | Applied | The SP declares request signing. The IdP enforces the SP promise independently of its own request for signatures. | [`unsigned_browser_request_is_rejected_when_sp_metadata_sets_authn_requests_signed`](https://github.com/salasebas/saml-rs/blob/b26e856a3ced11eabf61c060240f6ad12179c1fe/tests/authn_requests_signed.rs#L226) |
| E8 | Core 3.6.3 | [Management](name-id-management.md) | Caller | Log out before termination if needed. Do not request logout afterward. Receivers should keep live sessions. | — |
| E10 | Core 3.7.1 | [SLO](single-logout.md) | Applied | Both roles can omit Reason. Writers check a URI and readers preserve the schema string. | [`typed_slo_preserves_received_reason_as_xml_string_for_both_roles`](https://github.com/salasebas/saml-rs/blob/b26e856a3ced11eabf61c060240f6ad12179c1fe/src/tests/typed_slo/reason.rs#L98) |
| E11 | Conformance 3.2 T2 | [Management](idp-sp-operational-modes.md) | Text | Correct the four management feature labels. | — |
| E12 | Core 3.6, Profiles 4.5 | [Management](name-id-management.md) | Applied | NewID changes the value only. The caller retains the format. | [`identity_provider_changes_and_terminates_an_identifier_with_the_service_provider`](https://github.com/salasebas/saml-rs/blob/b26e856a3ced11eabf61c060240f6ad12179c1fe/src/tests/name_id_management_redirect.rs#L229) |
| E13 | Core 2 | [Authorization authority](idp-sp-operational-modes.md) | Excluded | No authorization decision statements, including Indeterminate. | — |
| E14 | Core 3.4.1.1, 3.6, 3.6.3, Profiles 4.1.4.1 | [Login, management](web-browser-sso-generation.md) | Applied | The SP omits AllowCreate for transient IDs. The IdP caller treats absence as false, ignores it for transient IDs and retires state on termination. Do not manage transient IDs. | [`typed_transient_name_id_omits_allow_create`](https://github.com/salasebas/saml-rs/blob/b26e856a3ced11eabf61c060240f6ad12179c1fe/tests/web_browser_sso_generation.rs#L625) [`typed_models_authn_request_name_id_policy_without_allow_create_is_unspecified`](https://github.com/salasebas/saml-rs/blob/b26e856a3ced11eabf61c060240f6ad12179c1fe/src/tests/typed_models.rs#L1081) |
| E15 | Core 3.4.1.1 | [Login](web-browser-sso-generation.md) | Applied | The IdP enforces requested Core formats and qualifiers with the unspecified and encrypted exceptions. The caller must decline an impossible policy. | [`respond_sso_enforces_the_requested_name_id_format`](https://github.com/salasebas/saml-rs/blob/b26e856a3ced11eabf61c060240f6ad12179c1fe/tests/authn_request_receipt.rs#L1101) |
| E17 | Profiles 4.1.4.2 | [Login](web-browser-sso-acceptance.md) | Applied | The IdP always writes its issuer, required on signed responses or encrypted assertions. With a known IdP the SP tolerates omission and compares values regardless of format. | [`a_success_response_without_an_issuer_is_accepted`](https://github.com/salasebas/saml-rs/blob/b26e856a3ced11eabf61c060240f6ad12179c1fe/src/tests/sso_response_issuer.rs#L223) |
| E18 | Profiles 4.2.2 | [ECP](ecp.md) | Excluded | The enhanced client can select an IdP without a discovery service. | — |
| E19 | Bindings 3.2.2.1, 3.2.3.3 | [SOAP](artifact-resolution.md) | Applied | Responders distinguish SAML status from SOAP faults. The HTTP caller handles transport refusal. | [`soap_fault_is_the_single_body_entry_with_a_qualified_code`](https://github.com/salasebas/saml-rs/blob/b26e856a3ced11eabf61c060240f6ad12179c1fe/src/soap.rs#L992) [`a_malformed_artifact_resolve_is_answered_with_requester_and_stays_outstanding`](https://github.com/salasebas/saml-rs/blob/b26e856a3ced11eabf61c060240f6ad12179c1fe/tests/artifact_resolution/refusals.rs#L60) |
| E20 | Profiles 4.2.6 | [ECP](ecp.md) | Applied | The SP publishes an indexed PAOS consumer. The IdP publishes a SOAP single sign-on service. Both are optional. | [`paos_acs_reserves_its_index_and_leaves_post_as_the_browser_default`](../../tests/paos_metadata.rs), [`soap_sso_is_published_alongside_post`](../../tests/paos_metadata.rs) |
| E21 | Bindings 3.3.3 | [ECP](ecp.md) | Applied | The SP header check requires the client to advertise PAOS version `urn:liberty:paos:2003-08`. | [`ver_attribute_name_must_match_exactly`](../../src/api/paos/protocol.rs) |
| E22 | Profiles 4.2.4.1 | [ECP](ecp.md) | Text | The response header attribute is `AssertionConsumerServiceURL`. | [`enhanced_client_completes_paos_login`](../../tests/paos_sso.rs) |
| E24 | Bindings 3.7 | [IdP and SP, HTTP URI](assertion-uri.md) | Limited | HTTP GET by exact ID for individually signed POST and SimpleSign login assertions. Applications handle transport and retention. No general repository. | [Requester](https://github.com/salasebas/saml-rs/blob/236a59ee3aa7522ee9e8e28761fd68f9faad9853/tests/web_browser_sso_generation/assertion_uri.rs#L229), [responder](https://github.com/salasebas/saml-rs/blob/236a59ee3aa7522ee9e8e28761fd68f9faad9853/tests/web_browser_sso_generation/assertion_uri.rs#L5) |
| E25 | Conformance 3.2 T2,T4, 3.6, 3.7 | [Metadata, authorities](idp-sp-operational-modes.md) | Matrix | Assess optional structures and interoperation separately for each mode. | — |
| E26 | Profiles 4.1.4.2, 4.1.4.3, 4.1.4.5 | [Session selection](web-browser-sso-acceptance.md#service-provider-assertion-selection-and-content-1) | Limited | The IdP issues one bearer assertion. For POST and Artifact the SP checks issuers across assertions and draws one session from one confirmed assertion. Revisit optional aggregation if a deployment needs attributes carried only in a sibling. | [`opensaml_bearer_assertions_supply_only_the_first_session`](https://github.com/salasebas/saml-rs/blob/b26e856a3ced11eabf61c060240f6ad12179c1fe/src/tests/assertion_conditions/sibling_assertions.rs#L264) [`a_second_assertion_with_another_issuer_is_rejected`](https://github.com/salasebas/saml-rs/blob/b26e856a3ced11eabf61c060240f6ad12179c1fe/src/tests/assertion_conditions.rs#L690) |
| E27 | Profiles 4.2.4.3 | [ECP](ecp.md) | Text | The client returns the relay header to the SP in step 7. | [`enhanced_client_completes_paos_login`](../../tests/paos_sso.rs) |
| E28 | Conformance 2 T1 | [All roles](idp-sp-operational-modes.md) | Text | Regroup profile names and message flows. | — |
| E29 | Conformance 3.2 T2 | [IdP, HTTP URI](idp-sp-operational-modes.md) | Matrix | Request by ID and URI binding are optional for the full IdP. See E24 for the implemented subset. | — |
| E30 | Core 6.1 | [XML encryption](web-browser-sso-generation.md) | Applied | Encrypted data replaces plaintext in place. There can be zero sibling keys. The writer embeds the key. | [`requested_encrypted_name_id_is_encrypted_in_the_assertion_subject`](https://github.com/salasebas/saml-rs/blob/b26e856a3ced11eabf61c060240f6ad12179c1fe/src/tests/encrypted_assertion_elements.rs#L314) |
| E31 | Bindings 3.3.5, 3.5.3, 3.6.5, L1397 | [POST, Artifact, URI, ECP](assertion-uri.md) | Text | Clarify absent RelayState, synchronous resolution and exact ID queries without wildcards. Capitalize `RECOMMENDED` in [PAOS security](ecp.md#application-duties). | [`assertion_uri_requires_one_exact_id`](https://github.com/salasebas/saml-rs/blob/b26e856a3ced11eabf61c060240f6ad12179c1fe/tests/web_browser_sso_generation/assertion_uri.rs#L101) |
| E32 | Profiles 4.3.1 | [IdP and SP discovery](identity-provider-discovery.md) | Text | Register the profile and renumber the cookie clauses. | — |
| E33 | Metadata 2.4.3, 2.4.5 to 2.4.7 | [Metadata](metadata-and-replay.md) | Text | Use the Assertion Query/Request protocol name. | — |
| E34 | Metadata 2.4.4.1.1 | [SP metadata](metadata-and-replay.md) | Text | Nest the RequestedAttribute heading. E89 uses the original numbering. | — |
| E35 | Profiles 4.2.4.1, 4.2.4.3 | [ECP](ecp.md) | Applied | The SP sets `responseConsumerURL` to the request's consumer URL. The external client compares it with the IdP's response header. | [`enhanced_client_completes_paos_login`](../../tests/paos_sso.rs) |
| E36 | Core 2.7.4.2 | [Authorization authority](idp-sp-operational-modes.md) | Excluded | No Action namespace processing for authorization decisions. | — |
| E37 | Metadata 2.2.3 | [Metadata](metadata-and-replay.md) | Applied | Choose defaults within a role by endpoint name and namespace. Keep ACS and resolution indexes separate. | [`assertion_consumer_service_follows_indexed_default`](https://github.com/salasebas/saml-rs/blob/b26e856a3ced11eabf61c060240f6ad12179c1fe/src/metadata/sp.rs#L376) |
| E38 | Core 3.7.1, Profiles 4.4.4.1 | [SLO](single-logout.md) | Applied | The SP includes a session index from login. The IdP can omit indexes to target all matching sessions. | [`session_participant_generation_rules_sign_and_require_session_index`](https://github.com/salasebas/saml-rs/blob/b26e856a3ced11eabf61c060240f6ad12179c1fe/tests/single_logout_conformance.rs#L98) |
| E39 | Profiles 8.5.6 | [Attribute issuers and consumers](idp-sp-operational-modes.md) | Excluded | The XACML example moves LDAP Encoding to the value. E53 deprecates the LDAP rules it illustrates. | — |
| E40 | Profiles 3.1 | [Holder of key](web-browser-sso-acceptance.md) | Excluded | No proof of possession of one of the listed keys. See E47 for the attester distinction. | — |
| E41 | Metadata 2.2.2 | [SLO](single-logout.md), [Management](name-id-management.md) | Applied | For browser SLO and Redirect management, SP and IdP send requests to `Location` and responses to the same endpoint's nonempty `ResponseLocation`, else `Location`. Both publish the optional URL for Redirect management and SLO over Redirect, POST or SimpleSign. | [`only_browser_logout_services_publish_a_response_location`](https://github.com/salasebas/saml-rs/blob/6a2cbb327fbd3500ea6203da9b485bb2064dca71/src/metadata/generate/tests.rs#L581), [`logout_response_uses_response_location_and_request_uses_location`](https://github.com/salasebas/saml-rs/blob/6a2cbb327fbd3500ea6203da9b485bb2064dca71/tests/logout_subject_endpoints.rs#L120), [`an_https_peer_endpoint_is_chosen_over_an_earlier_http_one`](https://github.com/salasebas/saml-rs/blob/6a2cbb327fbd3500ea6203da9b485bb2064dca71/src/tests/name_id_management_redirect.rs#L1311), [`redirect_management_uses_each_providers_published_response_url`](https://github.com/salasebas/saml-rs/blob/d68bdbbfdc3d2e5e96f8f1859af2d93cfdedcdd1/src/tests/name_id_management_redirect/response_location.rs#L4) |
| E42 | Conformance 3.2 T4 | [SOAP authorities](idp-sp-operational-modes.md) | Matrix | Exclude queries for other authority types. The crate supports the attribute requester, not an attribute authority responder. | — |
| E43 | Core 6.2, 6.3 | [XML encryption](xml-security-algorithms.md) | Limited | Same-document retrieval is mandatory. Lookup beyond the wrapper requires [authenticated coverage](xml-security-algorithms.md#keys-in-authenticated-content). The first resolved reference wins. Multicast names are recommended and sibling position alone is optional. Neither selects a key. | [`encrypted_id_resolves_a_peer_key_named_by_retrieval_method`](https://github.com/salasebas/saml-rs/blob/b26e856a3ced11eabf61c060240f6ad12179c1fe/src/crypto/enc.rs#L788) |
| E45 | Core 3.3.2.2.1 | [Login](web-browser-sso-generation.md) | Applied | Keep preference order when relevant. The IdP caller ranks strength unless configured. E65 replaces the required subcode. | [`respond_sso_checks_minimum_better_and_maximum_against_the_configured_strengths`](https://github.com/salasebas/saml-rs/blob/b26e856a3ced11eabf61c060240f6ad12179c1fe/tests/authn_context_strengths.rs#L129) |
| E46 | Core 2.5.1.4 | [SP login](web-browser-sso-acceptance.md) | Applied | Match any audience within each restriction and satisfy every restriction. | [`audience_restrictions_accept_alternative_audiences_in_each_group`](https://github.com/salasebas/saml-rs/blob/b26e856a3ced11eabf61c060240f6ad12179c1fe/src/tests/assertion_conditions.rs#L583) [`each_sso_entry_point_rejects_one_unsatisfied_audience_restriction`](https://github.com/salasebas/saml-rs/blob/b26e856a3ced11eabf61c060240f6ad12179c1fe/src/tests/assertion_conditions.rs#L615) |
| E47 | Core 2.4.1.1, Profiles 3.1, 3.3 | [Login](web-browser-sso-acceptance.md) | Applied | A bearer identifier names the attester. The SP does not use it as the subject. No holder-of-key flow or issuance for a separate delegate. | [`the_bearer_identifier_does_not_become_the_session_subject`](https://github.com/salasebas/saml-rs/blob/b26e856a3ced11eabf61c060240f6ad12179c1fe/src/tests/assertion_conditions/subject_identifier.rs#L32) |
| E48 | Profiles 8.2 L1762 | [LDAP attribute issuers](idp-sp-operational-modes.md) | Excluded | Base64 excludes the OCTET STRING wrapper. E53 deprecates this profile. | — |
| E49 | Core 2.7.3.1 | [Attributes](identifiers.md) | Applied | Look up Name and effective NameFormat together. Callers agree on a profile separately. | [`attributes_are_found_by_name_and_name_format`](https://github.com/salasebas/saml-rs/blob/b26e856a3ced11eabf61c060240f6ad12179c1fe/src/tests/identifier_formats.rs#L623) |
| E50 | Conformance 4, 5 | [SP and IdP XML security](xml-security-algorithms.md), [transport](idp-sp-operational-modes.md) | Limited | Only RustCrypto with `crypto-legacy-algorithms` implements all mandatory §4 algorithms. Additional algorithms are optional. The caller owns §5 transport. | [`selected_block_encryption_and_key_transport_round_trip`](https://github.com/salasebas/saml-rs/blob/b26e856a3ced11eabf61c060240f6ad12179c1fe/tests/conformance_algorithms.rs#L851) |
| E51 | Profiles 8.1.4 | [Basic attributes](identifiers.md) | Applied | The datatype reference covers XML Schema Part 2 §3. The IdP writes string types for Basic text values. | [`signed_assertion_preserves_null_empty_and_absent_values`](https://github.com/salasebas/saml-rs/blob/b26e856a3ced11eabf61c060240f6ad12179c1fe/src/tests/attribute_value_content.rs#L412) |
| E52 | Profiles 4.1.4.2 | [Login](web-browser-sso-acceptance.md) | Applied | The IdP sets a bearer deadline. The SP requires it independently of assertion conditions. | [`a_bearer_confirmation_without_not_on_or_after_does_not_confirm_the_assertion`](https://github.com/salasebas/saml-rs/blob/b26e856a3ced11eabf61c060240f6ad12179c1fe/src/tests/assertion_conditions/time_values.rs#L215) |
| E53 | Profiles 8.2 | [LDAP attribute roles](idp-sp-operational-modes.md) | Excluded | The crate implements the [replacement encoding](identifiers.md#ldap-directory-values) separately. | — |
| E54 | Profiles 4.2.3.1 | [ECP](ecp.md) | Applied | The SP recognizes the double-quoted PAOS version and ECP service URN. | [`e54_header_is_accepted`](../../src/api/paos/protocol.rs) |
| E55 | Core 3.6.3, 8.3.7 L3337 to 3339, Profiles 4.5 | [Management](name-id-management.md) | Applied | An SP changes SPProvidedID. An IdP changes NameID. Callers update the affected relationship only. | [`service_provider_changes_and_terminates_an_identifier_with_the_identity_provider`](https://github.com/salasebas/saml-rs/blob/b26e856a3ced11eabf61c060240f6ad12179c1fe/src/tests/name_id_management_redirect.rs#L293) |
| E56 | Profiles 3 | [Login](web-browser-sso-acceptance.md) | Text | Method is an attribute of SubjectConfirmation. | — |
| E57 | Bindings 4 | [All bindings](browser-bindings.md) | Text | Replace the expired SAML MIME citation. | — |
| E58 | Profiles 4.1.6 | [Metadata](metadata-and-replay.md) | Text | Use signing and encryption as key purposes. See E62. | [`itfoxtec_sp_certificates_follow_descriptor_use_even_with_swapped_key_names`](https://github.com/salasebas/saml-rs/blob/b26e856a3ced11eabf61c060240f6ad12179c1fe/tests/metadata_x509data_keys.rs#L60) |
| E59 | Bindings 3.6.5.2 | [Artifact](web-browser-sso-artifact.md) | Applied | The nested message can omit Destination. The SP checks a present login destination against the ACS. Callers protect the artifact and state association. | [`a_signed_artifact_response_may_omit_destination`](https://github.com/salasebas/saml-rs/blob/b26e856a3ced11eabf61c060240f6ad12179c1fe/src/tests/artifact_sso.rs#L895) |
| E60 | Core 2.2.2 | [NameID users](identifiers.md) | Applied | Omitted Format means the SAML 1.1 unspecified URI when matching identifiers. | [`outstanding_logout_with_unspecified_format_rejects_an_assertion_without_format`](https://github.com/salasebas/saml-rs/blob/b26e856a3ced11eabf61c060240f6ad12179c1fe/tests/outstanding_logout.rs#L415) |
| E61 | Core 7.1.2 | [Schema authors](xml-schema-validation.md) | Text | Correct the abstract protocol type list. | — |
| E62 | Metadata 2.4.1.1 | [Metadata](metadata-and-replay.md) | Applied | Use signing keys for signatures and allow them for TLS. Absent use allows both signing and encryption. The caller handles TLS. | [`itfoxtec_sp_certificates_follow_descriptor_use_even_with_swapped_key_names`](https://github.com/salasebas/saml-rs/blob/b26e856a3ced11eabf61c060240f6ad12179c1fe/tests/metadata_x509data_keys.rs#L60) |
| E63 | Profiles 4.3.1 before E32 | [IdP and SP discovery](identity-provider-discovery.md) | Applied | Both session and persistent cookies record past use. Neither proves a live session. | [`persistent_cookie_records_max_age_in_whole_seconds`](https://github.com/salasebas/saml-rs/blob/b26e856a3ced11eabf61c060240f6ad12179c1fe/tests/identity_provider_discovery.rs#L56) [`identity_provider_writes_a_session_common_domain_cookie`](https://github.com/salasebas/saml-rs/blob/b26e856a3ced11eabf61c060240f6ad12179c1fe/tests/identity_provider_discovery.rs#L36) |
| E64 | Security 7.1.1.9 | [Login](web-browser-sso-acceptance.md) | Text | Remove Liberty terminology from the impersonation discussion. | — |
| E65 | Core 3.3.2.2.1, 3.4.1.2, 3.4.1.5.1, 3.8.3 | [Login, SOAP mapping](web-browser-sso-generation.md) | Caller | Return Responder for unmet context or exhausted proxying without direct authentication. Subcodes are optional, including UnknownPrincipal for mapping. No active intermediary flow. | [`typed_api_contract_builds_each_core_second_level_status_code`](https://github.com/salasebas/saml-rs/blob/b26e856a3ced11eabf61c060240f6ad12179c1fe/tests/typed_api_contract.rs#L187) |
| E66 | Metadata L1253 | [DNS publishers](metadata-and-replay.md) | Text | Update the DNSSEC reference to RFC 4035. The caller publishes DNS records. | — |
| E68 | Metadata 2.4.1.1 | [Metadata](metadata-and-replay.md) | Applied | Allow alternate keys of the same purpose for rollover. Receivers try eligible keys. | [`typed_signing_rollover_verifies_both_keys_with_metadata_published_before_the_switch`](https://github.com/salasebas/saml-rs/blob/b26e856a3ced11eabf61c060240f6ad12179c1fe/src/tests/metadata_role_keys.rs#L225) |
| E69 | Metadata 2.4.1.1 | [Metadata](metadata-and-replay.md) | Limited | Metadata mandates no key format. SP and IdP roles exchange X.509 certificates. A KeyName or KeyValue alone supplies no credential. The attribute requester verifies signed replies with X.509 keys from the selected authority role. | [`each_x509data_of_a_signing_key_info_gives_a_key`](https://github.com/salasebas/saml-rs/blob/b26e856a3ced11eabf61c060240f6ad12179c1fe/tests/metadata_x509data_keys.rs#L420) |
| E70 | Profiles 8.3.3.1, 8.4.3.1 | [Attribute roles](idp-sp-operational-modes.md) | Text | Update UUID comparison references to RFC 4122. | — |
| E71 | Profiles 1 | [All profiles](xml-schema-validation.md) | Text | Define the xs prefix. | — |
| E74 | Core, Bindings, Profiles, Metadata, AuthnContext, Conformance, Security references | [XML signatures](xml-security-algorithms.md) | Text | Cite XML Signature Second Edition and drop the stale Core reference. | — |
| E75 | Core 3.4.1.4 | [IdP login](web-browser-sso-generation.md) | Applied | Refuse success if no requested confirmation method matches bearer. A different policy format leaves principal equivalence to the caller. | [`respond_sso_issues_only_the_requested_subject`](https://github.com/salasebas/saml-rs/blob/b26e856a3ced11eabf61c060240f6ad12179c1fe/tests/authn_request_receipt.rs#L1295) |
| E76 | Metadata 2.3.1, 2.3.2, 2.4.1, 2.5 | [Metadata](metadata-and-replay.md) | Limited | Nested bounds may shorten but never extend inherited limits. SP and IdP imports take the earliest `validUntil` and shortest `cacheDuration` across enclosing groups, the entity and selected roles. Neither role processes `AffiliationDescriptor`. | [`the_earliest_of_parent_entity_and_role_takes_precedence`](https://github.com/salasebas/saml-rs/blob/6a2cbb327fbd3500ea6203da9b485bb2064dca71/src/metadata/validity.rs#L298), [`only_the_selected_metadata_path_can_shorten_refresh`](https://github.com/salasebas/saml-rs/blob/6a2cbb327fbd3500ea6203da9b485bb2064dca71/tests/metadata_validity.rs#L299), [`aggregate_expiry_depends_on_the_selected_roles`](https://github.com/salasebas/saml-rs/blob/6a2cbb327fbd3500ea6203da9b485bb2064dca71/tests/metadata_validity.rs#L728) |
| E77 | Metadata 1, 2 | [Metadata](metadata-and-replay.md) | Text | Extensions can describe non-SAML uses. The crate selects SAML roles. | — |
| E78 | Core 8.3.7 | [IdP login](identifiers.md) | Caller | Never reassign a persistent ID to another principal. Storage and reuse belong to the IdP application. | [`stored_persistent_identifier_is_reissued_unchanged`](https://github.com/salasebas/saml-rs/blob/b26e856a3ced11eabf61c060240f6ad12179c1fe/src/tests/identifier_formats.rs#L892) |
| E79 | Core 2.7.2 | [SP login](web-browser-sso-acceptance.md) | Applied | Expose the earliest session deadline. Browser policy checks expiry with skew. The application ends its session. | [`typed_validation_context_repeated_session_applies_skew_after_raw_minimum`](https://github.com/salasebas/saml-rs/blob/b26e856a3ced11eabf61c060240f6ad12179c1fe/src/tests/typed_validation_context.rs#L274) |
| E81 | Core 5.4.1, Metadata 3.1.1 | [XML signatures](xml-security-algorithms.md) | Applied | Algorithm policy and provider support bound the choices. Core and Metadata allow other signatures. The Conformance minimum in E50 still applies. | [`provider_xml_signature_round_trip_uses_sha256`](https://github.com/salasebas/saml-rs/blob/b26e856a3ced11eabf61c060240f6ad12179c1fe/src/tests/provider_regression.rs#L53) |
| E82 | Metadata 2.3.2.2 | [Metadata publishers](metadata-and-replay.md) | Applied | Require a child in each published contact. | [`generation_validates_localized_values_contacts_and_error_uris`](https://github.com/salasebas/saml-rs/blob/b26e856a3ced11eabf61c060240f6ad12179c1fe/tests/metadata_description.rs#L268) |
| E83 | Core 5.4.3, Metadata 3.1.3 | [XML signatures](xml-security-algorithms.md) | Applied | Exclusive canonicalization reduces context dependence. Writers include prefixes used in type values. | [`inclusive_namespaces_name_the_xsi_type_prefixes_on_exclusive_transforms`](https://github.com/salasebas/saml-rs/blob/b26e856a3ced11eabf61c060240f6ad12179c1fe/src/crypto/sign.rs#L737) |
| E84 | Core 3.4.1.1 | [IdP login](web-browser-sso-generation.md) | Applied | An absent or unspecified policy format leaves the choice open. Use the §8.3.1 URI with nameid-format as in E60 despite the missing hyphen in E84. | [`respond_sso_refuses_an_identifier_outside_the_requested_sp_name_qualifier`](https://github.com/salasebas/saml-rs/blob/b26e856a3ced11eabf61c060240f6ad12179c1fe/tests/authn_request_receipt.rs#L1181) |
| E85 | Profiles 4.1.3.5 | [IdP login](web-browser-sso-generation.md) | Applied | Support error delivery when the browser and a trusted return endpoint remain available. | [`unsigned_request_refusal_reaches_an_artifact_acs`](https://github.com/salasebas/saml-rs/blob/b26e856a3ced11eabf61c060240f6ad12179c1fe/tests/authn_requests_signed.rs#L711) |
| E86 | Core 8.3.7 | [IdP login](identifiers.md) | Applied | The generator uses random values. Caller-supplied persistent IDs must obscure the underlying identity. Randomness is one way to do so. | [`generated_transient_and_persistent_identifiers_follow_the_producer_rules`](https://github.com/salasebas/saml-rs/blob/b26e856a3ced11eabf61c060240f6ad12179c1fe/src/tests/identifier_formats.rs#L859) |
| E87 | Metadata 2.4.4 | [SP publishes, IdP reads](metadata-and-replay.md) | Applied | Select the first true default, else the first service without false, else the first service. | [`attribute_service_defaults_and_errors_are_local_to_lookup`](https://github.com/salasebas/saml-rs/blob/b26e856a3ced11eabf61c060240f6ad12179c1fe/src/tests/typed_sso/attribute_services.rs#L298) |
| E88 | Metadata 2.4.4.1 | [SP metadata](metadata-and-replay.md) | Applied | Require localized service names. The SP caller supplies human-readable text. | [`attribute_services_reject_ambiguous_or_incomplete_metadata`](https://github.com/salasebas/saml-rs/blob/b26e856a3ced11eabf61c060240f6ad12179c1fe/src/tests/typed_sso/attribute_services.rs#L141) |
| E89 | Metadata 2.4.4.2 | [SP publishes, IdP reads](metadata-and-replay.md) | Applied | Preserve absent RequestedAttribute NameFormat and match it as unspecified. | [`releases_only_requested_text_authorized_for_each_sp`](https://github.com/salasebas/saml-rs/blob/b26e856a3ced11eabf61c060240f6ad12179c1fe/src/tests/typed_sso/attribute_services.rs#L366) |
| E90 | Bindings 3.1.1, 3.4.5.2, 3.5.5.2, 3.6.5.2, Profiles 4.1.5, new 4.1.6, 4.2.5 | [Browser, ECP](browser-bindings.md) | Caller | Authenticate state, limit redirects to HTTP or HTTPS destinations on an allowlist and encode output. The SP opts into unsolicited login. Protect [ECP relay state](ecp.md#application-duties) separately. | — |
| E91 | Core 5.4.5, Metadata 3.1.5 | [XML signatures](xml-security-algorithms.md) | Applied | Omit Object and reject it when verifying messages or signed metadata. | [`post_response_with_object_is_rejected`](https://github.com/salasebas/saml-rs/blob/b26e856a3ced11eabf61c060240f6ad12179c1fe/tests/signature_object.rs#L155) [`require_signature_rejects_ds_object_even_when_inclusive_canonicalization_is_allowed`](https://github.com/salasebas/saml-rs/blob/b26e856a3ced11eabf61c060240f6ad12179c1fe/src/tests/metadata_trust.rs#L653) |
| E92 | Core L314, 759, 887, 2538 | [Timed exchanges](web-browser-sso-acceptance.md) | Applied | Allow configurable skew for message windows. Metadata validity remains absolute. | [`explicit_clock_skew_replaces_five_minute_default`](https://github.com/salasebas/saml-rs/blob/b26e856a3ced11eabf61c060240f6ad12179c1fe/src/tests/typed_validation_context.rs#L569) |
| E93 | Core 6.2, Profiles 4.1.3.5, 4.1.4.3, 4.2.5, 6.4.2, Security 4.2.2, 4.6 | [XML encryption](xml-security-algorithms.md) | Applied | Prefer integrity protection before CBC decryption. The IdP signs CBC responses. SP acceptance depends on signature policy. Callers secure transport. See [ECP signatures](ecp.md#rules). | [`typed_cbc_response_is_signed_and_only_a_permissive_sp_accepts_it_unsigned`](https://github.com/salasebas/saml-rs/blob/b26e856a3ced11eabf61c060240f6ad12179c1fe/tests/web_browser_sso_generation.rs#L712) |
| E94 | Metadata 4.3.1, 4.3.2 | [Cache duration](metadata-and-replay.md#cache-duration) | Limited | SP and IdP callers must retain retrieval time to apply `cacheDuration` and should attempt refresh by that deadline. Nonpositive durations make refresh due immediately. Deadline calculation rejects malformed or unrepresentable durations. After a failed refresh callers may reuse valid metadata but must stop at the original effective `validUntil`. | [`non_positive_durations_request_immediate_refresh`](https://github.com/salasebas/saml-rs/blob/6a2cbb327fbd3500ea6203da9b485bb2064dca71/src/metadata/refresh.rs#L135), [`malformed_or_unrepresentable_durations_have_no_deadline`](https://github.com/salasebas/saml-rs/blob/6a2cbb327fbd3500ea6203da9b485bb2064dca71/src/metadata/refresh.rs#L143), [`failed_refresh_keeps_the_original_deadlines`](https://github.com/salasebas/saml-rs/blob/6a2cbb327fbd3500ea6203da9b485bb2064dca71/tests/metadata_validity.rs#L354) |

## Reproduce the count

Run from the repository root in Bash. The ODT body headings exclude the
table of contents and cross-references. The comparison keeps duplicates.
Both duplicate lists and the diff should be empty.

```bash
set -euo pipefail
index=docs/conformance/approved-errata.md
tmp=$(mktemp -d)
curl -fsSL https://docs.oasis-open.org/security/saml/v2.0/errata05/os/saml-v2.0-errata05-os.odt -o "$tmp/source.odt"
unzip -p "$tmp/source.odt" content.xml |
  perl -0777 -ne 'while (m{<text:h [^>]*>(.*?)</text:h>}sg) { my $h = $1; $h =~ s/<[^>]+>//g; print "$1\n" if $h =~ /^(E\d+):/ }' |
  sort > "$tmp/source"
awk '/^\| E[0-9]+ / {print $2}' "$index" | sort > "$tmp/index"
wc -l "$tmp/source" "$tmp/index"
uniq -d "$tmp/source"
uniq -d "$tmp/index"
diff -u "$tmp/source" "$tmp/index"
awk -F'|' '/^\| E[0-9]+ / {print $5}' "$index" | sort | uniq -c
```

Run the linked tests with the default provider.

```bash
index=docs/conformance/approved-errata.md
names=$(rg -o '\[`[a-z0-9_]+`\]' "$index" | cut -d'`' -f2 | sort -u | paste -sd '|' -)
cargo nextest run -p saml-rs --locked -E "test(/($names)$/)"
```
