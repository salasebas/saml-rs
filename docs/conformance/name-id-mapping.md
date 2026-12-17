# Name identifier mapping

Select the authenticated requester with `idp.service_provider(&requester)`.
Call `answer_name_id_mapping` with the target SP to translate a persistent
identifier. The explicit `IdentityProvider::answer_name_id_mapping` takes both
descriptors and applies the same rules. [Name identifier management](name-id-management.md)
changes or terminates the identifier that two providers share.

Without a crypto provider, the IdP can refuse unsigned requests on the
protected channel. It cannot verify signatures or return a mapped identifier.

## Support

| Feature | Section | Identity provider | Service provider |
| --- | --- | --- | --- |
| Name identifier mapping over SOAP | Core §3.8, Profiles §7 | Partial | Not supported |

### Partial support

The source can be a persistent `NameID` in cleartext or inside an `EncryptedID`
(Core §3.8.1). The IdP requires an explicit persistent `NameIDPolicy` for
another SP. It does not support aliases, affiliations, `BaseID`, extensions
or identifier creation. The deployment configures the endpoint outside
[metadata](metadata-and-replay.md#metadata-documents).

Invalid envelopes, authentication failures and malformed request headers can
return local errors without a protocol response.

### Refusals over SOAP

When the application returns `None` for a denied mapping or an unknown
subject, the IdP returns `Responder` with `InvalidNameIDPolicy` and no
identifier. Core §3.8.3 permits that status. Profiles §7.3.2 requires a
`NameIDMappingResponse` even on error. Bindings §3.2.2.1, as amended by
Approved Errata 05 E19, recommends against SOAP fault codes for SAML errors.

Omitting the identifier violates Core §3.8.2 and the
[protocol schema](https://docs.oasis-open.org/security/saml/v2.0/saml-schema-protocol-2.0.xsd)
because the response must contain either `NameID` or `EncryptedID`. Neither
element allows `xsi:nil`. An empty `NameID` passes the schema, but OpenSAML
Java reads it as a present identifier. It does not identify the requested
principal. Encrypting a placeholder has the same problem.

The checks below used the SAML element from each SOAP response produced by
`answer_name_id_mapping`. The two refusals gave the same result in each check.

| Check | Success | Denied or unknown |
| --- | --- | --- |
| libxml2 2.9.13 with the OASIS protocol schema | Valid | Missing required identifier |
| OpenSAML Java 5.3.0 default parser and unmarshaller | Read `EncryptedID` | Read the error status with both identifier fields unset |
| OpenSAML Java 5.3.0 `SAMLSchemaBuilder` with `strict` false or true | Valid | Missing required identifier |

OpenSAML C++ 3.3.2 also requires exactly one identifier in its schema
validator. Source inspection found no mapping response consumer in
Shibboleth SP 3.6.1 or IdP 5.3.0.

A requester that requires schema validation can fail before it reads the
status. Treat that failure as an invalid response. If the requester can
read the status, authenticate the IdP and check the issuer and
`InResponseTo` before reporting a refusal. Never forward an identifier on
an error. Require `Success` and a single `EncryptedID` for a mapping.

## Rules

Code: `src/api/name_id_mapping.rs`, `src/crypto/enc.rs`

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Authenticate both parties and protect message integrity. Require the request issuer and return the IdP issuer and request ID | Mandatory | Profiles §7.3, §7.4, Core §3.2.2 | Always |
| Return `Requester` for missing or duplicate policy elements or malformed `AllowCreate` | Mandatory | Core §3.2.1, §3.8.1, Profiles §7.3.2 | Always |
| Accept a persistent `NameID` inside `EncryptedID` wherever the IdP accepts the plaintext source | Mandatory | Core §3.8.1, Conformance §3.4 | `Credentials::with_decryption_credential` |
| Include the IdP and target qualifiers in the mapped identifier | Mandatory | Core §8.3.7 | Always |
| Encrypt the mapped identifier for the target SP | Recommended | Core §3.8, Profiles §7.4.2, §7.5 | Always |
| Never disclose a persistent identifier in cleartext to a third provider | Mandatory | Core §8.3.7 | Always |
| Refuse an unavailable mapping with `InvalidNameIDPolicy` | Optional | Core §3.8.3 | Always |

The [SOAP envelope rules](artifact-resolution.md#soap-envelope-rules) apply.

## Library policies

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Require a confidential, mutually authenticated channel with integrity even for signed input | The request can carry a plaintext pseudonym and the response relies on channel authentication | Profiles §7.4 | Always |
| Require both qualifiers on the source identifier to match the IdP and requester | Keep a pseudonym from another provider pair out of the lookup | Core §8.3.7 | Always |
| Check both peers at validation and the target again at issuance | An expired target key must not receive a new identifier | — | Always |
| Require one target SP role | No target endpoint selects a role for encryption | Profiles §7.5 | Always |
| Use the same refusal for an unknown subject and a denied mapping | Keep subject existence private | Core §3.8.3 | Always |
| Store the authenticated request ID before the application decides, even on denial | A repeat must not trigger another lookup during the retention period | — | `ReplayPolicy::RequireCache` with `with_replay_retention` |
| Refuse unreadable sources like denied grants | Keep decryption details and decrypted identifiers private | Core §3.8.3 | Always |

The [decryption policy](xml-security-algorithms.md#decrypter-xmlencryptionpolicy-1)
applies to the source. The [schema validator policy](xml-schema-validation.md#schema-validator-policies)
applies to the decrypted request.

## Application duties

For encrypted input, configure `Credentials::with_decryption_credential` on
the IdP and give the requester the corresponding encryption certificate.
Keep old credentials during key rotation. Plaintext requests need no
decryption key.

Authenticate the requester, supply the actual receiving URL and select trusted
target metadata. Ensure only the target controls its decryption keys.
Authorize each requester, subject and target together. Return only an existing
opaque identifier for that same subject, with no SP-provided alias. Protect
the store and logs. The IdP checks the syntax of `IssueInstant` without an age
limit. A replay cache only protects the configured retention period.
