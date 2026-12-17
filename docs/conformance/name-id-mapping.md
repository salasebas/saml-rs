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

Core §3.8.3 allows an error when the IdP cannot supply an identifier.
Profiles §7.3.2 requires a response even on error. The
[protocol schema](https://docs.oasis-open.org/security/saml/v2.0/saml-schema-protocol-2.0.xsd)
requires a `NameID` or `EncryptedID` even then. The IdP omits both on
refusal. A schema-validating peer can reject this response. Invalid envelopes,
authentication failures and malformed request headers can return local errors
without a protocol response.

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
