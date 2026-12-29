# Standards conformance

Use the [conformance index](conformance/README.md) to find the record for
an exchange. Follow the [record template](conformance/TEMPLATE.md) to add one.

## Find the rule

Consult these sources in order.

1. **SAML.** The [SAML 2.0 specifications](https://docs.oasis-open.org/security/saml/v2.0/)
   with [Approved Errata 05](https://docs.oasis-open.org/security/saml/v2.0/errata05/os/).
   A schema takes precedence over its listing in prose. A binding or profile
   can narrow or add to Core. For an extension, use its approved publication
   in the [post-2.0 index](https://docs.oasis-open.org/security/saml/Post2.0/).
   Drafts set no rules. Cite a later draft only to clarify ambiguous approved
   text. Label it as a draft and cite the approved section alongside it.
2. **Underlying standards.** Where the SAML binding or profile leaves a point
   open, consult [SOAP 1.1](https://www.w3.org/TR/2000/NOTE-SOAP-20000508/),
   [XML](https://www.w3.org/TR/xml/),
   [XML Namespaces](https://www.w3.org/TR/xml-names/),
   [XML Schema](https://www.w3.org/XML/Schema),
   [XML Signature](https://www.w3.org/TR/xmldsig-core1/),
   [XML Encryption](https://www.w3.org/TR/xmlenc-core1/), and
   [HTTP semantics](https://www.rfc-editor.org/rfc/rfc9110).
3. **Interoperability profiles.**
   [WS-I Basic Profile 1.1](https://ws-i.org/Profiles/BasicProfile-1.1.html)
   applies as library policy where SOAP 1.1 leaves a choice. The
   [SOAP envelope rules](conformance/artifact-resolution.md#soap-envelope-rules)
   record how SOAP 1.1 and WS-I apply to every supported SOAP exchange. For a
   deployment profile such as
   [saml2int](https://kantarainitiative.github.io/SAMLprofiles/saml2int.html),
   cite the requirement and the setting that adopts it.
4. **Implementations.** For a design or interoperability decision, read how
   maintained projects implement the same flow, role, direction, and binding.
   OpenSAML, with the Shibboleth IdP and SP built on it, is the primary
   reference. An editor of SAML Core maintains it, and the Shibboleth
   Consortium funds it. Each other reference is maintained, and it either
   implements a flow that few others implement or runs in many deployments.
   Cite the code, test, or documentation at the version you read.

   | Reference | Roles | Read it for |
   | --- | --- | --- |
   | OpenSAML Java with the Shibboleth IdP | IdP | Every identity provider decision |
   | OpenSAML C++ with the Shibboleth SP | SP | Every service provider decision |
   | Keycloak | IdP and SP | A Java design outside OpenSAML, with artifact resolution, SOAP logout, and ECP |
   | PySAML2 | IdP and SP | Attribute queries, `AssertionIDRequest`, name identifier management, and ECP |
   | simplesamlphp/saml2 | IdP and SP | A PHP design with the HTTP-Artifact and SOAP bindings |
   | python3-saml with ruby-saml | SP | SSO and logout in many Python and Ruby applications |
   | crewjam/saml | IdP and SP | `HTTP-POST-SimpleSign` and SOAP logout |
   | ITfoxtec.Identity.Saml2 | IdP and SP | A .NET design with the HTTP-Artifact binding and artifact resolution over SOAP |
   | Sustainsys.Saml2 | SP | A second .NET design with artifact resolution over SOAP |
   | node-saml | SP | SSO and logout in many Node.js applications |
   | Spring Security | SP | What its own code decides on top of OpenSAML Java, such as whether it signs an `AuthnRequest` |

Run `scripts/fetch-saml-sources` to read local copies. The script stores SAML
texts in `~/.cache/saml-rs/specs` and each reference at its latest release tag in
`~/.cache/saml-rs/implementations/<name>@<version>`.

SAML keywords take precedence. If the text is unclear, report the comparison
in the pull request, for example, "4 of 6 designs reject it". Count only
designs that implement the relevant flow, role, and binding.

Count projects with shared code or design once unless their behaviour differs
on this point. This applies to OpenSAML with the Shibboleth IdP, Shibboleth SP,
and Spring Security, SimpleSAMLphp with simplesamlphp/saml2, and python3-saml
with ruby-saml.

- Follow OpenSAML's default unless most other designs agree on an alternative
  and the pull request explains why OpenSAML is wrong or unsuitable here.
- If OpenSAML lacks the flow, follow the majority of the other designs.
  For an even split, request three independent reviews from different model
  providers. Follow the majority of reviewers.

An uncertain reading cannot justify a new rejection. Before changing existing
behaviour, seek direction as [`AGENTS.md`](../AGENTS.md) requires.

## Classify the rule

Identify the actor, direction, condition, and scope of each rule. For example,
a producer's `MUST` alone does not require the receiver to reject other forms.
Rejection needs a schema, processing rule, binding, profile, or conformance
requirement that makes the input invalid or directs the receiver to reject it.

Apply a conditional rule whenever its condition holds. For example,
`Destination` can be optional and still require comparison when present.

## Implement the level

Conformance §1.2 applies the RFC 2119 keywords. The Mandatory and Recommended
levels include negated keywords. See [Depart from a requirement](#depart-from-a-requirement)
for exceptions to these two levels.

| Level | Keywords | Implementation |
| --- | --- | --- |
| Mandatory | `MUST`, `REQUIRED`, `SHALL` | Enforce whenever the condition holds, except for the SPID issuer below. Provide no general switch to disable the rule. Return an explicit `SamlError` for a required rejection. |
| Recommended | `SHOULD`, `RECOMMENDED` | Enable by default. Give each deviation a narrowly named option. Document its interoperability or security consequences in rustdoc. |
| Optional | `MAY`, `OPTIONAL` | Provide an explicit API, option, or feature. |
| Library policy | None | Label stricter rules, resource limits, and choices the standard leaves open as library policy. Never attribute them to OASIS. |

The [Italian SPID login profile](../interop/spid/issuer.md) requires one
exception to Core §8.3.6. Only an explicit `spid_issuer()` call may add the
SP's entity ID as `Issuer/@NameQualifier` on an outbound `AuthnRequest`.
This exception does not apply to logout or received messages.

Core §1.1 uses the schema documents and normative text to define the syntax
of assertions and protocol messages. The documents take precedence over
conflicting schema listings. The text can add constraints. We classify
the schema's required output syntax as Mandatory because the producer
controls the XML it writes. This classification does not prescribe how
the producer constructs that XML.

On receipt, a schema constraint or a `[Required]` listing can make input
invalid. A datatype facet defines how to interpret a value. Neither alone
sets the level of a read or rejection. Use the clause that names the check
or tells the receiver how to process the input. Without one, the choice is
library policy, as in [typed receive operations](conformance/xml-schema-validation.md#receiver-typed-receive-operations).

Core §3.2.1 requires a `Requester` status when a responder deems a request
invalid. The responder decides whether the request is invalid. If a clause
leaves the level unclear, report the level as an open question.

In Web Browser SSO, a check that a clause names with `MUST` makes the service
provider's rejection of the assertion it relies on Mandatory. These checks
include the signature (Profiles §4.1.4.3, Core §2.3.3), the bearer `Recipient`,
`NotOnOrAfter`, and `InResponseTo` (Profiles §4.1.4.3, E26), the `Conditions`
(Core §2.5.1.1), and replay (Profiles §4.1.4.5). The `MUST` in Profiles
§4.1.4.3 to verify that the assertion is "valid in other respects" names no
check. If only a schema type or a `[Required]` listing identifies a defect,
rejection is Recommended under "SHOULD be discarded" in Profiles §4.1.4.3.

Scope every claim by role, direction, profile, binding, and feature. Parsing an
element or one step of a flow does not claim the whole profile.

## Stricter than the cited section

When a change rejects a message that the cited section accepts, the pull
request says so in its own sentence: library policy, the section it exceeds,
and why the looser rule cannot be applied. When the section requires the crate
to support what the change rejects by default or on every path, the rejection
is a [departure](#depart-from-a-requirement).

Before you add an option that relaxes such a rule for one deployment, weigh
its interoperability benefit against the protection it gives up.

## Depart from a requirement

A departure means refusing or disabling by default a feature whose support is
Mandatory or Recommended. Both conditions must hold.

- The feature exposes callers to a risk grounded in a primary source or a
  concrete attack. No other check in the crate or a dependency stops the
  risk.
- OpenSAML's default departs from the requirement too. Where OpenSAML does
  not implement the flow, most of the other designs that implement the flow
  depart from the requirement.

Provide an option that restores the requirement when SAML itself states it,
as Conformance §4.2 does for RSA-v1.5 key transport. Also provide one when a
reference design sends the feature or requires it of its peers. The departure
then changes only the default. The requirement's row under **Rules** keeps
its level and names the option. In every other case, the crate refuses the
feature on every path, with no option, as it refuses an XML Encryption
`CipherReference`.

Record the departure as a library policy whose reason names the risk. The
pull request states it as
[stricter than the cited section](#stricter-than-the-cited-section)
asks. When no option restores the feature and its record has a **Support**
row for it, add the **Not supported** item that
[Rows and notes](#rows-and-notes) describes for an unsafe feature.

The following cases fall outside this policy and require neither condition.

- An option that a caller selects to refuse a required feature in their own
  deployment, such as `XmlSignatureProfile::StrictRsaSha2`.
  [Stricter than the cited section](#stricter-than-the-cited-section)
  covers it.
- SAML text or examples that the crate follows over a stricter reading of an
  underlying standard, because SAML comes first in
  [Find the rule](#find-the-rule). For example, the crate writes `SOAPAction`
  bare, as Bindings §3.2.3 does, although the grammar of SOAP 1.1 §6.1.1
  quotes it.
- A required feature that the crate does not implement, also when a request
  to add it was declined. Its record marks it `Partial` or `Not supported`.
  An error for input that needs the feature is part of the gap. Cost can keep
  a gap open, but cost never justifies refusing a feature that the crate
  implements.

## Record it

### Statuses

A status covers builds with `crypto-rustcrypto`, `crypto-aws-lc`, or `crypto-fips`.

| Status | Meaning for this actor |
| --- | --- |
| `Supported` | Every provider build supports all forms in the row and meets every Mandatory rule for them. |
| `Partial` | A Mandatory rule is unmet, a binding or message form is missing, or a provider build lacks the feature. |
| `Not supported` | The crate neither implements the feature nor claims support for it. |
| `—` | The specification gives this actor no part in the feature. |

Describe builds without a crypto provider in one paragraph before **Support**.
Neither those builds nor application duties make a feature `Partial`.
For behaviour outside any specification, such as a callback, omit **Support**
and classify every row as library policy.

### Rows and notes

- A row holds one behaviour in about 300 characters. The headings name the
  actor and the API, so the rows do not repeat them.
- `SamlError` variants and the order of checks belong in the rustdoc of the API
  that returns them, not in a record.
- A policy with no known reason says `Reason not recorded.` Report that row as
  an open question instead of extending or defending it.
- For each feature omitted as unsafe, add a **Not supported** item.
  State the risk and how the crate handles the input.
- A note gives no reason for an implementation choice and does not restate a
  row, its section, or the rustdoc. It links primary sources and code, not
  issues or pull requests.
- Keep a shared rule in one record and link it from each affected flow.
- Split a record when its parts cover flows used independently. When a
  heading moves or changes, keep its old anchor with `<a id="old-anchor"></a>`
  above the new heading.

### Operational modes

[IdP and SP operational modes](conformance/idp-sp-operational-modes.md) has
its own layout. It holds the Conformance Table 2 matrix with each mode's level
and a status for each role, what blocks each mode, and Conformance §§3.3 to 5.
It takes each status from the record that owns the feature and restates none
of that record's rules. A pull request that changes such a status, or its
**Partial support** entry, also updates the cell, the mode counts, and the
blockers there.

<a id="operational-mode-cells"></a>

A feature cell takes the status of the owning record's row for the message on
that binding. It drops to `Partial` only when a form of the message that a
Mandatory rule requires of the role is `Partial` or `Not supported`. The
following gaps leave the cell unchanged.

- An algorithm that some builds with a crypto provider lack, such as a
  `SigAlg` method of Bindings §3.4.4.1. One row outside the matrix holds it.
- A `BaseID` that the requester chose, as the principal of a `LogoutRequest`
  or in the requested `Subject` of an `AuthnRequest` (Core §3.4.1, §3.7.1).
  Neither role issues or accepts an assertion whose `Subject` names one.

## Review checklist

1. Which section, schema declaration, binding, profile, or erratum governs the
   behaviour, and which flow does it affect?
2. Who is obligated, under which condition, to generate, accept, verify, or
   reject?
3. Does the change enforce only that requirement? A stricter receiver rule is
   library policy, stated in its own sentence in the pull request
   ([Stricter than the cited section](#stricter-than-the-cited-section)).
4. Does the change make the crate refuse, or turn off by default, a feature
   that a Mandatory or Recommended requirement tells it to support? Then both
   conditions of [Depart from a requirement](#depart-from-a-requirement) must
   hold.
5. Is a recommendation on by default, and an optional behaviour opt-in?
6. Do focused tests cover the boundary of the rule, accepting and rejecting?
