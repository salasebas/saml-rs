# Standards conformance

How `saml-rs` reads the OASIS SAML specifications. The
[conformance index](conformance/README.md) lists the records, and the
[record template](conformance/TEMPLATE.md) says what each record section holds.

## Find the rule

Use the sources in this order:

1. **SAML.** The [SAML 2.0 specifications](https://docs.oasis-open.org/security/saml/v2.0/)
   with [Approved Errata 05](https://docs.oasis-open.org/security/saml/v2.0/errata05/os/).
   A schema takes precedence over its listing in prose. A binding or profile
   can narrow or add to Core. For an extension, use its approved publication
   in the [post-2.0 index](https://docs.oasis-open.org/security/saml/Post2.0/).
   A draft of an extension sets no rule. A record cites a later draft of that
   extension next to the approved section only to read text that the approved
   publication leaves unclear, and names it as a draft.
2. **Underlying standards,** where the SAML binding or profile leaves a point
   open: [SOAP 1.1](https://www.w3.org/TR/2000/NOTE-SOAP-20000508/),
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

Read local copies: `scripts/fetch-saml-sources` puts the SAML texts in
`~/.cache/saml-rs/specs`, and each reference at its latest release tag in
`~/.cache/saml-rs/implementations/<name>@<version>`.

A keyword in the SAML text decides. Where the text is unclear, compare the
designs and state the count in the pull request, such as "4 of 6 designs
reject it". Count only the designs that implement the flow, role, and binding
in question. Projects whose behaviour on the point comes from the same code or
design count once: the Shibboleth IdP and SP with OpenSAML, Spring Security
with OpenSAML, SimpleSAMLphp with simplesamlphp/saml2, and python3-saml with
ruby-saml. When two of them differ on the point, count each.

Follow OpenSAML's default behaviour. Take another behaviour only when most of
the other designs take it and the pull request says why OpenSAML's behaviour
is wrong or does not fit this crate. When OpenSAML does not implement the
flow, take the behaviour most of the other designs take. When they split
evenly, ask a council of three independent reviews, each from a different
model provider, and take the option most of them support.

None of these steps makes an uncertain reading a new rejection, and a change
to existing behaviour still needs the direction that
[`AGENTS.md`](../AGENTS.md) asks for.

## Classify the rule

Name the actor (producer, receiver, identity provider, service provider,
metadata publisher or consumer), the direction (generate, accept, validate),
the condition, and the scope (Core, a profile, a binding, a message type). A
keyword alone does not classify a rule.

A rule for one actor creates none for another. A producer `MUST` does not make
a receiver reject the other forms. A receiver rejects only when a schema, a
processing rule, a binding, a profile, or a conformance requirement makes the
input invalid or tells the receiver to reject it. When a rule's condition
holds, apply the rule: a receiver still compares an optional `Destination`
that is present.

## Implement the level

The levels follow the RFC 2119 keywords, as Conformance §1.2 applies them:

- **Mandatory** (`MUST`, `REQUIRED`, `SHALL`, and their negations): enforced
  whenever the condition holds, with no option to disable it, apart from the
  cases in [Depart from a requirement](#depart-from-a-requirement). A required
  rejection returns an explicit `SamlError`.
- **Recommended** (`SHOULD`, `RECOMMENDED`, and their negations): on by
  default, apart from the cases in
  [Depart from a requirement](#depart-from-a-requirement). A deviation is a narrowly named option whose rustdoc states the
  interoperability or security consequence.
- **Optional** (`MAY`, `OPTIONAL`): an intentional API, option, or feature.
- **Library policy**: behaviour the standard leaves open, a rule stricter than
  the standard, or a resource limit. It is never presented as an OASIS
  requirement.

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

The sentence of Core §3.2.1 on a request that a
responder deems invalid is not such a clause. It sets the `Requester` status of
the answer, and leaves that judgement to the responder. When it is unclear
whether a clause sets the level, report the level as an open question.

In Web Browser SSO, a check that a clause names with `MUST` makes the service
provider's rejection of the assertion it relies on Mandatory. These checks
include the signature (Profiles §4.1.4.3, Core §2.3.3), the bearer `Recipient`,
`NotOnOrAfter`, and `InResponseTo` (Profiles §4.1.4.3, E26), the `Conditions`
(Core §2.5.1.1), and replay (Profiles §4.1.4.5). The `MUST` in Profiles
§4.1.4.3 to verify that the assertion is "valid in other respects" names no
check. A defect that only a schema type or a `[Required]` listing states takes
the level of "SHOULD be discarded" in Profiles §4.1.4.3: Recommended.

Scope every claim by role, direction, profile, binding, and feature. Parsing an
element or one step of a flow does not claim the whole profile.

## Depart from a requirement

A departure makes the crate refuse, or turn off by default, a feature that a
Mandatory or Recommended requirement tells it to support. Make one only when
both of these hold:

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
[stricter than the cited section](../CODING_STANDARDS.md#stricter-than-the-cited-section)
asks. When no option restores the feature and its record has a **Support**
row for it, add the **Not supported** item that
[Rows and notes](#rows-and-notes) describes for an unsafe feature.

These are not departures, and they need neither condition:

- An option that a caller selects to refuse a required feature in their own
  deployment, such as `XmlSignatureProfile::StrictRsaSha2`.
  [Stricter than the cited section](../CODING_STANDARDS.md#stricter-than-the-cited-section)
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

A status describes the builds with a crypto provider (`crypto-rustcrypto`,
`crypto-aws-lc`, or `crypto-fips`):

- `Supported`: the crate implements the feature for this actor on every such
  build, for every form that the row names, and meets every Mandatory rule for
  it.
- `Partial`: part is missing. A Mandatory rule is unmet, a binding or a form of
  the message is missing, or a build with a provider lacks it.
- `Not supported`: the crate does not implement the feature and claims nothing
  about it.
- `—`: the specification gives this actor no part in the feature.

A build without a crypto provider makes no cell `Partial`. The record
describes that build in one paragraph before **Support**. An application duty
never makes a feature `Partial`. A record whose behaviour no specification
defines, such as a callback the crate offers, has no **Support** section, and
its rows are library policies.

### Rows and notes

- A row holds one behaviour in about 300 characters. The headings name the
  actor and the API, so the rows do not repeat them.
- `SamlError` variants and the order of checks belong in the rustdoc of the API
  that returns them, not in a record.
- A policy with no known reason says `Reason not recorded.` Report that row as
  an open question instead of extending or defending it.
- A feature that the crate leaves out because supporting it would be unsafe
  gets a **Not supported** item that states the risk and what the crate does
  with the input instead, so that nobody adds it without answering that
  risk.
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
Mandatory rule requires of the role is `Partial` or `Not supported`. Two gaps
lower no cell:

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
   ([coding standards](../CODING_STANDARDS.md#stricter-than-the-cited-section)).
4. Does the change make the crate refuse, or turn off by default, a feature
   that a Mandatory or Recommended requirement tells it to support? Then both
   conditions of [Depart from a requirement](#depart-from-a-requirement) must
   hold.
5. Is a recommendation on by default, and an optional behaviour opt-in?
6. Do focused tests cover the boundary of the rule, accepting and rejecting?
