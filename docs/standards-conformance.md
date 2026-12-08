# Standards conformance

How `saml-rs` reads the OASIS SAML specifications when a change adds or alters
generation, parsing, validation, bindings, profiles, or metadata.

## Find the rule

Use the sources in this order for the flow under review.

1. **SAML.** Start with the [SAML 2.0 index](https://docs.oasis-open.org/security/saml/v2.0/)
   for Core, profiles, bindings, metadata, schemas, and conformance
   requirements. Apply [Approved Errata 05](https://docs.oasis-open.org/security/saml/v2.0/errata05/os/).
   A schema takes precedence over its listing in prose. A binding or profile
   can narrow or add to Core. For an extension, use the applicable approved
   publication in the [OASIS post-2.0 index](https://docs.oasis-open.org/security/saml/Post2.0/).
   Target a draft only for an explicitly experimental feature.
2. **Underlying standards.** Where the applicable SAML binding or profile
   leaves a point open, use the referenced version of the underlying
   specification. Start with the indexes for
   [SOAP 1.1](https://www.w3.org/TR/2000/NOTE-SOAP-20000508/),
   [XML](https://www.w3.org/TR/xml/),
   [XML Namespaces](https://www.w3.org/TR/xml-names/),
   [XML Schema](https://www.w3.org/XML/Schema),
   [XML Signature](https://www.w3.org/TR/xmldsig-core1/),
   [XML Encryption](https://www.w3.org/TR/xmlenc-core1/), and
   [HTTP semantics](https://www.rfc-editor.org/rfc/rfc9110).
3. **Interoperability and deployment profiles.** Apply
   [WS-I Basic Profile 1.1](https://ws-i.org/Profiles/BasicProfile-1.1.html)
   as library policy where SOAP 1.1 leaves a choice and the record gives a
   reason. For a deployment profile such as
   [saml2int](https://kantarainitiative.github.io/SAMLprofiles/saml2int.html),
   cite the specific requirement and identify the setting or deployment that
   adopts it.
4. **Implementations.** For a design or interoperability decision, read how
   maintained projects implement the same flow, role, direction, and binding:
   OpenSAML, Shibboleth, Keycloak, Spring Security, PySAML2, python3-saml,
   simplesamlphp/saml2, crewjam/saml, ruby-saml, and samael. Cite the code,
   test, or documentation at the version you read.

Choose the behaviour that the SAML text and most compared implementations
agree on, and state the count in the pull request, such as "4 of 6
implementations reject it". When they split, ask a council: three independent
reviews of the options, each from a different model provider. Take the option
that most of them support, and record the evidence and the outcome in the pull
request.

The approved HTTP-POST-SimpleSign publication is
[Committee Specification 01](https://docs.oasis-open.org/security/saml/Post2.0/sstc-saml-binding-simplesign-cs-01.html).
The records cite
[Committee Draft 04 §2.5](https://docs.oasis-open.org/security/saml/Post2.0/sstc-saml-binding-simplesign-cd-04.html)
for its clarification of the signature input when RelayState is absent.

### SOAP examples

- Bindings §3.2.2 uses SOAP 1.1. Under §3.2.2.1, the requester must send one
  SAML request as the only element in the `Body`. As amended by E19, the
  responder should send a SAML response or a SOAP fault. A SAML response must
  be the only element in the `Body`.
- SOAP 1.1 §§4.2.2 and 4.2.3 govern which headers a receiver processes in
  the [supported SOAP flows](conformance/artifact-resolution.md#soap-envelope-rules).
- SOAP 1.1 §4 allows namespace-qualified elements after the `Body`. WS-I R1011
  forbids them, and rejecting them is library policy.
- [Bindings §3.2.3](https://docs.oasis-open.org/security/saml/v2.0/saml-bindings-2.0-os.pdf#page=11)
  lets the HTTP requester send the OASIS URI as `SOAPAction` and forbids the
  SAML responder from depending on its value.
  [SOAP 1.1 §6.1.1](https://www.w3.org/TR/2000/NOTE-SOAP-20000508/#_Toc478383528)
  requires the header on requests and quotes a URI value in its grammar.
  saml-rs defaults to the bare URI for interoperability. The SAML examples
  use that form, and
  [Keycloak 26.6.0](https://github.com/keycloak/keycloak/blob/26.6.0/services/src/main/java/org/keycloak/protocol/saml/SamlProtocol.java#L829-L842)
  sends it when the IdP makes a back-channel logout request to an SP.

## Classify the rule

A keyword alone does not classify a rule. Name the actor (producer, receiver,
identity provider, service provider, metadata publisher or consumer), the
direction (generate, accept, validate), the condition under which it applies,
and its scope (Core, a profile, a binding, a message type).

A rule for one actor does not create a rule for another. A producer `MUST`,
`MUST NOT`, or `SHOULD` does not make a receiver reject the other forms. A
receiver rejects only when a schema, a processing rule, a binding, a profile,
or a conformance requirement makes the input invalid or tells the receiver to
reject it. When a rule's condition holds, apply the rule at its stated level: a
receiver still compares an optional `Destination` when it is present.

## Implement the level

Conformance §1.2 applies the RFC 2119 keywords to every SAML V2.0
specification. The first three levels map those keywords to crate behaviour.
The fourth covers what no keyword decides.

- **Mandatory** (`MUST`, `REQUIRED`, `SHALL`, and their negations): every API
  that claims the behaviour enforces the rule whenever its condition holds.
  No policy disables it. A required rejection fails closed with an explicit
  `SamlError`.
- **Recommended** (`SHOULD`, `RECOMMENDED`, and their negations): on by
  default. A deviation is an explicit, narrowly named option that says what it
  allows, and its rustdoc states the interoperability or security
  consequence.
- **Optional** (`MAY`, `OPTIONAL`): an intentional API, option, or feature.
  Naming a capability in the specification does not mean the crate implements
  it.
- **Library policy**: behaviour the standard leaves open, a rule stricter than
  the standard, or a resource limit. It is never presented as an OASIS
  requirement.

A schema constraint or a `[Required]` listing makes input invalid but sets no
level. The level of a rejection comes from the clause that tells the receiver
what to do with invalid input. Profiles §4.1.4.3 says a service provider SHOULD
discard an invalid assertion in Web Browser SSO, so that rejection is
Recommended unless another clause requires it with `MUST`.

Scope every claim by role, direction, profile, binding, and feature. Parsing an
element or one step of a flow does not claim the whole profile.

## Record it

The [conformance index](conformance/README.md) lists the records and their
public entry points. Read the sections that cover the affected flow. The
site publishes the index and records.

A record follows the [record template](conformance/TEMPLATE.md). Its sections
are, in this order:

1. **Support.** Every feature the specification defines for the exchange,
   with one status for each actor.
2. **Partial support.** For each `Partial` feature, what the crate supports
   and what it does not.
3. **Rules.** One row for each behaviour that the specification states and
   the crate performs.
4. **Library policies.** One row for each behaviour the crate adds.
5. **Application duties.** One row for each step of a supported feature that
   the specification asks for and no crate API performs.
6. **Not supported.** What a caller does in place of a feature the crate does
   not implement.

A record that writes `Library policy: <reason>.` in a `Level` cell has not
moved to the template yet, and its rows keep that form until it does. The
records move one at a time, as
[Convert an old-form record](#convert-an-old-form-record) describes.
[IdP and SP operational modes](conformance/idp-sp-operational-modes.md) has
its own layout, because Conformance Table 2 gives each feature a level for
each operational mode. It lists the modes, the Table 2 feature matrix with
each mode's level and a status for each role, what blocks each mode, the
requirements of Conformance §§3.3 to 5, and the exchanges not implemented.
It takes each status from the record that owns the feature and restates
none of that record's rules.

<a id="operational-mode-cells"></a>

A feature cell of that record combines the owning records' rows for the
message on that binding. It takes the status of the row for the message, and
drops to `Partial` only when a form of the message that a Mandatory rule
requires of the role is `Partial` or `Not supported` there. Two gaps lower
no feature cell:

- An algorithm that some builds with a crypto provider lack, such as a
  `SigAlg` method of Bindings §3.4.4.1. One row of the requirements outside
  the matrix holds it.
- A `BaseID` that the requester chose, as the principal of a
  `LogoutRequest` or in the requested `Subject` of an `AuthnRequest` (Core
  §3.4.1, §3.7.1). Neither role issues or accepts an assertion whose
  `Subject` names one.

### Where a behaviour goes

A behaviour that the crate performs is a rule, or a library policy when the
crate adds it. An optional behaviour stays a rule when the caller has to turn
it on, and its `Option` names the setting. A step that the specification asks
of the actor or the deployment, and that no crate API performs, is an
application duty. When the crate builds a value and the application sends or
stores it, building the value is a rule and sending it is a duty:
`common_domain_cookie` builds the cookie, and the application writes it.

A missing part of a feature that the crate implements goes under
**Partial support**. A feature that the crate does not implement has a
`Not supported` cell, whatever its level. It also gets an item under
**Not supported** when the feature is Mandatory, when the caller does
something in its place, or when another document defines it. The item gives
the level and section when the specification sets a level. One item can
cover several cells when it names the actor and each missing feature.

### Support statuses

Take the features from the specification, so that a feature the crate lacks
still has a row. When no specification defines the record's behaviour, as
for a callback that the crate offers, the record has no Support section, and
its rows are library policies.

A status describes the builds that have a crypto provider, whatever their
provider and feature flags.
[Builds without a crypto provider](#builds-without-a-crypto-provider) says
how a record describes the others.

- `Supported`: the crate implements the feature for this actor, on every
  build with a crypto provider and for every form of the feature that the
  row names, and every Mandatory rule for it holds.
- `Partial`: the crate implements only part of what the row names. A
  Mandatory rule is unmet, a binding or a form of the message is missing, or
  a build with a crypto provider lacks it because of its provider or feature
  flags. The record says which under **Partial support**.
- `Not supported`: the crate does not implement the feature and claims
  nothing about it.
- `—`: the specification gives this actor no part in the feature.

A record uses more than one Support table when its exchanges have different
actors. Two `Partial` cells can link to one entry when one gap explains both.

A duty that only the application can perform does not make a feature
`Partial`. Record it under **Application duties**.

[IdP and SP operational modes](conformance/idp-sp-operational-modes.md)
copies the statuses of the features that Conformance lists. A pull request
that changes such a status, or what its Partial support entry says is
missing, updates that record too: the cell, the mode counts, and what blocks
each mode.

#### Builds without a crypto provider

A build without a crypto provider enables none of `crypto-rustcrypto`,
`crypto-aws-lc`, and `crypto-fips`, as with `--no-default-features` alone.
It signs, verifies, encrypts, and decrypts nothing. A record that has a
feature such a build lacks describes the build once, in one paragraph
between the normative text and **Support**. The paragraph starts with "The
statuses hold on builds with a crypto provider." In at most two more
sentences, it says what the build cannot do in the record's flows and what
the public APIs return or refuse there.

A difference between builds that have a crypto provider makes a cell
`Partial`. The build without one makes no cell `Partial`, and no
**Partial support** entry describes it:

- RSAwithSHA1 in an XML signature is `Partial`, because `crypto-fips`
  neither signs nor verifies it.
- AES-128-CBC and AES-256-CBC are `Supported`, because every crypto
  provider encrypts and decrypts them. The build without one does neither.

### Rule rows

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| What the crate does | `Mandatory`, `Recommended`, or `Optional` | The section, erratum, or schema type that states the rule | The option that changes it, or `Always` |

Group the rows under one ``### <Actor>: `<public_api>` `` heading for each
actor and API. When the rows apply to every operation of a kind, name the
kind in place of the API, as in
`### XML processor: browser binding receive operations`. A level-four topic
heading can split a long actor section.

### Library policy rows

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| What the crate does | One sentence: what the policy protects or keeps working | The section that the policy exceeds or that leaves the point open, or `—` | The option that changes it, or `Always` |

The reason fits a policy in either direction. A policy stricter than the
specification says what the looser input would break: an IP address has no
subdomains, so it cannot scope a common domain. A policy that takes the
looser path where the specification leaves the behaviour open says what
keeps working: skipping one invalid stored entry keeps the rest of the
history.

Group the policies under the same ``### <Actor>: `<public_api>` `` headings as
Rules. Add a heading of that form for an actor or API that has policies and
no rules. One table with no heading is enough when the record has one actor
and one API, or when each policy applies to every operation that handles
what the policy names, such as every typed response that carries a
`StatusCode`. Level-three topic headings can split that table when readers
look up its parts separately, as in
[XML input limits](conformance/xml-input.md#resource-limits).

A policy without a reason says `Reason not recorded.` Such a row is an open
question, not a decision. Report it rather than extend or defend it. When
the evidence is ambiguous, check the schemas, related OASIS documents,
errata, and the behaviour of other implementations before changing
validation. An uncertain reading does not become a new rejection.

### Notes

A note is prose that no row can hold. It is one paragraph of at most three
sentences, in the section it qualifies.

- Between a heading and its table, a note states what every row shares, such
  as the inputs that the rules cover or the defaults that the limits show.
- Directly under a table, a note states how the record reads an unclear
  clause, what another implementation does, or where another record keeps a
  shared rule. Link another implementation's source at a named version.

A note gives no reason for an implementation choice. A policy's reason is its
`Reason` cell, and the pull request holds the rest. A note does not restate a
row, its section, or the rustdoc. A behaviour that fits a row gets a row. A
note links primary sources and code, not issues or pull requests.

### Code lines

A `Code:` line names the files under `src/` that perform the rows below it,
as repository-relative paths in backticks, separated by commas:

```markdown
Code: `src/xml/dom.rs`, `src/xml/dom/element.rs`
```

Put one line directly under the record title when the same files perform
every row of Rules and Library policies. Otherwise put one directly under each level-three heading in
Rules and Library policies, and directly under `## Library policies` when its
table has no heading. Find the files by reading the code that performs the
rows, and leave out a file that only passes a call through. The site build
fails when an entry is not one path in backticks, or names something other
than an existing file under `src/`. The site workflow runs on every pull
request that changes `src/`.

### Wording and links

A row stays near 300 characters. Section headings name the actor and the
APIs, so the rows do not repeat them. `SamlError` variants and the order of
checks belong in the rustdoc of the API that returns them, not in a record.

Link a shared rule from each affected flow and keep its text in one record.
Add section links when readers usually need one part of a long record. Split a
record when its parts cover independently used flows or bindings. Preserve
published URLs and section links when moving those parts. When a heading
changes, keep its old link target with `<a id="old-anchor"></a>` above the
new heading.

### Convert an old-form record

An old-form record mixes rules and policies in one table per section. It
keeps caller duties and missing features in lists such as "Outside this
flow" or "Not implemented", at the end or inside a section. To convert it:

1. Write the Support table from the specification, one row for each feature,
   before you move any row. Skip this step when no specification defines the
   record's features.
2. Sort every table row, list item, and paragraph by who performs it, as
   [Where a behaviour goes](#where-a-behaviour-goes) describes, whatever its
   old section or `Level` says. A row whose old actor is the application,
   such as `IdP application`, is a duty. Split a row when the crate returns a
   value and the application acts on it.
3. Read the clause of each rule and give it a `Level` of `Mandatory`,
   `Recommended`, or `Optional`. Move a qualifier, such as "capability" or
   "for the session authority", into the heading or the row.
4. Move each row whose `Level` starts with `Library policy` to Library
   policies. Keep its reason, in one sentence, when it says what the policy
   protects or keeps working. Write `Reason not recorded.` when it does not,
   such as a reason that only names whom the specification binds.
5. Turn each prose paragraph into a row when a row can hold it. Keep the rest
   only as a [note](#notes): the limitation it observes, its normative
   citation, and the implementation sources at their versions. Drop issue and
   pull request links.
6. Keep the anchor of each heading you rename or remove, with
   `<a id="old-anchor"></a>` above the first heading that now holds its rows.
7. Add the [`Code:` lines](#code-lines).

## Review checklist

1. Which section, schema declaration, binding, profile, or erratum governs the
   behaviour, and which claimed flow does it affect?
2. Who is obligated, under which condition, and does the text require
   generation, acceptance, verification, or rejection?
3. Does the change enforce only that requirement? A stricter receiver rule is
   library policy, stated in its own sentence in the pull request
   ([coding standards](../CODING_STANDARDS.md#stricter-than-the-cited-section)).
4. Is a recommendation on by default, and an optional behaviour opt-in?
5. Do focused tests cover the boundary of the rule, accepting and rejecting?
