# Coding standards

## Comments

A doc comment says what the caller can do with the item; on a trait, it also
says what an implementation must do. A code comment names the behaviour, not
why the implementation was chosen.

The OASIS section, the obligated actor, and a note that a check is library
policy go in the pull request or in `docs/`. A claimed rule is a row in
`docs/conformance/`.

## Modules

Make new modules private. Put new behaviour in a focused module instead of a
large module listed in [the module map](docs/module-map.md).

Parse and build XML with the local DOM, extractor, metadata, or binding
helpers, not with string search.

## Performance and data ownership

When reviewing message processing, trace one message across module
boundaries. Look for repeated parsing, traversal, copying and conversion.
Move work out of a loop when the result is the same for every element.
Keep setup that depends only on configuration with that configuration.

Borrow data while processing the message. Copy the fields a session needs
if borrowing them would keep the whole document alive. For large messages,
check which temporary buffers coexist at peak memory use.

Reuse a parsed tree only for the bytes it represents. After decryption,
validate the new XML. Preserve signature coverage, trust decisions,
resource limits, replay checks and the order of rejections.

For a performance change, [measure](benchmarks/README.md) the affected
operation and a representative end-to-end flow before and after the change.
Use the same inputs and build settings for both runs. Include a typical
message and one that exposes the cost. Report tradeoffs and regressions
in time, allocation count, total bytes allocated and peak heap use.

## Time and random identifiers

Library code takes the time from its caller. A default clock, such as the one
that `ServiceProvider::new` installs, calls `entity::system_time`. That
function is the only read of the system clock. A generated ID or artifact
handle takes its random bytes from `entity::generate_id` or
`entity::random_20_bytes`.

`clippy.toml` bans, in the workspace, each `std`, `time`, and `uuid` function
that reads the system clock or generates a random UUID, such as
`SystemTime::now` and `Uuid::new_v4`. The `saml-rs` `Cargo.toml` allows the
lint, so tests and examples can read the clock, and `src/lib.rs` turns it on
for the library. `examples/axum-sp` allows the lint, because an application
supplies the time. The compatibility crates keep the ban in every target.

## Caller-visible changes

The same pull request updates `docs/migrations/` when a caller must change
code, handle a new error or refusal, or extend an exhaustive `match`. A new
public enum variant is that change.

Follow [How to add a migration guide](CONTRIBUTING.md#how-to-add-a-migration-guide).
A compatible addition stays in the commit message. release-plz writes
`CHANGELOG.md`; do not edit it by hand.

## Stricter than the cited section

When the diff rejects a message the cited section accepts, the pull request
says so in its own sentence: library policy, the section it exceeds, and why
the looser rule cannot be applied. When the section requires the crate to
support what the diff rejects by default or on every path, the rejection is a
departure.
[Depart from a requirement](docs/standards-conformance.md#depart-from-a-requirement)
says whether the crate may make it and whether an option restores the
requirement.

Before you add an option that relaxes such a rule for one deployment, weigh
its interoperability benefit against the protection it gives up.

## Public enums that can grow

Put `#[non_exhaustive]` on a public enum whose set can grow: errors, reasons,
bindings, algorithms, validation and encryption policies, and other capability
lists. Leave a closed set exhaustive: one the standard fixes, such as
`TopLevelStatusCode`, or one closed by construction, such as a marker type or
a two-way answer like `MessageAuthentication`.

Also mark each variant with named fields that only this crate builds, so a
later field is not a breaking change. A variant that a public trait asks
callers to return, such as `SamlError::ReplayDetected` for `ReplayCache`,
stays constructible.

`Cargo.toml` turns on `clippy::exhaustive_enums` and
`clippy::exhaustive_structs`. They flag each public enum, and each public
struct whose fields are all public, that has no `#[non_exhaustive]`. Such a
type carries `#[expect]` for its lint, with a `reason` that says why its set
is closed.

## Public structs that can grow

Put `#[non_exhaustive]` on a public struct with public fields whose set can
grow: policies, limits, options, generation inputs, and results that only this
crate builds. A caller takes the value from a preset, `Default`, or a
constructor and assigns the fields it changes, so a later field is not a
breaking change. A result comes from the operation that returns it.

Each such struct has a public way to get a value: `Default` or a constructor.
The validation policies expose their recommended settings through `Default`.

Fields stay public while the struct guarantees nothing about their values. The
operation that consumes the struct, such as `build()`, checks them. A struct
that keeps an invariant itself has private fields and exposes methods that
preserve the invariant.

Leave exhaustive a closed shape from the standard with no extension point,
such as `LocalizedValue`, and a unit marker such as `MessageDelivery`. A new
field there is a breaking change.

## Stored snapshots

A pending snapshot struct is a stored format. With the `serde` feature, a
deployment keeps the JSON in its session store across an upgrade and a
rollback.
[Serialize pending snapshots with `serde`](site/src/content/docs/reference/features.md#serialize-pending-snapshots-with-serde)
states the rules that callers rely on.

- A new field is optional. Leave it out of `new`, give it
  `#[cfg_attr(feature = "serde", serde(default))]`, and make its absent value
  mean the behaviour before the field existed. Data that an older release
  stored then still reads.
- Keep the name of each field and the values it reads. The name is the key in
  the stored data.
- Do not add `deny_unknown_fields`. An older release reads data that a newer
  release wrote.
- The JSON in `tests/pending_snapshot_serde.rs` is the data that deployments
  hold. When one of those tests fails, change the code. Edit the JSON only to
  add a new optional field.

## API shape

Before you add a public type or option for a SAML element or exchange, read
which of its values the references in
[Standards conformance](docs/standards-conformance.md#find-the-rule),
OpenSAML first, validate and require. Take the API's names and shape from the
rules below, not from a reference's classes.

## Type names

- Prefer the OASIS term for a SAML concept, such as `ServiceProvider`.
- When each role has its own type for one concept, the type name carries the
  role: `SpConfig` and `IdpConfig`, `SpMetadata` and `IdpMetadata`,
  `ServiceProvider` and `IdentityProvider`.
- A crate-private type in a role module leaves the role out of its name.
  Other modules write it with its module, such as `sp::Engine` and
  `idp::Engine`.

## Method names

These rules apply when an API is added or redesigned.

- Name an item for the value it returns or the action it performs. Give it
  the name of a sibling item only when both mean the same thing, such as one
  SAML attribute read from two types. When the precise name differs from the
  siblings' names, use the precise name: `PendingAuthnRequest::idp_entity_id()`
  next to `PendingLogoutRequest::peer_entity_id()`.
- A value the crate cannot guarantee or never reads is deleted, not renamed.
- Use `with_foo(self, value) -> Self` to return a configured model or reusable
  configuration value, such as `NameId::with_format`. Use the same pattern
  when the type has a getter for the property, even on operation inputs.
  `SamlValidationContext::with_clock_skew` pairs with `clock_skew()`.
  `LogoutSubject::with_session_index` appends to the values that
  `session_indexes()` returns.
- Name other fluent methods on builders and operation inputs after the option
  or action, such as `StartSlo::reason` or `RespondSso::status_message`. An
  option that writes a SAML attribute or element takes its name in snake case,
  such as `StartSso::force_authn`. Shorten the name only when the short form
  means one thing in the crate, as `acs_index` means
  `AssertionConsumerServiceIndex` and `passive` means `IsPassive`.
- Constructor variants may use `with_`, as in `InMemoryReplayCache::with_clock`.
- A method that takes a complete field value replaces it, even when the value
  is a collection. A method that takes one repeated element appends it, as
  `StartSso::extension` does. A bulk append takes an `IntoIterator` and appends
  in iteration order. Start the doc comment with `Replace`, `Set`, or `Append`.

## Parameters

A public or SAML flow API takes an enum, a named builder method, or a typed
option instead of a `bool` or an ambiguous `Option`.

## Configuration types

- An option that relaxes a rule is named for what it allows, such as
  `AllowUnsigned`, `AllowWeakAlgorithms`, or `DoNotSign`, not for why it
  exists.
- Give new options the shortest name that clearly describes the choice. When
  merging options, keep an existing name that meets this rule, such as `AllowUnsigned`.
- Each hardening is a separate option on the type that owns its check, such as
  a field of `SpValidationPolicy` or `SamlValidationContext::with_authn_request_age`.
  There is no bundled strict preset, because callers need the hardenings
  independently.
- A validation policy enum implements `Default` only when that value is its
  field in the default validation policy. This keeps the enum and role defaults
  consistent.

## Errors

- A failure that callers handle differently gets its own `SamlError` variant
  with typed data, such as `Status`, `ReplayKey`, or `ResourceLimit`, instead
  of `Invalid(String)`. Callers match the variant, never its message.
- A lower-level error is kept as the `source`, boxed as
  `Box<dyn Error + Send + Sync>`. A third-party type or a `From` impl from one
  never appears in `SamlError`.
- `Display` says what failed at this layer and leaves the cause to `source`.

## Tests

- A test checks one behaviour and compares whole values where practical.
- A test of a refusal matches the `SamlError` variant the rule calls for, and
  the fields that identify the check. `is_err()` also passes when an earlier,
  unrelated check refuses the input.
- A test returns `Result<(), Box<dyn std::error::Error>>` and uses `?`. The
  `unwrap_used` and `expect_used` lints apply to tests too.
- Test helpers live in test code, not in implementation modules.
- Tests that build signed, encrypted, or malformed input with crate-private
  helpers go in `src/tests/`. They import through `saml_rs::`, as integration
  tests in `tests/` do.
