# Read attribute values by kind

[How to upgrade from 0.8 to 0.9](README.md)

## 1. Match the kind of each attribute value

**Affects:** service providers that read `SsoSession::attributes`, and code
that calls `AttributeValue::as_str`.

In 0.8.0, `AttributeValue` held a `String`. The service provider read each
received `AttributeValue` as its direct text.
A value that held a `NameID`, the usual form of `eduPersonTargetedID`, read as
the whitespace around the element, so every principal of that identity
provider had the same value. A value with `xsi:nil="true"` read as `""`, like
an empty value, and `a<b>b</b>c` read as `"ac"`.

In 0.8.1, `is_null()`, `name_id()`, and `structured_xml()` expose the other
forms of a value. In both releases, `as_str()` returns direct text as `&str`.

**Now:** `AttributeValue` is a `#[non_exhaustive]` enum, and the service
provider reads each value as one variant:

| Received `AttributeValue` | Variant |
| --- | --- |
| Text without child elements, whatever its `xsi:type` | `AttributeValue::Text` |
| Empty, with `xsi:nil` set to `true` or `1` | `AttributeValue::Null` |
| A SAML `NameID` as its only child, apart from XML whitespace | `AttributeValue::NameId` |
| Any other content with child elements | `AttributeValue::Structured`, whose `xml()` is the element as standalone XML |

`AttributeValue::new` still creates a text value, and `AttributeValue::from`
creates an `AttributeValue::NameId` from a `NameId`. `as_str` returns
`Option<&str>`, which is `None` for every variant but `Text`, and `name_id`
returns the `NameId` of an `AttributeValue::NameId`. The identity provider
writes a `NameId` value as a `NameID` element, and returns
`SamlError::Invalid` for a null or structured value, such as one copied from
an accepted session. `generate_sp_metadata` and `generate_idp_metadata` return
`SamlError::Invalid` for a value that is not text.

**Upgrade:** read text through `as_str` and handle `None`. Keep using
`name_id()` for identifiers. Replace `value.is_null()` with
`matches!(value, AttributeValue::Null)`. Where you called `structured_xml()`,
match `AttributeValue::Structured(content)` and read `content.xml()`.
Call `xml()` only for values you need. Each value stores its standalone XML
on the first call and shares it with its clones.

When a value determines account access, compare the whole `NameId`,
including its qualifiers. Include the issuer in the account key because
the qualifiers are optional.

Before:

```rust,ignore
let mail: Option<&str> = session
	.attributes()
	.get("mail")
	.and_then(|attribute| attribute.values().first())
	.map(AttributeValue::as_str);
```

After:

```rust
use saml_rs::{AttributeValue, EntityId, NameId, SsoSession};

fn read(session: &SsoSession, link_account: impl Fn(&EntityId, &NameId)) {
	let mail: Option<&str> = session
		.attributes()
		.first_value("mail")
		.and_then(AttributeValue::as_str);

	let targeted_id = session
		.attributes()
		.first_value("urn:oid:1.3.6.1.4.1.5923.1.1.1.10");
	if let Some(AttributeValue::NameId(targeted_id)) = targeted_id {
		link_account(session.issuer(), targeted_id);
	}
}
```

`link_account` stands for your application's account lookup.

## 2. Handle responses with a malformed null value

**Affects:** service providers whose identity provider sends an
`AttributeValue` whose `xsi:nil` is not an `xs:boolean`, or is `true` on an
element with text or child elements. This applies to `finish_sso`,
`accept_unsolicited_sso`, and their variants.

**Before:** the response was accepted, and the value read as its direct text.

**Now:** the response fails with `SamlError::ProtocolProfile`. XML Schema
requires a value with `xsi:nil="true"` to be empty, so its content cannot be
read either way without guessing.

**Upgrade:** ask the identity provider to send either an empty value with
`xsi:nil="true"` or the content without `xsi:nil`.
