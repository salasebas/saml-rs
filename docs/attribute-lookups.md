# Choose how to match an attribute

`Attributes::get` and `Attributes::get_by_friendly_name` still return the
first match across all formats. Both methods are deprecated for one minor
release. If your build treats deprecation warnings as errors, update these
calls when you upgrade.

| Deprecated call | Equivalent first match |
| --- | --- |
| `attrs.get(name)` | `attrs.by_name(name).next()` |
| `attrs.get_by_friendly_name(label)` | `attrs.by_friendly_name(label).next()` |

To inspect every match in collection order, iterate over `attrs.by_name(name)`
or `attrs.by_friendly_name(label)` without calling `.next()`.

Use a friendly name only for display. For account lookup, select the
configured format and the exact SAML name. An omitted format matches
`AttributeNameFormat::Unspecified`.

```rust
use saml_rs::{AttributeNameFormat, Attributes, SamlError};

fn mail(attrs: &Attributes) -> Result<&str, SamlError> {
	let fields = attrs.in_format(&AttributeNameFormat::Basic);
	fields.require_text("mail")
}
```

`require_text` accepts one text value, including an empty string. Use
`single_text` if absence is valid. To inspect all value kinds, use `fields.get(name)?`.
Each lookup on the view rejects duplicate matches in a local collection.
`attrs.get_by_name_and_format(name, &format)` still returns the first match.

## Handle errors from the new methods

Existing calls produce the same errors as before. Only the new methods
return these `SamlError` variants.

- `require_text` returns `MissingAttribute { name, name_format, .. }` if the
  requested attribute is absent.
- `check_attribute_scopes` returns `AttributeScopeViolation { name, .. }` if
  a value lacks the `value@scope` form or the issuer cannot assert its scope.
  Use `scoped_attribute_violations` to inspect every violation.
