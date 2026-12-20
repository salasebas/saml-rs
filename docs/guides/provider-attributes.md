# Read provider groups and issue AWS roles

Use the session from `finish_sso` for the trusted issuer. Grant access only
when a returned group matches the issuer's allowlist. Deny group-based
access on a missing claim, a non-text value, or a failed lookup.
These examples have not been tested against live providers.

## Microsoft Entra ID

Configure group object IDs under the default claim name. Pass the tenant's
name format or `AttributeNameFormat::Unspecified` for an omitted format.
[Entra](https://learn.microsoft.com/en-us/entra/identity-platform/reference-saml-tokens)
can replace the list above 150 groups. Check for `groups.link` in any format
before reading IDs.

```rust
use saml_rs::{AttributeNameFormat, SamlError, SsoSession};

enum Groups<'a> {
	Listed(Vec<&'a str>),
	Absent,
	Overage,
}

fn entra_groups<'a>(
	session: &'a SsoSession,
	format: &AttributeNameFormat,
) -> Result<Groups<'a>, SamlError> {
	let attributes = session.attributes();
	let overage = "http://schemas.microsoft.com/claims/groups.link";
	if attributes.by_name(overage).next().is_some() {
		return Ok(Groups::Overage);
	}

	let groups = "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups";
	match attributes.text_values(groups, format)? {
		Some(groups) => Ok(Groups::Listed(groups)),
		None => Ok(Groups::Absent),
	}
}
```

Check all listed IDs. Treat `Absent` as unknown membership. For `Overage`,
query Microsoft Graph for the validated tenant and user through your
configured endpoint. Never follow the URL in the claim.

## Okta and Google Workspace

Follow the [Axum setup](../../examples/axum-sp/hosted.md), then add a
`groups` statement in Okta or map selected Google Workspace groups to
`groups`. The example app leaves authorization to you. For an unspecified
or omitted format, call
`session.attributes().text_values("groups", &AttributeNameFormat::Unspecified)?`.
Otherwise pass the configured format.

## AWS IAM

Derive grants and the session name from the authenticated account and
server policy. Never take roles from the browser. Refuse AWS login without
a grant. Start with a fresh assertion because `attributes` replaces all
attributes. Supply one case-sensitive `Role` attribute with one pair per
grant, role ARN first and no spaces.

```rust
use saml_rs::{Attribute, Attributes, SsoAssertion};

fn alice_aws_assertion(assertion: SsoAssertion) -> SsoAssertion {
	let provider = "arn:aws:iam::123456789012:saml-provider/Company";
	let authorized_roles = [
		"arn:aws:iam::123456789012:role/Support",
		"arn:aws:iam::123456789012:role/Billing",
	];
	let pairs = authorized_roles.map(|role| format!("{role},{provider}"));

	assertion.attributes(Attributes::new([
		Attribute::text("https://aws.amazon.com/SAML/Attributes/Role", pairs),
		Attribute::text(
			"https://aws.amazon.com/SAML/Attributes/RoleSessionName",
			["alice@example.com"],
		),
	]))
}
```

[AWS IAM](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_create_saml_assertions.html)
uses the single `RoleSessionName` value to identify the user of the temporary
credentials. Use 2 to 64 ASCII letters, digits, or characters from `_+=,.@-`.
[AWS rejects](https://docs.aws.amazon.com/IAM/latest/UserGuide/troubleshoot_saml.html)
a missing session name or one containing spaces.
