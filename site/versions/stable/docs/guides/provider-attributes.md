---
title: "Microsoft Entra groups and AWS IAM roles"
description: "Read group membership from a validated Entra session as an SP, or issue authorized AWS role pairs as an IdP."
---

The documentation tests compile both examples. Neither example has run
against a live provider.

## Read Microsoft Entra groups as a service provider

Configure Entra to send group object IDs under the default claim name.
Pass the session that `finish_sso` returns for your trusted tenant to
`entra_groups`.

[Microsoft Entra](https://learn.microsoft.com/en-us/entra/identity-platform/reference-saml-tokens)
can replace the group list with `groups.link` when a user belongs to more
than 150 groups. Check for `groups.link` first.

```rust
use saml_rs::{SamlError, SsoSession};

enum Groups<'a> {
    Listed(Vec<&'a str>),
    Absent,
    Overage,
}

fn entra_groups(session: &SsoSession) -> Result<Groups<'_>, SamlError> {
    let attributes = session.attributes();
    if attributes.get("http://schemas.microsoft.com/claims/groups.link").is_some() {
        return Ok(Groups::Overage);
    }

    match attributes.get("http://schemas.microsoft.com/ws/2008/06/identity/claims/groups") {
        Some(groups) => Ok(Groups::Listed(groups.text_values()?)),
        None => Ok(Groups::Absent),
    }
}
```

Grant group-based access only after you confirm membership.

- For `Listed`, compare all IDs with the groups you allow for this tenant.
  A user can belong to more than one group.
- For `Absent`, treat membership as unknown. Group claims may be disabled.
- For `Overage`, query Microsoft Graph for the validated tenant and user.
  Use your configured Graph endpoint. Never follow the URL in the attribute.

Deny group-based access if `text_values()` rejects a non-text value or
the Graph lookup fails.

## Issue AWS IAM roles as an identity provider

Derive the roles and session name from the authenticated user and your
access policy. Never accept a role list from the browser. If the user has
no authorized roles, refuse the login to AWS.

Start with a fresh `SsoAssertion`. The `attributes` setter replaces the
entire collection. Use one case-sensitive `Role` attribute with one value
per grant. Put the role ARN first, then a comma without spaces, then the
IAM SAML provider ARN.

In this example, Alice can assume the Support and Billing roles.

```rust
use saml_rs::{Attribute, AttributeValue, Attributes, SsoAssertion};

fn alice_aws_assertion(assertion: SsoAssertion) -> SsoAssertion {
    let provider = "arn:aws:iam::123456789012:saml-provider/Company";
    let authorized_roles = [
        "arn:aws:iam::123456789012:role/Support",
        "arn:aws:iam::123456789012:role/Billing",
    ];
    let pairs = authorized_roles.map(|role| AttributeValue::new(format!("{role},{provider}")));

    assertion.attributes(Attributes::new([
        Attribute::new("https://aws.amazon.com/SAML/Attributes/Role", pairs),
        Attribute::new(
            "https://aws.amazon.com/SAML/Attributes/RoleSessionName",
            [AttributeValue::new("alice@example.com")],
        ),
    ]))
}
```

[AWS IAM](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_create_saml_assertions.html)
uses the single `RoleSessionName` value to identify the user of the temporary
credentials. Use 2 to 64 ASCII letters, digits, or characters from `_+=,.@-`.
[AWS rejects](https://docs.aws.amazon.com/IAM/latest/UserGuide/troubleshoot_saml.html)
a missing session name or one containing spaces.
