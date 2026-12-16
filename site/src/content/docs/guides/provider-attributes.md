---
title: "Microsoft Entra groups and AWS IAM roles"
description: "Read group membership from a validated Entra session as an SP, or issue authorized AWS role pairs as an IdP."
---

These examples cover two independent applications. The documentation tests compile
both examples. Neither example has been tested against a live provider.

## Read Microsoft Entra groups as a service provider

Call `entra_groups` with the session that `finish_sso` returns for your trusted
Entra tenant. This example assumes you configured Entra to send group object IDs
under the default claim name.

[Microsoft Entra](https://learn.microsoft.com/en-us/entra/identity-platform/reference-saml-tokens)
can replace the list with a `groups.link` attribute when the user belongs to more
than 150 groups. Check for that signal first so you never rely on a partial list.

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

- For `Listed`, compare the IDs with the groups your application allows for
  this tenant. For example, a user can belong to both the support and billing
  groups. Checking only the first value could miss the billing group.
- For `Absent`, you have no membership evidence. The application might have
  group claims disabled.
- For `Overage`, have your application query Microsoft Graph for the validated
  tenant and user if it needs membership. Use your configured Graph endpoint.
  Never follow the URL in the attribute.

Withhold group-based access until you can confirm membership. This also applies
if `text_values()` rejects a non-text value or the Graph lookup fails.

## Issue AWS IAM roles as an identity provider

Suppose your application has authenticated Alice and authorized her to assume
both the Support and Billing roles. Build one case-sensitive `Role` attribute
with one value per grant. Each value pairs the role ARN with the IAM SAML
provider ARN, in that order, separated by a comma without spaces.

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

Start with a fresh `SsoAssertion` for Alice. The `attributes` setter replaces
the entire collection. In your application, derive the grants and session name
from the authenticated user and your access policy. If the user has no grants,
refuse the login to AWS. Never let the browser supply the role list.

[AWS IAM](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_create_saml_assertions.html)
uses the single `RoleSessionName` value to identify the user of the temporary
credentials. Choose 2–64 ASCII letters, digits or characters from `_+=,.@-`.
[AWS rejects](https://docs.aws.amazon.com/IAM/latest/UserGuide/troubleshoot_saml.html)
a missing session name or one containing spaces.
