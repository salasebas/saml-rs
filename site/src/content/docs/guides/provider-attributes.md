---
title: "Provider groups and AWS IAM roles"
description: "Read groups from Microsoft Entra ID, Okta, or Google Workspace as an SP, or issue AWS role pairs as an IdP."
---

The documentation tests compile these examples. Live provider behavior
remains unverified.

## Read Microsoft Entra groups as a service provider

Configure Entra to send group object IDs under the default claim name.
Pass the session that `finish_sso` returns for your trusted tenant and the
configured name format for the group list to `entra_groups`. Use
`AttributeNameFormat::Unspecified` if the tenant omits the format.

[Microsoft Entra](https://learn.microsoft.com/en-us/entra/identity-platform/reference-saml-tokens)
can replace the group list with `groups.link` when a user belongs to more
than 150 groups. Check for `groups.link` first, regardless of its format.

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

Grant group-based access only after you confirm membership.

- For `Listed`, compare all IDs with the groups you allow for this tenant.
  A user can belong to more than one group.
- For `Absent`, treat membership as unknown. Group claims may be disabled.
- For `Overage`, query Microsoft Graph for the validated tenant and user.
  Use your configured Graph endpoint. Never follow the URL in the attribute.

Deny group-based access if `text_values()` rejects a non-text value or
the Graph lookup fails.

## Read Okta and Google Workspace groups

Follow the [hosted Axum walkthrough](https://github.com/salasebas/saml-rs/blob/main/examples/axum-sp/hosted.md)
to configure the test app. The example displays the NameID and optional
mail. It does not authorize users by group.

For Okta, set the group statement name to `groups` and its format to
**Unspecified**. For Google Workspace, map the selected groups to
`groups` and confirm the format the app receives. Use the following
lookup when the format is unspecified or omitted.

```rust
use saml_rs::{AttributeNameFormat, SamlError, SsoSession};

fn test_groups(session: &SsoSession) -> Result<Option<Vec<&str>>, SamlError> {
    session.attributes().text_values("groups", &AttributeNameFormat::Unspecified)
}
```

Compare the returned values with the groups allowed for the verified
issuer. Deny group-based access on an error or a missing match.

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
