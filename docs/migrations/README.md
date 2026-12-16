# How to upgrade saml-rs

Apply every guide from the minor version you run today up to the version you
are installing. Each guide is the work an existing integration must do. The
[changelog](../../CHANGELOG.md) lists the rest of the release, including
compatible additions.

## Optional logout request age limit

Existing callers need no changes. If you enable
`SamlValidationContext::with_logout_request_fallback_max_age`, both roles
return `SamlError::TimeWindowInvalid` with
`TimeWindowField::LogoutRequestIssueInstant` for a request outside the
window without `NotOnOrAfter`. Your wildcard arm already covers this new
field because `TimeWindowField` is non-exhaustive.

If you use a custom cache with this option, implement
`ReplayCache::check_and_store_live`. Reject an elapsed deadline in the
same operation that checks and stores the ID. The default implementation
returns `SamlError::Unsupported`. Both `InMemoryReplayCache` and
`&Mutex<InMemoryReplayCache>` support the option.

## Guides

- [How to upgrade from 0.2 to 0.3](0.2-to-0.3.md)
- [How to upgrade from 0.3 to 0.4](0.3-to-0.4.md)
- [How to upgrade from 0.4 to 0.5](0.4-to-0.5.md)
- [How to upgrade from 0.5 to 0.6](0.5-to-0.6.md)
- [How to upgrade from 0.6 to 0.7](0.6-to-0.7.md)
- [How to upgrade from 0.7 to 0.8](0.7-to-0.8.md)

Someone shipping a breaking change adds the next guide from
[Contributing](../../CONTRIBUTING.md#how-to-add-a-migration-guide).
