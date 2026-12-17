# Service Provider Request Initiation

Code: `src/api/request_initiation.rs`, `src/metadata/generate.rs`

`RequestInitiation::from_query` reads the raw query from a GET request.
The application selects a configured IdP and passes its descriptor to
`RequestInitiation::start_sso` for [Web Browser SSO](web-browser-sso-generation.md).
The application manages the browser session and the return location.

The sections below refer to [Service Provider Request Initiation Protocol and Profile 1.0, Committee Specification 01](https://docs.oasis-open.org/security/saml/Post2.0/sstc-request-initiation-cs-01.pdf).

## Support

| Feature | Section | Service provider |
| --- | --- | --- |
| Read sign-in links and start SAML 2.0 SSO | §§2.2, 2.3, 3.1 | Supported |
| Publish a Request Initiation endpoint | §2.4 | Supported |

## Rules

### Service provider: `RequestInitiation`

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Decode URL parameters, match names case-sensitively and ignore unknown parameters | Mandatory | §2.3 | Always |
| Never send an authentication request to another IdP when the link specifies `entityID` | Mandatory | §2.3.1 | Always |
| Expose `target` to the application and apply `forceAuthn` and `isPassive` to the SAML request | Mandatory | §§2.3.1, 3.1 | Always |

### Metadata publisher: `generate_sp_metadata`

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Publish `init:RequestInitiator` in the SP role extensions | Optional | §2.4 | `SpConfigBuilder::request_initiator` or `SpMetadataInput::request_initiator` |
| Set `Binding` to `urn:oasis:names:tc:SAML:profiles:SSO:request-init` and write the endpoint as `Location` | Mandatory | §2.4, Metadata §2.2.2 | Always when published |

## Library policies

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Reject duplicate known parameters, invalid UTF-8 in known values, blank IDs, and flags other than `true` or `false` | Ambiguous input could change the requested IdP or authentication requirements. | §2.3 | Always |
| Preserve each local `Required` setting even when the link requests `false` | An external link cannot relax the application's authentication requirements. | §2.3.1 | Always |

## Application duties

| Duty | Level | Section |
| --- | --- | --- |
| Route GET requests to the endpoint and pass the raw query to `from_query` | Mandatory | §2.3 |
| Choose a configured IdP or prompt when `entity_id()` is absent | Optional | §2.3.1 |
| Explain failures or prompt for more information | Recommended | §2.2 |
| Use a local default when `target()` is absent | Mandatory | §2.3.1 |

Validate any supplied return location against local policy before redirecting the browser (§2.5).
