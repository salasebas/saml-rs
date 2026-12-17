# Common message fields

Both providers read and write the required request and response fields
and some optional fields. Each flow record covers `ID`, `Version`,
`IssueInstant`, `Destination`, `Issuer`, and `Status`.

Core §3.2.1 defines `RequestAbstractType`. Core §3.2.2 defines
`StatusResponseType` and its `Status` elements. Core §8.4 defines consent
identifiers.

## Support

| Feature | Section | Sender | Recipient |
| --- | --- | --- | --- |
| `Consent` on a request or a response | Core §3.2.1, §3.2.2, §8.4 | Not supported | Not supported |
| `StatusDetail` in a response | Core §3.2.2.1, §3.2.2.4 | Not supported | Not supported |
| A top-level `StatusCode` with at most one subordinate `StatusCode` | Core §3.2.2.2 | Supported | Supported |
| A `StatusCode` nested below the subordinate code | Core §3.2.2.2 | Not supported | Not supported |
| Caller extensions in `Extensions` on an `AuthnRequest` | Core §3.2.1 | Supported | Not supported |
| Caller extensions in `Extensions` on other requests and on responses | Core §3.2.1, §3.2.2 | Not supported | Not supported |

## Rules

### Service provider: `StartSso::extension`

Code: `src/sp/authn_request.rs`, `src/model/extension.rs`

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Write caller extensions in `Extensions` on an `AuthnRequest` only | Optional | Core §3.2.1 | `StartSso::extension` |

Single Logout writes its asynchronous marker in `Extensions` itself. See
[asynchronous logout](single-logout.md#asynchronous-single-logout).

## Library policies

Code: `src/model/status.rs`, `src/xml/status.rs`, `src/xml/write.rs`, `src/logout/parsing.rs`, `src/name_id_management.rs`, `src/validator.rs`, `src/api/sp.rs`, `src/artifact.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Omit `Consent` so `unspecified` applies. Ignore it on receipt | No supported profile specifies how to process `Consent`, and applications keep separate consent records. | Core §3.2.1, §3.2.2, §8.4.1 | Always |
| Omit `StatusDetail` and ignore it on receipt | No supported profile defines its content, and any sender can supply arbitrary XML in an unsigned error `Response`. | Core §3.2.2.1, §3.2.2.4 | Always |
| Write and read a top-level `StatusCode` and at most one subordinate code. Ignore deeper codes in a received response | Every OASIS-defined status code is a top-level or second-level code. | Core §3.2.2.2 | Always |

On `Success`, only `finish_slo` exposes the subordinate code. For example,
`LogoutCompleted::status` can report `PartialLogout`. The other operations
return these values on success.

- `StartedNameIdManagement::finish` returns `()`.
- `finish_name_id_management_redirect` returns the optional `RelayState`.
- `finish_sso` returns a session.
- `ArtifactResolution::finish` returns the enclosed protocol message.

For a non-success status, `SamlError::status` returns the `Status` with
any subordinate code.

## Not supported

- Caller extensions in a received response. Optional, Core §3.2.2.
  Profiles §4.1.4.5 and E26 allow signatures on the assertions alone.
  In that case and in unsigned error responses, a user agent or cross-site
  form can change `Extensions` without invalidating a signature. Exposing
  those extensions would require authentication of the response itself.
  The only extension the crate reports on receipt is the
  [asynchronous logout marker](single-logout.md#asynchronous-single-logout-at-the-session-authority),
  which the identity provider reads from an authenticated `LogoutRequest`.
