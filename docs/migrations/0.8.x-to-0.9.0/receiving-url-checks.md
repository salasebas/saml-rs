# Check messages against the URL that received them

Two receivers now compare a present `Destination`, and for SSO the bearer
`Recipient`, with the endpoint that received the message.

## Pass the receiving URL to `answer_artifact_resolve`

`IdentityProvider::answer_artifact_resolve` takes the URL of the HTTP handler
that received the `ArtifactResolve`, after `request_envelope`. Take the URL
from your handler, not from the request. It must be a SOAP
`ArtifactResolutionService` location that the identity provider publishes.

Before:

```rust,ignore
let answer = idp.answer_artifact_resolve(&sp, envelope, &mut issued, channel)?;
```

After:

```rust
use saml_rs::{ArtifactStore, EndpointUrl, IdentityProvider, SoapChannel, SpDescriptor};

fn run(
    idp: IdentityProvider,
    sp: SpDescriptor,
    envelope: &str,
    mut issued: impl ArtifactStore,
    channel: SoapChannel,
) -> Result<(), saml_rs::SamlError> {
    let received_at = EndpointUrl::try_new("https://idp.example.com/artifact")?;
    let answer = idp.answer_artifact_resolve(&sp, envelope, &received_at, &mut issued, channel)?;
    Ok(())
}
```

An unpublished URL returns `SamlError::RecipientEndpointNotPublished`. A
request whose `Destination` names another URL gets `Success` without the
message, and `AnsweredArtifact::release` returns
`ArtifactRelease::Withheld(ArtifactWithheld::DestinationMismatch)`. Before,
the identity provider compared `Destination` with the endpoint index in the
artifact. A request addressed to another published endpoint and received
there is now answered.

## Supply the assertion consumer to `finish_sso`

`ServiceProvider::finish_sso` and `finish_sso_with_outstanding_logout` now
read `SamlValidationContext::with_recipient_endpoint`, as
`accept_unsolicited_sso` does. Before, they ignored it and always expected the
assertion consumer of the pending request.

If your service provider publishes several assertion consumers for one
binding, pass the URL of the handler that received the response. Without a
supplied URL, nothing changes.

With a supplied URL, a present `Destination` and the bearer `Recipient` must
name that URL. It can be any assertion consumer that the service provider
publishes for the pending request's binding, including one that the request
did not ask for. An application whose assertion consumers differ in what they
grant compares the location of `PendingAuthnRequest::acs` with its handler's
URL itself. A supplied URL now returns:

- `SamlError::DestinationMismatch` when the response's `Destination` names
  another URL. `expected` is the supplied URL.
- `SamlError::SubjectConfirmationInvalid` with reason `RecipientMismatch`
  when the bearer `Recipient` names another URL and the `Destination` does
  not.
- `SamlError::RecipientEndpointNotPublished` when it is not an assertion
  consumer for the pending request's binding.
