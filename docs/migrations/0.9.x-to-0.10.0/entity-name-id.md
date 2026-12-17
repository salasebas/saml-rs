# Send an entity NameID without qualifiers

Previously, the SP forwarded an `entity` identifier without checking its
URI, length or qualifiers. Now `ServiceProvider::start_slo`, `start_async_slo`, and
`start_name_id_management_redirect` return `SamlError::Invalid` if that
identifier has `NameQualifier`, `SPNameQualifier`, or `SPProvidedID`.
They also reject a value that is not an absolute URI reference, exceeds
1024 characters or would change under XML Schema whitespace collapse.
These checks run before signing or encryption. Persistent identifiers
keep their qualifiers.

For `entity`, the SP can still send `NameIdChange::Terminate`. Sending
`NameIdChange::NewId` now returns `SamlError::ProtocolProfile` because
the IdP cannot attach an `SPProvidedID` to this identifier. If the entity
URI must change, ask the IdP to initiate the change.

If you construct the identifier, use the entity URI agreed with the IdP
and omit all three attributes as required by SAML Core §8.3.6.

```rust
use saml_rs::{LogoutSubject, NameId, NameIdFormat, SessionIndex};

let entity = NameId::new("https://partner.example.org/metadata")
    .with_format(NameIdFormat::Entity);
let subject = LogoutSubject::new(entity)
    .with_session_index(SessionIndex::try_new("_session123")?);
assert_eq!(subject.name_id().name_qualifier(), None);
Ok::<(), saml_rs::SamlError>(())
```

Use the session index from the assertion. If the IdP issued an invalid
`entity` identifier, keep it intact for matching incoming requests.
Editing the value or qualifiers can change which principal the request identifies.
End the local session, arrange logout at the IdP separately, and ask the
IdP to correct issuance before starting a new session or managing the
identifier.
