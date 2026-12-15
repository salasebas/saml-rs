# Record the issuer of outstanding logouts

If your SP constructs an `OutstandingLogout`, pass the issuer from the same
authenticated `LogoutRequest` as its `NameID`, session indexes, and deadline.
Read the issuer after `ServiceProvider::receive_slo` succeeds.

```diff
 let request = received.message();
-let outstanding = OutstandingLogout::try_new(name_id, indexes, deadline)?;
+let outstanding = OutstandingLogout::try_new(request.issuer().clone(), name_id, indexes, deadline)?;
```

If your application persists these fields, store the authenticated issuer
with them and restore it with the rest of the record. For older records,
recover the issuer from trusted data associated with the original logout. If
you cannot establish the issuer of an older record, discard that record.

Both SSO methods that take an outstanding logout now compare the assertion
issuer and the full `NameID`, including `NameQualifier`, `SPNameQualifier`,
and `SPProvidedID`. An omitted `Format` matches `unspecified`. Preserve the
complete `NameId` from the accepted request when writing and restoring the
record.

## Pass all outstanding logouts in one call

The last argument of `ServiceProvider::finish_sso_with_outstanding_logout`
and `ServiceProvider::accept_unsolicited_sso_with_outstanding_logout` changes
from `&OutstandingLogout` to `&[OutstandingLogout]`.

For one record, borrow it as a slice.

```diff
-sp.finish_sso_with_outstanding_logout(idp, pending, input, validation, &logout)?;
+sp.finish_sso_with_outstanding_logout(idp, pending, input, validation, std::slice::from_ref(&logout))?;
```

For several records, pass the whole slice in one call. For example, if
`logouts` is a `Vec<OutstandingLogout>`, pass `&logouts` as the last argument.
An empty slice skips the logout check.

A single unexpired match rejects the sign-in. With a replay cache, the SP
records the assertion ID even on that rejection. Retrying the same response
with another record can therefore return `SamlError::ReplayDetected`.
