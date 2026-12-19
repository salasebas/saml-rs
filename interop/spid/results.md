# Local SPID results for the Axum public SP

Run `interop/spid/check` from the repository root with Docker and BuildKit.
The [generic baseline](baseline.txt) still reproduces with the public
profile disabled. The public runs use the same build and pinned
[spid-sp-test 1.2.18](Dockerfile). These results establish local
interoperability with that suite. They do not certify a deployment.

| Phase | Generic baseline | Public SP with generic ACS | Public SP with strict ACS |
| --- | --- | --- | --- |
| Metadata | 33 passed, 15 failed | 78/78 | 78/78 |
| AuthnRequest | 31 passed, 11 failed | 47/47 at L1, 49/49 at L2 and L3 | Same |
| Response | 111 blocked before signing | 90 matched, 21 failed at L1 only | 111/111 matched at each level |

No phase skipped a case. No public case was blocked in these phases.
The generic ACS runs at L2 and L3 stop after the audience probe.
The two [baseline controls](README.md#what-reaches-the-acs), the separate
36/36 certificate checks, and logout contribute no rows to this table.

## Metadata by method and ID

Compare the `Metadata` methods in the baseline with [the public rows](public-metadata.txt).
Row numbers are local to each file. A row can carry several IDs, and an ID
can recur. A dash means the checker gave no ID. All public rows pass.

| Method | Baseline rows | Public rows | Change |
| --- | --- | --- | --- |
| `test_NameIDFormat_Transient` | Absent | 6 | New, no ID |
| `test_xmldsig` | 6 | 7 | 1.9.0 now passes |
| `test_Signature` | 7 to 12 | 8 to 14 | Six failures replaced by seven checks. The signed branch drops 1.7.2, emits an unnumbered row, and adds 1.7.6 |
| `test_AttributeConsumingService` | 28 | 30 | 1.2.0 now passes |
| `test_Organization` | 29 | 31 to 42 | 1.5.0 now passes. Eleven more rows check organization details |
| `xsd_check` | 1 | 1 and 43 | Second 1.0.0 check |
| `test_AssertionConsumerService_SPID` | 35 and 36 | 49 and 50 | 1.1.7 and 1.1.8 now pass |
| `test_AttributeConsumingService_SPID` | Absent | 51 to 58 | New 1.2.1 to 1.2.7 and one unnumbered row |
| `test_contactperson_email` | 37 | 59 and 60 | 01.10.04, 01.13.04, 01.17.06 give way to the two mailbox checks |
| `test_Contacts_PubPriv` | 38 and 39 | 61 to 65 | Four unnumbered checks and the ID group from row 39 |
| `test_Extensions_PubPriv` | Absent | 66 to 68 | Three new public contact checks |
| `test_extensions_type` | 40 to 48 | 69 to 78 | Nine passes retain the repeated ID group. Row 76 adds a different group |

Other methods keep their passing rows. The [signature checker](https://github.com/italia/spid-sp-test/blob/cf172c5d17cc7ef7d2364d5f1417d7e9dda1ebc8/src/spid_sp_test/metadata.py#L329-L431)
also uses 1.7.4 and 1.7.5 for different checks across branches.
Counting distinct IDs would hide these changes.

## AuthnRequest by method

The tool gives no request IDs. Compare the baseline ordinals with
[L1](request-l1.txt) and [L2 and L3](request-l2-l3.txt).

| Request method | Baseline | L1 | L2 and L3 |
| --- | --- | --- | --- |
| `test_Issuer` | 13 to 15 pass, 16 to 20 fail | 13 to 20 pass | Same |
| `test_AuthnRequest_SPID` | 30 to 35 pass, 36 fails | 30 to 35 pass | 30 to 37 pass |
| `test_NameIDPolicy` | 37 passes, 38 to 41 fail | 36 to 40 pass | 38 to 42 pass |
| `test_RequestedAuthnContext` | 42 fails | 41 to 47 pass | 43 to 49 pass |

Rows 1 to 12 and 21 to 29 still pass. Three ACS index checks replace
six URL and binding checks. Three attribute index checks replace one
failure. L2 and L3 add two checks for `ForceAuthn`.

## Response by catalog key

The [same 111 keys](issuer.md#what-the-tools-measure) reach the ACS once
the public request supplies the qualifier. The Python generator takes its
audience from that qualifier. SPID SAML Check can use the metadata entity
ID instead. The fixture sets both to the same value. The command runs
the Python suite only.

At L1, [21 IDs](README.md#strict-acs-with-a-public-login) change from
HTTP 303 with a session in [the generic ACS](catalog.txt) to HTTP 403
without one in [the strict ACS](strict.txt). The other 90 keep their
outcomes. Strict L1 opens sessions for 1, 31, 94 to 96, 103, 109, and 110.
Case 103 permits either outcome. All other IDs return 403.

To compare the higher levels, use the [same image](README.md#public-sp-fixture)
from the repository root. Each diff should show only the cases below.

```sh
for level in 2 3; do
	docker run --rm --network none -e SPID_LEVEL="$level" -e SPID_ACS=strict "$image" |
		awk '$1 == "catalog"' | diff -u interop/spid/strict.txt -
done
```

L2 refuses 94. L3 refuses 94 and 95. Each refusal matches the higher
minimum and leaves no session. The expected differences make `diff` exit 1.

## Logout is separate

Only the public L1 run with the generic ACS exercises [logout](logout.txt).
The baseline has no logout score. Both success variants return 200,
three negative cases return 403, and replay returns 400. All six leave
the session closed. The SP signs the Redirect query but omits the
[required issuer attributes](README.md#logout-with-a-live-session).
SP-initiated POST and IdP-initiated Redirect, POST, and SOAP are blocked.
The run cannot establish global logout across providers.

## What CI checks

The [workflow](../../.github/workflows/spid.yml) runs [the same command](check).
It compares the full baseline, public metadata and requests at each level,
both L1 catalogs, and the separate L1 logout rows. A change to a saved
failure or blocker also fails CI. Investigate the affected method and ID
before updating expectations. Strict L2 and L3 require 111 matches,
zero failures, and zero blockers. CI checks those totals only. The manual
diff above checks individual outcomes. Keep raw assertions out of reports.

## Before deploying a public SP

- Replace the synthetic organization, IPA code, mailbox, localhost URLs,
  and example attribute selection. Verify registration, production endpoints,
  and the signed metadata with the federation. The offline run excludes
  production mode and optional suite extras.
- Replace the [one-day keys and bundled IdP material](README.md#metadata-signature-and-certificate).
  Establish federation trust, refresh IdP metadata, protect signing keys,
  and plan certificate rotation. The bundled IdP certificate has expired.
- Select the required authentication level and check the peer's signature
  policy. The [strict fixture](README.md#strict-acs-with-a-public-login)
  requires a signed response as well as a signed assertion. AgID allows
  the response signature to be absent. The fixture also accepts only the
  IdP entity ID as the transient subject qualifier.
- Keep pending logins and replay protection consistent across instances.
  Enforce session expiry and revocation, map verified attributes to local
  accounts, and handle IdP errors. Resolve the logout gaps with the peer
  and complete formal onboarding against the deployed service.
