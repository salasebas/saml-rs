# Fixture Provenance

Some committed fixtures were derived from the npm `samlify` project during the
original conformance work.

| Field | Value |
| --- | --- |
| Source project | npm `samlify` |
| Repository | https://github.com/tngan/samlify |
| Version | `2.13.1` |
| Tag | `v2.13.1` |
| Commit | `b1ff880ab40a4b4768b3afb53ef8b88c3437079b` |
| npm tarball | https://registry.npmjs.org/samlify/-/samlify-2.13.1.tgz |
| npm integrity | `sha512-vdYr/zohDGBbfWNU4miEzc1jmWOtkLySPViapC6nfGkv9KxzLq4UlGkKyryzwLw4jVlZk88Rw93HaCRVpe+t+g==` |

These files are historical regression and provenance inputs. They are not an
active compatibility promise. New protocol behaviour is justified in
[standards conformance](../../docs/standards-conformance.md).

Fixture key material is test-only. It is not for use outside tests.

## Logout captures

[node-saml 5.2.0](https://github.com/salasebas/saml-rs/blob/main/interop/node-saml/README.md) signed
`interop/node-saml-5.2.0/logout.query` with the test SP key in `key/sp`.

[ruby-saml 1.18.1](https://github.com/salasebas/saml-rs/blob/main/interop/ruby-saml/README.md) signed the POST form
values in `interop/ruby-saml-1.18.1/`. [python3-saml 1.16.0](https://github.com/salasebas/saml-rs/blob/main/interop/python_slo/README.md#lowercase-percent-escapes)
signed `interop/python3-saml-1.16.0/lowercase.query`. Both use the test SP
key in `key/sp`. The Python rollover check also uses the Shibboleth and
SimpleSAMLphp signing keys described below.

## Spring Security assertion selection

[Capture.java](https://github.com/salasebas/saml-rs/blob/main/interop/spring/Capture.java) uses OpenSAML
5.2.3 to sign two synthetic responses with the existing test key in
`key/sp`. Spring Security 7.2.0 authenticated both XML files before the
program saved them. `issued.txt` records the clock for the Rust test.
[Reproduce the comparison](https://github.com/salasebas/saml-rs/blob/main/interop/spring/selection.md).

The [live Spring logout check](https://github.com/salasebas/saml-rs/blob/main/interop/spring/README.md#check-redirect-logout) uses the same SP key and generates a fresh request for each login.

## Organization and contact metadata

`metadata/description-sp.xml` and `metadata/description-idp.xml` are hand-written
expected outputs for `tests/metadata_description.rs`. Their structure follows
OASIS Metadata §§2.3.2–2.4.1 and the REFEDS security contact extension. They use
invented organization and contact details and contain no key material.

## Federation aggregate metadata

`metadata/federation-aggregate.xml` is a hand-written test federation with
invented IdP and SP endpoints under `example.com`. It follows the aggregate
structure in SAML Metadata §2.3.1. Tests sign it at runtime with
`key/sp/privkey.unencrypted.pkcs8.pem` and `key/sp/cert.unencrypted.pkcs8.cer`.

## Crypto provider matrix fixture audit

`src/tests/provider_regression.rs` deliberately uses the matching
`key/idp/provider_matrix_privkey.pkcs8.pem` and `key/idp/cert.cer` pair for
every provider. The private key is the unencrypted PKCS#8 encoding of the
samlify test-only IdP RSA key for `key/idp/cert.cer` (upstream
`test/key/idp/nocrypt.pem`); their public keys match.
The pair has a 2048-bit RSA key with exponent
65537 and a SHA-256-signed certificate. This avoids making provider
compatibility depend on encrypted or provider-specific private-key formats and
unusual key sizes retained for loader regressions.

The committed RSA certificate fixtures were audited for the provider matrix:
their public keys range from 2048 to 4096 bits, apart from the 512-bit
rejection fixture below. Historical encrypted keys and
expired certificates remain test-only inputs for their existing focused
regressions and are not provider-support or production-security claims.

## Elliptic-curve signing fixtures

These test-only PKCS#8 private keys and self-signed certificates exercise
signature generation and peer verification in the crypto provider matrix.
OpenSSL `4.1.0` generated the EC keys with
`genpkey -algorithm EC -pkeyopt ec_paramgen_curve:<curve>` and the Ed25519 key
with `genpkey -algorithm ED25519`. Each certificate uses
`req -new -x509 -key <key> -days 36500 -subj "/CN=saml-rs test <curve>"`.

| Directory within `key/` | `privkey.pkcs8.pem` SHA-256 | `cert.pem` SHA-256 |
| --- | --- | --- |
| `prime256v1` | `19a760c79c6e71442ac18023eccc05393f859fe9aa8de903209d50a7674c3188` | `773d787e3d7d6171dd4a73e1e22c4ee5b200c64ddd44b32fedc6855c58610921` |
| `secp384r1` | `eccd0a295d7ada4269ea6d097062ad43fe261aeb82c3c5cd3ba155bfd995cca5` | `b43b53e34d1071e1181fe3afff7f6c7ddea9cd6f77aea1d16ba23b9e8e91d27f` |
| `secp521r1` | `fd595f10b4e4d05b964907ea90ca67012c3422389922363d5de6ed23b2d0b555` | `4e8451ff843a31401143ed329dc8d443c0982a73b392c1df0b85409204b720b0` |
| `ed25519` | `aabc699aac6c1d6867f9adda98c84271a3bde7b5a2fe006ae71d63789ebe6cdc` | `1131d0dfc20134fac033ddccf9707a92795dbc6905240b02c4255ebe51ebfdfe` |

## Service provider certificate chain

`key/sp-chain/ca.pem` is a test-only self-signed CA certificate with
`basicConstraints=critical,CA:TRUE`. `key/sp-chain/cert.pem` is a leaf
certificate that this CA issued for the public key of
`key/sp/privkey.unencrypted.pkcs8.pem`, with `basicConstraints=critical,CA:FALSE`.
`src/tests/encryption_key_selection.rs` publishes both in one `X509Data`.
OpenSSL `4.1.0` generated them with
`genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048`,
`req -new -x509 -sha256 -days 36500 -subj "/CN=saml-rs test SP CA"`, and
`x509 -req -sha256 -days 36500 -set_serial 2` over a request for
`/CN=saml-rs test SP leaf`. The CA private key was not kept.

| Artifact | SHA-256 |
| --- | --- |
| `key/sp-chain/ca.pem` | `2be277eb6a04d6fb0ab66ea41ccce2b792c36479ce7a0785cec771ac03001ac5` |
| `key/sp-chain/cert.pem` | `ad117f542437c9ae8554e5223b2278546d756e66f8b2fbf0bc5a2a946dea37d3` |

## Identity provider certificate chain

`key/idp-chain/ca.pem` is a test-only self-signed CA certificate with
`basicConstraints=critical,CA:TRUE` and `keyUsage=critical,keyCertSign,cRLSign`, and `key/idp-chain/ca.key.pem` is its
private key, kept so that tests can sign as the CA. `key/idp-chain/cert.pem`
is a leaf certificate that this CA issued for the public key of
`key/idp/provider_matrix_privkey.pkcs8.pem`, with
`basicConstraints=critical,CA:FALSE` and
`keyUsage=critical,digitalSignature,keyEncipherment`.
`tests/metadata_x509data_keys.rs`
publishes both certificates in one `X509Data` and checks that a message the
CA key signs does not verify. OpenSSL `4.1.0` generated them with
`genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048`,
`req -new -x509 -sha256 -days 36500 -subj "/CN=saml-rs test IdP CA"`, and
`x509 -req -sha256 -days 36500 -set_serial 2` over a request for
`/CN=saml-rs test IdP leaf`.

| Artifact | SHA-256 |
| --- | --- |
| `key/idp-chain/ca.key.pem` | `644eafd1a44502901a3a7e26ef0337ca0f2e2c9448f491554da319c2af4e8f66` |
| `key/idp-chain/ca.pem` | `9e88768bdaf4a6dade7d8c982005b94463108d266fe1eaac805de9f7936bcbe6` |
| `key/idp-chain/cert.pem` | `102381aafe7d96545b4811c57b1cda06a4d0aacc9576c54630f0bc254e3e5e5d` |

`key/idp-chain/renamed-ca.pem` certifies the same CA key under the subject
`/CN=saml-rs test IdP CA renamed`. `ca.pem` issued it, with
`basicConstraints=critical,CA:TRUE` and
`keyUsage=critical,keyCertSign,cRLSign`. `key/idp-chain/renamed-ca-cert.pem`
is a leaf that the renamed CA issued for the public key of
`key/idp/provider_matrix_privkey.pkcs8.pem`, with the leaf extensions above.
OpenSSL `4.1.0` generated both with `x509 -req -sha256 -days 36500`, serials
3 and 4.

| Artifact | SHA-256 |
| --- | --- |
| `key/idp-chain/renamed-ca.pem` | `2743ca1194cecc00bf1b19f04b2d90b02ea32299e93af037cf493acc8706c887` |
| `key/idp-chain/renamed-ca-cert.pem` | `69dd2ee57b1d91cdb64e1c60d5117b239baa83dda22a17a5118d0fe36e2da08b` |

## Certificate cycle

`key/certificate-cycle/a.pem` and `key/certificate-cycle/b.pem` are test-only
CA certificates for two RSA-2048 keys. Each names the other as its issuer and
is signed with the other's key, with `basicConstraints=critical,CA:TRUE` and
`keyUsage=critical,keyCertSign,cRLSign`. `tests/metadata_x509data_keys.rs`
publishes both in one `X509Data`. OpenSSL `4.1.0` generated them with
`genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048` and
`x509 -req -sha256 -days 36500`, serials 10 and 11. The private keys were not
kept.

| Artifact | SHA-256 |
| --- | --- |
| `key/certificate-cycle/a.pem` | `774be4da7f9176264d384f2d3361f1e705db762b470075ea9797573364b35e3e` |
| `key/certificate-cycle/b.pem` | `87dee247af552fde51de8cb292b842b25ec82cf7ef751548c51e1d24600f6451` |

## DSA signing fixture

`key/dsa/privkey.pkcs8.pem` and `key/dsa/cert.pem` are a test-only DSA key and
self-signed certificate for the DSAwithSHA1 test in
`tests/conformance_algorithms.rs`. The key has the 1024-bit prime and 160-bit
subgroup that XML Signature 1.1 §6.4.1 gives DSAwithSHA1. They were generated
with OpenSSL `4.1.0`:
`genpkey -genparam -algorithm DSA -pkeyopt pbits:1024 -pkeyopt qbits:160`,
`genpkey -paramfile`, and `req -new -x509 -sha256 -days 36500`.

| Artifact | SHA-256 |
| --- | --- |
| `key/dsa/privkey.pkcs8.pem` | `fd2113bad724f2e2e7b9e2f0bfa37c00d3dbb4574960a782cac71e56b180a6a2` |
| `key/dsa/cert.pem` | `0c2d076a4eb315d3ef6a3c8cb2a7b1b099bbba26a00cf0cfa3af46f893d5110c` |

The certificate SHA-256 fingerprint is
`59:E6:0F:80:00:09:B7:E7:50:0B:3B:96:B4:DF:94:7A:5A:0C:8B:0C:70:5E:0C:AE:B7:C9:01:53:61:5E:F3:FE`.

## 512-bit RSA rejection fixture

`key/rsa512/privkey.pkcs8.pem` and `key/rsa512/cert.pem` are a test-only
512-bit RSA key and self-signed certificate for the rejection tests in
`src/tests/provider_regression.rs`. They were generated with OpenSSL `4.1.0`:
`genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:512` and
`req -new -x509 -sha256 -days 36500`. The `RSA_512_SIGNATURE` constant is
`dgst -sha256 -sign` over `SAMLRequest=rsa-512`. `key/rsa512/response_signed.xml`
is `misc/response.xml` signed with that key by `construct_saml_signature` and
`RSA_SHA256` on the default `crypto-bergshamra` feature.

| Artifact | SHA-256 |
| --- | --- |
| `key/rsa512/privkey.pkcs8.pem` | `4a6968217335ba77cefc5d5716af42e6852ddb20b4578db20b0182163042e87c` |
| `key/rsa512/cert.pem` | `3a28ccd9ac1cba749fddd7b582b99b2e74bd81aeda839444f1d8953a1978a96c` |
| `key/rsa512/response_signed.xml` | `174c8031643eaa401aea519302e864d3aac25ad0840e2f62a2aebbdd7c6c6693` |

The certificate SHA-256 fingerprint is
`F5:90:41:E6:A5:8C:02:F5:68:5A:D0:E6:9C:1C:15:09:10:07:78:A5:7C:AD:79:30:E1:0C:74:60:4C:16:F2:1C`.

## RSA-SHA1 assertion fixture

`misc/response_assertion_signed_rsa_sha1.xml` is `misc/response.xml` with
its assertion signed by `sign_saml_xml` with `RSA_SHA1`, using the
`key/idp/provider_matrix_privkey.pkcs8.pem` and `key/idp/cert.cer` pair on
the default `crypto-bergshamra` feature. The signature is enveloped in the
assertion and has the enveloped-signature and exclusive canonicalization
transforms. The provider tests load it because `crypto-aws-lc` verifies
RSA-SHA1 but does not sign it.

| Artifact | SHA-256 |
| --- | --- |
| `misc/response_assertion_signed_rsa_sha1.xml` | `13d63bd59937cae3605e820edf538646bb1be07f872b99b3d0e14182791b35b8` |

## 1024-bit RSA fixture

`key/rsa1024/privkey.pkcs8.pem` and `key/rsa1024/cert.pem` are a test-only
1024-bit RSA key and self-signed certificate for the short-key tests in
`tests/conformance_algorithms.rs`. They are not part of the provider matrix
audit above. They were generated with OpenSSL `4.1.0`:
`genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:1024` and
`req -new -x509 -sha256 -days 36500`.

| Artifact | SHA-256 |
| --- | --- |
| `key/rsa1024/privkey.pkcs8.pem` | `55d85e3b69dabd23c64a80f95a04a6781b46f10e3dc18873a0691b73906bb0ef` |
| `key/rsa1024/cert.pem` | `c7f4594ff7a06722de3eedf4359f945e110f8f7603761ef94feeb88b510970dc` |

The certificate SHA-256 fingerprint is
`B6:95:E0:D1:5C:B7:AC:E1:A4:0E:0D:6B:55:4D:74:6C:B8:01:1C:05:81:DB:12:F3:84:B1:18:93:7F:61:51:6A`.

## Re-issued SP certificate fixture

`key/sp/cert.unencrypted.pkcs8.reissued.cer` is a test-only self-signed
certificate for the key in `key/sp/privkey.unencrypted.pkcs8.pem`, with the
subject of `key/sp/cert.unencrypted.pkcs8.cer` and serial 1. It stands for a
certificate re-issued without key rotation in `tests/signature_key_info.rs`.
It was generated with OpenSSL `4.1.0`:
`req -new -x509 -key key/sp/privkey.unencrypted.pkcs8.pem -sha256 -days 36500 -set_serial 1`.

| Artifact | SHA-256 |
| --- | --- |
| `key/sp/cert.unencrypted.pkcs8.reissued.cer` | `648011c07f1c534a2f6ef83366bcc5fc822da0bb4ce5fc6eb151bb829d76e54a` |

The certificate SHA-256 fingerprint is
`78:BC:C4:72:37:9A:F4:66:06:87:7E:8C:77:35:7D:CD:C1:6D:0E:43:02:F3:8C:11:52:9B:DE:B9:C3:44:D7:51`.

## Certificate for the passphrase-protected SP key

`key/sp/cert.encrypted.pkcs8.reissued.cer` is a test-only self-signed
certificate for the key in `key/sp/privkey.encrypted.pkcs8.pem`. Its upstream
partner is not kept here. `tests/typed_sso/encryption.rs` uses the pair to sign
and decrypt with a passphrase-protected key. It was generated with OpenSSL
`4.1.0`:
`req -new -x509 -key key/sp/privkey.encrypted.pkcs8.pem -sha256 -days 36500 -set_serial 1 -subj "/CN=saml-rs encrypted SP key test"`,
with the passphrase from upstream `test/key/keypass.txt`.

| Artifact | SHA-256 |
| --- | --- |
| `key/sp/cert.encrypted.pkcs8.reissued.cer` | `22f2f99036727e12fecccce29a0d64b26f7ec43897cbe20717c8421e9483b5e2` |

The certificate SHA-256 fingerprint is
`73:57:B0:45:7F:C6:2E:14:70:1F:12:08:A0:3B:D8:CD:7B:C4:C0:2E:13:AA:AB:13:6C:EF:03:2C:EB:88:EA:56`.

## ITfoxtec SP metadata

[ITfoxtec 4.23.1](https://github.com/ITfoxtec/ITfoxtec.Identity.Saml2/blob/4.23.1/src/ITfoxtec.Identity.Saml2/Schemas/Metadata/SsoDescriptorType.cs#L93-L99)
wrote [sp.xml](interop/itfoxtec-4.23.1/sp.xml) with a certificate hash in
each `KeyName`. The [generator](interop/itfoxtec-4.23.1/README.md) follows
the [ASP.NET Core sample](https://github.com/ITfoxtec/ITfoxtec.Identity.Saml2/blob/4.23.1/test/TestWebAppCore/Controllers/MetadataController.cs#L34-L57)
and supplies separate signing and encryption certificates.

## IdP-initiated HTTP-POST signatures

[Reproduce the POST captures](interop/POST.md) from the Axum example
IdPs. In both directories, `response.xml` has one signature on the response.
`both.xml` adds a separate signature on the assertion. Each file contains
the decoded `SAMLResponse` field, with RSA-SHA256 signatures and SHA-256
digests. The accounts and service providers are synthetic.

- `interop/shibboleth-5.3.0/` comes from Shibboleth IdP 5.3.0 with OpenSAML
  Java 5.3.0. The installer generated the key. `idp.xml` keeps the entity ID,
  public signing certificate, and POST SSO endpoint.
- `interop/simplesamlphp-2.5.2/` uses SimpleSAMLphp 2.5.2 and the Axum
  example's [IdP metadata](interop/simplesamlphp-2.5.2/idp.xml)
  and test signing key.

[The integration test](../external_sso_post.rs) validates the four signature cases
at 2026-12-17 00:04:40 UTC, inside their five-minute validity windows.
It validates Shibboleth's [encrypted-id.xml](interop/POST.md#encrypt-only-the-shibboleth-nameid)
at 2026-12-17 03:33:43 UTC. The SP uses the Axum test key pair in
`interop/keycloak-26.8.3/`.

## External SLO HTTP-Redirect fixtures

The fixtures under `tests/fixtures/interop/` are immutable interoperability
and regression inputs. They are not a conformance certification, an OASIS
requirement to test these products, or a release gate. Tests consume the
committed query strings verbatim and never regenerate them with `saml-rs`.

All private keys and certificates in this fixture group are intentionally
public, test-only material. They are not trust anchors and they are not for
use outside tests.
The metadata files are minimal documents assembled from the generation
configuration and the corresponding public test certificate; they are not
claims about a production deployment.

### Shibboleth IdP 5.2.3 → saml-rs SP

| Field | Value |
| --- | --- |
| Producer and role | Shibboleth Identity Provider, IdP-initiated `LogoutRequest` |
| Product version | Shibboleth Identity Provider `5.2.3` |
| Distribution | Maven release artifact `net.shibboleth.idp:idp-distribution:5.2.3:zip` |
| Distribution SHA-256 | `5ad3f26cfbb76c94137b79c0ccc35c068b19e209c5f8e32b9787bafb73446e96` |
| Release source | `https://codeberg.org/Shibboleth/java-identity-provider`, tag `5.2.3`, commit `bbd2a2e17b39bbb950b9f67eb09bee48b4860452` |
| Integration harness | `https://codeberg.org/Shibboleth/java-idp-integration-tests`, commit `948a900d78e58b41fbeedf6b2557e3ce17229d69` |
| IdP testbed | Snapshot `5.2.3-20260617.132935-11`; WAR SHA-256 `7793a24d2ab04638ac0b305bc937144b7389a4e22724749fdf0ea7ff0f7857a5`; classes JAR SHA-256 `bb76db0ac097c36d2a03b7742c9691f65648db67c86159fe0b61e022bf48ffd3` |
| Runtime | Eclipse Temurin `17.0.19+10`, Maven `3.9.16`, Jetty `12.1.10`, Chrome `150.0.7871.129`, Selenium `4.44.0` |
| Binding and encoder | Full IdP product flow over HTTP-Redirect, captured from Chrome's network log |
| Direction under test | `ServiceProvider::receive_slo` |
| Entity ID | `https://idp.example.org` |
| Destination | `https://localhost:24720/sp/SAML2/Redirect/SLO` |
| Signature | RSA-SHA256 detached Redirect signature |
| Subject identifier | Default `<EncryptedID>` emitted by the configured IdP |
| RelayState | Absent |
| License/source note | Shibboleth IdP is distributed under Apache License 2.0; only emitted test data and locally generated test credentials are committed |

The official integration harness installed the release IdP, started it in
Jetty, completed SSO and consent against the official testbed SP, enabled
tracked SP sessions, and then followed the IdP's global-logout propagation
flow. Chrome captured the request that the running IdP sent to the testbed
SP's Redirect SLO endpoint. The part after `?` is committed unchanged as
`logout-request.query`.

The IdP installer generated the committed RSA-3072 test signing key and
certificate for that run. `idp-metadata.xml` is a minimal receiver-side
descriptor assembled from the captured certificate, query issuer, and
runtime endpoints; it is not a verbatim product metadata export. The exact
harness patch, Maven settings, commands, and extraction command are recorded
in [the reproduction recipe](interop/REPRODUCING.md#shibboleth-idp-523).

Shibboleth emitted `<EncryptedID>` in this default front-channel flow.
`saml-rs` authenticates and parses the request and exposes its SessionIndex.
It decrypts the identifier only with a decryption key. The encrypted key
targets the testbed entity `https://sp.example.org`, not the receiver
configured in this regression test, which has no decryption key, so the
identifier stays unread. The fixture therefore proves authenticated parsing
only: it does not prove subject correlation, session invalidation, or complete
Session Participant processing under SAML Core section 3.7.3.1. Decrypting
this vector needs the testbed SP key, which is not committed, so it does not
claim typed subject-processing interoperability.

| Artifact | SHA-256 |
| --- | --- |
| `shibboleth-idp-5.2.3/logout-request.query` | `b8e4d96aaa902c180d491f314fe4e47f6b2bfa18cd2900f243b9fa651770fffb` |
| `shibboleth-idp-5.2.3/idp-metadata.xml` | `78a6c50559969f88ee82d141ceb01a1fc8cedb7314033647be82a8d33e29898f` |
| `shibboleth-idp-5.2.3/idp-signing-cert.pem` | `a9103584081e85f02d146c7ccae7ce219cd88a167ed0df798c8b37f4ad00f435` |
| `shibboleth-idp-5.2.3/idp-signing-key.pem` | `fd97cd3c7bb5386048d74cce24fe77a626f76c9bbcbc53025407f752f43c3d18` |

The certificate SHA-256 fingerprint is
`8A:4B:D0:22:0E:54:DE:F3:38:C5:60:07:7C:BE:1B:93:E5:B9:18:0A:25:49:A4:8D:25:DC:E4:7E:2F:E0:09:92`.

### SimpleSAMLphp 2.5.2 SP → saml-rs IdP

| Field | Value |
| --- | --- |
| Producer and role | SimpleSAMLphp configured as a Service Provider, SP-initiated `LogoutRequest` |
| Product version | SimpleSAMLphp `2.5.2`, release commit `e04c29a` |
| Distribution | https://github.com/simplesamlphp/simplesamlphp/releases/download/v2.5.2/simplesamlphp-2.5.2-full.tar.gz |
| Distribution SHA-256 | `1394883cc15fb532b9cbac899377caac72163aaab964c0c67a793a69142a8902` (published on the `v2.5.2` release page) |
| SLO implementation dependency | `simplesamlphp/saml2-legacy` `v4.20.3`, commit `b43d5d10ea1180f478ddcd677ff13bb324cfa866` from the release's `composer.lock` |
| Runtime | PHP `8.3.32`, container image digest `sha256:2a3f699b6cb31e5638c5432e4d37d4047853ba6351a692c91e0a073af00a55cc` |
| Binding and encoder | HTTP-Redirect via `SAML2\HTTPRedirect::getRedirectURL` |
| Direction under test | `IdentityProvider::receive_slo` |
| Entity ID | `https://sp.example.test/saml2` |
| Destination | `https://idp.example.test/slo/redirect` |
| Signature | RSA-SHA256 detached Redirect signature |
| RelayState | `simplesamlphp-sp-state` |
| License/source note | SimpleSAMLphp and `saml2-legacy` are LGPL-2.1-or-later; only emitted test data and locally generated test credentials are committed |

The full release archive was run without modifying its source or vendor tree.
The SimpleSAMLphp global configuration set `certdir=/fixtures`. The hosted SP
metadata set `entityid`, `privatekey`, `certificate`, `sign.logout=true`, and
`signature.algorithm` to RSA-SHA256. The remote IdP metadata set its entity ID
and `sign.logout=true`. Production helper
`SimpleSAML\Module\saml\Message::buildLogoutRequest` created and signed the
request; the test ID, timestamp, destination, RelayState, persistent NameID,
and two SessionIndex values were then set before production
`SAML2\HTTPRedirect::getRedirectURL` emitted the URL. The part after `?` is
committed unchanged as `logout-request.query`.

The generation-only PHP script, downloaded release archive, and PHP container
are not repository inputs. Its complete source, SHA-256, and exact container
command are preserved in
[the reproduction recipe](interop/REPRODUCING.md#simplesamlphp-252).

| Artifact | SHA-256 |
| --- | --- |
| `simplesamlphp-2.5.2/logout-request.query` | `e2aba02abd802a6b14f392ca05d52693223324956fa5cd680a48193d1ffc3688` |
| `simplesamlphp-2.5.2/sp-metadata.xml` | `6a328f1fb906df715b13c408e8b79300a5f0971cc4c1832edaa497f907567719` |
| `simplesamlphp-2.5.2/sp-signing-cert.pem` | `5d716dea2429aacbe29b750f5680e8276d7d71e7a4b1498c96aab46dd8245408` |
| `simplesamlphp-2.5.2/sp-signing-key.pem` | `37b34025f8f0550c2013944db90d91c87a06f4b6f79e265dd528a30215ace306` |

The RSA-2048 key and self-signed certificate were generated with OpenSSL
`3.6.2` using `genpkey` and `req -new -x509 -sha256 -days 3650`. The
certificate SHA-256 fingerprint is
`51:69:56:63:DC:8D:51:FA:6A:42:37:F2:4B:D2:08:15:24:A7:1A:70:91:84:FF:12:7F:02:9F:DF:78:7A:8F:6D`.

## Fixture Groups

Every committed fixture belongs to one of these groups. Each fixture has one
canonical path; tests and unit tests load it from that path.

- `tests/fixtures/misc/**` - historical samlify XML request, response, and
  metadata cases, and the RSA-SHA1 assertion fixture described above. `misc/spmeta.xml` and `misc/sp_metadata_98.xml` bind the
  metadata namespace as the default namespace of their root
  `EntityDescriptor`. Upstream binds it to an `md` prefix that no element
  uses, which leaves their role descriptors outside the metadata namespace.
  `misc/idpmeta.xml`, `misc/idpmeta_rollingcert.xml`,
  `misc/idpmeta_share_cert.xml`, and `misc/spmeta.xml` bind the XML
  Signature namespace as the default namespace of each `KeyInfo`. Upstream
  leaves `KeyInfo` and its `X509Data` in the metadata namespace, where a
  `KeyDescriptor` holds no key.
- `tests/fixtures/key/idp/**` and `tests/fixtures/key/sp/**` - historical
  samlify IdP and SP test certificates and keys. `key/idp/README.md` maps each
  IdP private key to its certificate.
- `tests/fixtures/key/dsa/**` - the DSA signing fixture described above.
- `tests/fixtures/key/{prime256v1,secp384r1,secp521r1,ed25519}/**` - the
  elliptic-curve signing fixtures described above.
- `tests/fixtures/key/rsa512/**` - the 512-bit RSA rejection fixture described
  above.
- `tests/fixtures/key/idp-chain/**` - the identity provider certificate chain
  described above.
- `tests/fixtures/key/certificate-cycle/**` - the certificate cycle described
  above.
- `tests/fixtures/interop/**` - immutable external interoperability inputs and
  associated public test-only keys and metadata. The signing keys and
  certificates are not loaded by tests; they are kept with their SHA-256
  values. The SimpleSAMLphp recipe in `interop/REPRODUCING.md` reads its
  committed key; the Shibboleth key and certificate are the ones its installer
  generated for the capture, and a new run generates a fresh pair.

The SP signing pair is `key/sp/privkey.unencrypted.pkcs8.pem` with
`key/sp/cert.unencrypted.pkcs8.cer`. `key/sp/privkey.encrypted.pkcs8.pem` is
a different, passphrase-protected key that tests load to exercise encrypted
private-key loading, paired with `key/sp/cert.encrypted.pkcs8.reissued.cer`.

Byte-identical copies of `misc/` documents at the top of `tests/fixtures/`,
and the flat `key/idp_cert.cer`, `key/sp_cert.cer`, `key/sp_signing_cert.cer`,
`key/sp_privkey.pem`, and `key/sp_privkey_enc.pem` copies of `key/idp/` and
`key/sp/` files, were removed in favour of the canonical paths above. Samlify
fixtures that no test loaded were removed as well. These kept files have
their partner only upstream, in samlify at the pinned commit:

| Kept file | Partner upstream |
| --- | --- |
| `key/sp/privkey.encrypted.pkcs8.pem` | `test/key/sp/cert.encrypted.pkcs8.cer` |
| `key/sp/cert.cer` | `test/key/sp/privkey.pem` |
| `key/idp/cert2.cer` | `test/key/idp/privkey2.pem` |
| `key/idp/encryptionCert.cer` | `test/key/idp/encryptKey.pem` |

## Two connections with PySAML2 7.5.4

[Scaler Tech Laravel SAML2 2.7.2](https://github.com/scaler-tech/laravel-saml2/tree/765b4bb0c56c1fb13b14779e843cd935c5b2eb6a#default-routes)
uses a tenant UUID in each metadata and ACS route. The application selects
the connection. The fixtures in `interop/pysaml2-7.5.4/` use `first` and
`second` as synthetic route keys. PySAML2 produced both responses.

Run the captures through the public SP API with
`cargo test --locked --test unsolicited_idp_resolution each_connection`.
Each connection accepts its own POST. The other connection rejects the XML
signature. With the original IdP descriptor, the other SP rejects the
destination. The test checks both refusals before accepting the response
so a replay cannot explain either refusal.

To capture fresh XML, use PySAML2 7.5.4 with xmlsec1 1.3.13 and the
`Server.create_authn_response` call in `examples/axum-sp/pysaml2_idp.py`.

1. For each route key, set the IdP entity ID to
   `https://<key>.example.com/metadata`. Use the signing credentials from
   `signing_credentials()` for `first` and `second_credentials()` for `second`.
2. Load SP metadata with entity ID `https://service.example.com/saml2/<key>/metadata`
   and one HTTP-POST ACS at `https://service.example.com/saml2/<key>/acs`,
   index 0. Pass those URLs as `sp_entity_id` and `destination`.
3. Set `in_response_to=None` and `identity={}`. Keep the example's email
   NameID, password context, and RSA-SHA256 signatures on both elements.
4. Save `str(response)` as `<key>.xml` before binding. Update the test clock
   to a Unix timestamp inside both assertions' validity windows. The committed
   captures use 2026-12-17 00:03:20 UTC for validation.

## Keycloak encrypted POST responses

[Keycloak 26.8.3](interop/keycloak-26.8.3/) produced four signed responses
for the synthetic user Alice in the Axum SP example realm. Each response file
contains the decoded `SAMLResponse` from an IdP-initiated POST form.
The directory also holds byte-for-byte copies of the example files
`examples/axum-sp/keycloak/idp-metadata.xml`, `examples/axum-sp/keys/sp-cert.pem`
and `examples/axum-sp/keys/sp-key.pem`. Cargo excludes the nested example
package. The previous key pair comes from `key/sp/`.
See [how to reproduce the captures](interop/REPRODUCING.md#keycloak-2683).

## Keycloak broker request

[Keycloak 26.8.3](interop/keycloak-26.8.3/) generated `broker-sp.xml` and
`broker.query` in the same temporary realm. The query preserves the signed
Redirect parameters, including the synthetic session's RelayState. The
broker's private key stayed in the disposable container.
See [how to reproduce the request](interop/REPRODUCING.md#signed-broker-request-over-http-redirect).

## PySAML2 7.5.5 persistent name identifier change

[The SOAP request](interop/pysaml2-7.5.5/manage-name-id.xml) adapts
[PySAML2's SP flow](https://github.com/IdentityPython/pysaml2/blob/v7.5.5/tests/test_67_manage_name_id.py#L37)
to a persistent identifier. All values are synthetic. PySAML2 binds
`ns0` to SOAP on the envelope and rebinds it to SAML on the request.
[OpenAM](https://doc.openidentityplatform.org/openam/admin-guide/chap-federation)
supports this operation to change the SP identifier for linked accounts.

Run this snippet with Python 3.12, `pysaml2==7.5.5`, and `xmlsec1` on
`PATH`. The printed request differs from the capture only in `IssueInstant`.

```python
from saml2 import BINDING_SOAP
from saml2.client import Saml2Client
from saml2.config import SPConfig
from saml2.saml import NAMEID_FORMAT_PERSISTENT, NameID
from saml2.samlp import NewID

sp = "https://sp.example.com/metadata"
dest = "https://idp.example.com/nameid"
client = Saml2Client(config=SPConfig().load({"entityid": sp, "service": {"sp": {}}}))
mid, req = client.create_manage_name_id_request(
    dest, message_id="_sp_manage_request",
    name_id=NameID(format=NAMEID_FORMAT_PERSISTENT, text="current-value",
                   name_qualifier="https://idp.example.com/metadata", sp_name_qualifier=sp),
    new_id=NewID(text="sp-alias"),
)
print(client.apply_binding(BINDING_SOAP, str(req), dest, "")["data"])
```

From the repository root, capture the Rust IdP's reply to the checked-in
request. The test assumes a mutually authenticated, integrity-protected
channel. It checks that the application receives `sp-alias` as the new ID.

```sh
cargo test -p saml-rs --test name_id_management sp_initiated_new_id -- --nocapture |
    rg '^<soap:Envelope' > response.xml
```

In the same Python session, read the fresh reply. PySAML2 parsed a
`Success` response to `_sp_manage_request`. Check the correlation explicitly.

```python
from pathlib import Path
from saml2.samlp import STATUS_SUCCESS

xml = Path("response.xml").read_text()
reply = client.parse_manage_name_id_request_response(xml, BINDING_SOAP).response
assert reply.in_response_to == mid
assert reply.status.status_code.value == STATUS_SUCCESS
```

## Sustainsys StubIdP 2.12.0

[Sustainsys recommends StubIdP for integration tests](https://github.com/Sustainsys/Saml2/blob/v2.12.0/nuget/README.md#L24).
[Select Artifact instead of the default HTTP POST](https://github.com/Sustainsys/Saml2/blob/v2.12.0/Sustainsys.Saml2.StubIdp/Views/Home/Index.cshtml#L122-L126).
The [response model](https://github.com/Sustainsys/Saml2/blob/v2.12.0/Sustainsys.Saml2.StubIdp/Models/AssertionModel.cs#L84-L93)
uses the [metadata entity ID](https://github.com/Sustainsys/Saml2/blob/v2.12.0/Sustainsys.Saml2.StubIdp/Models/MetadataModel.cs#L16).
The [artifact binding](https://github.com/Sustainsys/Saml2/blob/v2.12.0/Sustainsys.Saml2/WebSso/Saml2ArtifactBinding.cs#L148-L182)
hashes that ID for the source and uses endpoint index zero.

The [controller](https://github.com/Sustainsys/Saml2/blob/v2.12.0/Sustainsys.Saml2.StubIdp/Controllers/ArtifactResolveController.cs#L38-L75)
signs the inner response when the certificate is set. Its unsigned wrapper
always names `https://idp.example.com` as issuer in the default assertion
namespace. The SP reads that value and returns `IssuerMismatch` before SSO.

The offline test uses the controller template and a Rust response signed
with the test key in `tests/fixtures/key/sp`. It supplies a fresh request ID
and request time. Only the control with the metadata issuer and matching
`InResponseTo` establishes a session for `user@example.com`. A different
request ID yields `InResponseToMismatch`.

`SoapChannel::mutually_authenticated_confidential()` records the caller's
assurance of mutual authentication, integrity, and confidentiality.
The test opens no connection. A live caller must provide those guarantees,
for example with mutual TLS. The test makes no claim about the hosted
service's transport or its signing key.

Refresh the template from the repository root and run the test.

```sh
cd tests/fixtures/interop/sustainsys-2.12.0
gh api 'repos/Sustainsys/Saml2/contents/Sustainsys.Saml2.StubIdp/Controllers/ArtifactResolveController.cs?ref=v2.12.0' -H 'Accept: application/vnd.github.raw+json' |
  sed -n '59,75p' | sed 's/^@"//;s/";$//;s/""/"/g' > response.xml
cd ../../../..
cargo test --offline --locked --lib sustainsys_artifact_response
```

## Crewjam assertion with AES-256-GCM

The [crewjam/saml v0.6.3 IdP and SP integration](https://github.com/crewjam/saml/blob/v0.6.3/identity_provider_assertion_encrypter_test.go#L65-L96)
uses AES-256-GCM when the SP advertises it. The
[default IdP](https://github.com/crewjam/saml/blob/v0.6.3/identity_provider.go#L1737-L1754)
uses RSA-OAEP-MGF1P with SHA-1 and falls back to AES-128-CBC when the SP lists no supported cipher.

The [Go producer](../../interop/crewjam/cmd/encrypted-post/main.go) sets `AssertionEncrypter` to
[`xmlenc.OAEP_SHA256()` with `AES256GCM`](https://github.com/crewjam/saml/blob/v0.6.3/identity_provider_test.go#L1390-L1397).
This selects XML Encryption 1.1 RSA-OAEP with SHA-256 for both the digest and MGF1.
The IdP signs the assertion and response with RSA-SHA256. It uses the test
key pairs in `tests/fixtures/key/idp` and `tests/fixtures/key/sp`.
Both sides use Unix time `1797465880`.

Run these commands from the repository root with Go 1.25 or later.
The first command replaces `interop/crewjam-0.6.3/response.xml` under
`tests/fixtures` with the decoded POST field. IDs and ciphertext change.

```sh
(cd interop/crewjam && go run ./cmd/encrypted-post)
cargo test --offline --locked --test conformance_algorithms crewjam
```

The Rust SP accepted the unsolicited POST with its default algorithm policy.
It recovered NameID `alice-42` and both `eduPersonAffiliation` values,
`member` and `staff`. The Keycloak captures check key rotation with a
different producer. They do not exercise crewjam's signed assertion and
multi-valued attribute together.

## Encrypted mapping source

XMLSec 1.3.13 (OpenSSL) produced the `EncryptedData` in
[the mapping request](interop/xmlsec1-mapping.xml). It encrypted a persistent
`NameID` with value `source-alice`, `NameQualifier="https://idp.example.org"`
and `SPNameQualifier="https://shop.example.org"`. The template uses AES-128-GCM
and wraps the session key with RSA-OAEP for `key/idp/cert.cer` (`KeyName` of
`idp`). The request around that element comes from the plaintext mapping test.

## RSA-SHA1 logout request

XMLSec 1.3.13 with OpenSSL signed the [POST logout request](interop/xmlsec1-logout-rsa-sha1.xml)
with `key/sp/privkey.unencrypted.pkcs8.pem`. The test IdP publishes the
matching certificate. The SHA-256 reference digest and exclusive
canonicalization let the test isolate the RSA-SHA1 signature method.
AWS-LC can verify this request without signing it.

To verify the fixture from the repository root, run this command.
The request omits `KeyInfo`, so XMLSec selects the supplied key by type.

```sh
xmlsec1 --verify --lax-key-search --id-attr:ID LogoutRequest \
  --pubkey-cert-pem tests/fixtures/key/sp/cert.unencrypted.pkcs8.cer \
  tests/fixtures/interop/xmlsec1-logout-rsa-sha1.xml
```

## Shared XML Encryption key

`shared-encrypted-key.xml` is a synthetic SAML attribute statement.
xmlsec1 1.3.13 encrypted two UTF-8 attributes with AES-256-GCM using
the same random 32-byte key and separate nonces. OpenSSL 4.1.1
`pkeyutl -encrypt` wrapped the key with the public key from
`key/sp/cert.unencrypted.pkcs8.cer`, RSA-OAEP, SHA-256 and MGF1-SHA256.
The statement places the wrapped key beside the first ciphertext.
Both `RetrievalMethod` elements refer to it.

From the repository root, check each reference independently. The
attributes contain `mail-value` and `role-value`, respectively.

```sh
for n in 1 2; do
  xmlsec1 decrypt --privkey-pem:sp tests/fixtures/key/sp/privkey.unencrypted.pkcs8.pem \
    --id-attr:Id EncryptedKey --node-xpath "(//*[local-name()='EncryptedData'])[$n]" \
    tests/fixtures/shared-encrypted-key.xml
done
```
