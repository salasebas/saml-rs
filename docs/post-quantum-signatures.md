# ML-DSA and SLH-DSA in SAML signatures

The default build can sign and verify with nine parameter sets. Outbound
signatures still default to RSA-SHA256. No independent SAML peer has
demonstrated a two-way exchange in this assessment. Keep the current
defaults and defer a new API.

## What the default build accepted

On 17 December 2026, both roles used saml-rs at `6a2cbb32` with the
[locked dependencies](../Cargo.lock). `cargo tree --locked` showed
Bergshamra 0.12.3, kryptering 0.8.3, ml-dsa 0.1.3 and slh-dsa 0.2.0.
The [default features](../Cargo.toml) include `crypto-rustcrypto` and
`crypto-post-quantum`. The latter alone supplies no provider.

Each Yes covers both signing and verification. The IdP received a signed
Redirect request. The SP received a signed POST response with a SHA-256
reference digest. Both builders loaded a matching OpenSSL PKCS#8 key and
X.509 certificate. Both receivers used certificates from the other role's
metadata. The last two columns count the detached signature alone.

| Method suffix | Certificate and key | XML | Redirect | Bytes | Base64 characters |
| --- | --- | --- | --- | ---: | ---: |
| `ml-dsa-44` | Yes | Yes | Yes | 2420 | 3228 |
| `ml-dsa-65` | Yes | Yes | Yes | 3309 | 4412 |
| `ml-dsa-87` | Yes | Yes | Yes | 4627 | 6172 |
| `slh-dsa-sha2-128s` | Yes | Yes | Yes | 7856 | 10476 |
| `slh-dsa-sha2-128f` | Yes | Yes | Yes | 17088 | 22784 |
| `slh-dsa-sha2-192s` | Yes | Yes | Yes | 16224 | 21632 |
| `slh-dsa-sha2-192f` | Yes | Yes | Yes | 35664 | 47552 |
| `slh-dsa-sha2-256s` | Yes | Yes | Yes | 29792 | 39724 |
| `slh-dsa-sha2-256f` | Yes | Yes | Yes | 49856 | 66476 |
| `slh-dsa-shake-` with the same six endings | No matching pair | No | No | Same as SHA2 | Same as SHA2 |

OpenSSL generated a SHAKE-128f pair, but the builder rejected the private
key. The other SHAKE results follow from the absence of SHAKE variants in
Bergshamra's `bergshamra-crypto/src/sign.rs:20-28`. Their sizes come from
FIPS 205. The [provider table](conformance/xml-security-algorithms.md#provider-supported-set)
and kryptering's `src/backend.rs:374-402,688-760` exclude these signatures
on RustCrypto without the post-quantum feature, AWS-LC and FIPS. Those
builds were inspected in source only.

The [XML limits](../src/xml/dom.rs) default to 1 MiB for the document and
for text in one element. The certificate and XML markup also consume space.
The [Redirect decode limit](conformance/browser-bindings.md#received-query-policies)
defaults to 1 MiB for the decoded and inflated message. It does not bound
the URL. Add the endpoint, request, other fields and percent encoding to
the base64 count before comparing with proxy and server limits.

## Policy and key selection

- [Fixed signing](../src/config/algorithms.rs) accepts a full URI through
  `SignatureAlgorithm::Custom`. The [reference digest](../src/crypto/sign.rs)
  defaults to SHA-256 for these methods. Redirect signs encoded query
  parameters directly and has no XML reference.
- For ML-DSA-44 and SLH-DSA-SHA2-128f, the IdP accepted signed POST and
  Redirect requests under `ExcludeWeakAlgorithms` (the default) and
  `AllowWeakAlgorithms`. Both bindings returned `AlgorithmUnsupported`
  under `StrictRsaSha2`. The [profile check](../src/crypto/signature_profile.rs)
  applies the same method rules to the other sets.
- [Credential validation](../src/crypto/keys.rs) compares exported public
  keys. Substituting the fixture RSA certificate for either test certificate
  failed at configuration. The probe imports local metadata with
  `MetadataTrustPolicy::Unverified`. It proves neither certificate chain
  validation nor authentication of the metadata publisher.
- [External signers](conformance/xml-security-algorithms.md#external-signing)
  require RSA-SHA256. [Peer selection](../src/config/builders/signing.rs)
  accepts only named RSA SHA-2 methods. Neither path selects these URIs.

## Which identifiers apply

[FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) and
[FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) specify the algorithms.
For X.509, [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html) assigns
`2.16.840.1.101.3.4.3.17` through `.19` in ML-DSA table order.
[RFC 9909](https://www.rfc-editor.org/rfc/rfc9909.html) assigns `.20`
through `.25` for SHA2 and `.26` through `.31` for SHAKE in the same
128s, 128f, 192s, 192f, 256s, 256f order.

The [IANA XML Security URIs registry](https://www.iana.org/assignments/xml-security-uris/)
lists neither family. [RFC 9231](https://www.rfc-editor.org/rfc/rfc9231.html)
defines no method for them. [SAML errata E50 and E81](conformance/xml-security-algorithms.md)
allow additional algorithms.

- The probe appends each suffix to `http://www.w3.org/2026/08/xmldsig-more#`
  from [Internet-Draft 12, §§3.3.15 through 3.3.17](https://datatracker.ietf.org/doc/html/draft-eastlake-rfc9231bis-xmlsec-uris-12#section-3.3.15).
  These identifiers remain provisional.
- Bergshamra also maps the nine supported suffixes under the private
  `http://www.aleksey.com/xmlsec/2025/12/xmldsig-more#` prefix in
  `bergshamra-core/src/algorithm.rs:90-129`. The probe used only the draft prefix.
- The probe omitted context. The draft names `SignatureContext`.
  Bergshamra reads `MLDSAContextString` and `SLHDSAContextString` in
  `bergshamra-dsig/src/sign.rs:482-496` and `src/verify.rs:1167-1180`.
  Require provider support and independent vectors before using a nonempty context.

## Reproduce the check

Use Bash in a disposable checkout with OpenSSL 4.1.1. The temporary test
reuses [the algorithm exchange](../tests/conformance_algorithms.rs).
Choose any Yes row for `ALG`. OpenSSL must accept the original bytes and
reject the appended byte with `Signature Verification Failure`.

```bash
set -eu
export ALG=ml-dsa-44
WORK=$(mktemp -d)
export WORK
openssl req -newkey "$ALG" -nodes -x509 -subj /CN=test \
    -keyout "$WORK/$ALG.key" -out "$WORK/$ALG.crt"
test ! -e tests/pq_probe.rs
cat tests/conformance_algorithms.rs - >tests/pq_probe.rs <<'RUST'

#[test]
fn probe() -> Result<(), Box<dyn std::error::Error>> {
    let dir = std::path::PathBuf::from(std::env::var("WORK")?);
    let name = std::env::var("ALG")?;
    let key = std::fs::read_to_string(dir.join(format!("{name}.key")))?;
    let cert = std::fs::read_to_string(dir.join(format!("{name}.crt")))?;
    let uri = format!("http://www.w3.org/2026/08/xmldsig-more#{name}");
    let policy = || signing(SignatureAlgorithm::Custom(uri.clone()));
    let side = || signed_with(policy(), &key, &cert);
    let pair = peers(side(), side(), XmlPolicy::default())?;
    let exchange = signed_redirect_request_then_post_response(&pair, alice())?;
    assert_eq!(exchange.redirect_sig_alg, uri);
    assert_eq!(verified_algorithms(&exchange.session), [uri.as_str()]);
    assert_eq!(algorithm_attributes(&exchange.response_xml, "DigestMethod"),
        [saml_rs::constants::digest_algorithm::SHA256]);
    let start = pair.sp.start_sso(&pair.idp_descriptor, StartSso::redirect())?;
    let url = Url::parse(start.outbound.redirect_url()?)?;
    let (bytes, _) = url.query().ok_or("query")?.split_once("&Signature=").ok_or("signature")?;
    let sig = url.query_pairs().find(|(k, _)| k == "Signature").ok_or("signature")?.1;
    std::fs::write(dir.join("message"), bytes)?;
    std::fs::write(dir.join("signature"), STANDARD.decode(sig.as_bytes())?)?;
    Ok(())
}
RUST
cargo test --locked --test pq_probe probe
openssl x509 -in "$WORK/$ALG.crt" -pubkey -noout >"$WORK/public"
verify_signature() {
    openssl pkeyutl -verify -pubin -inkey "$WORK/public" -rawin \
        -in "$WORK/message" -sigfile "$WORK/signature"
}
wc -c <"$WORK/signature"
openssl base64 -A -in "$WORK/signature" | wc -c
verify_signature
printf x >>"$WORK/message"
if result=$(verify_signature); then exit 1; fi
printf '%s\n' "$result"
test "$result" = "Signature Verification Failure"
```

## What blocks the ML-DSA trial

None of the SAML paths below can sign XML with ML-DSA-44, ML-DSA-65 or
ML-DSA-87. We checked the source on 19 December 2026. We did not run a
cross-peer exchange or measure its CPU time, XML size or Redirect URL length.

OpenSSL verified all nine original Redirect signatures and rejected each
altered input. It did not process SAML or XML. The local `xmlsec1 1.3.13`
OpenSSL build listed neither family in `xmlsec1 --list-transforms`.

In [crewjam/saml at 7dcc89e6](https://github.com/crewjam/saml/blob/7dcc89e61df7bb076974abf55fda0947cd6c44d0/service_provider.go#L1135-L1139),
the SP skips POST request signing with an empty `SignatureMethod`.
Its [configured signer](https://github.com/crewjam/saml/blob/7dcc89e61df7bb076974abf55fda0947cd6c44d0/service_provider.go#L1237-L1255)
rejects methods outside RSA and ECDSA.
On receipt, the [SP calls goxmldsig](https://github.com/crewjam/saml/blob/7dcc89e61df7bb076974abf55fda0947cd6c44d0/service_provider.go#L3096-L3102).
Version 1.6.1 [rejects unknown methods](https://github.com/russellhaering/goxmldsig/blob/v1.6.1/validate.go#L271-L274).
Its [verification table](https://github.com/russellhaering/goxmldsig/blob/v1.6.1/xml_constants.go#L114-L123)
lists only RSA and ECDSA.

In Keycloak at `da62ea71`, the [SAML client](https://github.com/keycloak/keycloak/blob/da62ea71b8f677f1b2f3a845024f6ac0f8f00f5b/services/src/main/java/org/keycloak/protocol/saml/SamlClient.java#L57-L65)
defaults to RSA-SHA256. Its [signature algorithm setting](https://github.com/keycloak/keycloak/blob/da62ea71b8f677f1b2f3a845024f6ac0f8f00f5b/saml-core/src/main/java/org/keycloak/saml/SignatureAlgorithm.java#L28-L35)
offers only RSA and DSA.

In PySAML2 v7.5.5, [`Entity.sign`](https://github.com/IdentityPython/pysaml2/blob/v7.5.5/src/saml2/entity.py#L492-L510)
checks the selected method against an
[RSA-only list](https://github.com/IdentityPython/pysaml2/blob/v7.5.5/src/saml2/xmldsig/__init__.py#L49-L56).
Changing the XML security backend alone cannot enable ML-DSA on this path.

## Conditions for a SAML trial

Start with ML-DSA-44 for its smaller signature if a versioned independent
SAML peer can both emit and consume the same XML method, certificate format,
context and digest. Otherwise use the first set both sides support.
For example, in an unpublished fixture, have an independent SP sign a POST
`AuthnRequest` for the saml-rs IdP and verify the IdP's signed POST
`Response`. Use the same draft URI in both directions, X.509 certificates,
an empty context and SHA-256 reference digests.
Before exposing a combination, verify both directions with pinned keys,
altered content, wrong keys, unknown methods and policy rejection. Confirm
classical exchanges still work. Measure CPU time and complete message sizes.
Qualify Redirect separately against actual URL limits. Keep SLH-DSA
conditional on independent support with little extra integration work.
