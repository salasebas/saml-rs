# Resolve a Rust login artifact with SimpleSAMLphp

Run this command from the checkout root with Rust and Docker.

```sh
bash interop/simplesamlphp/run.sh
```

The [SimpleSAMLphp 2.5.6 SP controller](https://github.com/simplesamlphp/simplesamlphp/blob/v2.5.6/modules/saml/src/Controller/ServiceProvider.php#L279-L284)
uses `SAML2\HTTPArtifact` from `simplesamlphp/saml2-legacy` 4.21.4.
The [SP setup guide](https://github.com/simplesamlphp/simplesamlphp/blob/v2.5.6/docs/simplesamlphp-artifact-sp.md#L4-L10)
uses `ProtocolBinding` to request artifact delivery. This check starts at
the ACS with an unsolicited login, so it skips the authentication request.

The [Rust IdP](../../examples/simplesamlphp/main.rs) issues a type 0x0004
artifact. PHP reads the redirect query, selects endpoint 0 from IdP metadata,
and [signs the SOAP request](https://github.com/simplesamlphp/saml2-legacy/blob/v4.21.4/src/SAML2/HTTPArtifact.php#L97-L149).
The PHP server passes the envelopes through local pipes to the same Rust
process that holds the artifact. Docker disables external networking.
The example models a confidential channel with integrity protection inside
this isolated test. It uses the public test keys under `tests/fixtures/key`.
It does not test TLS. Use a protected transport in a deployment.

## What PHP verifies

On PHP 8.4.27 the command printed this line.

```text
ArtifactResponse and Response verified. RelayState preserved for alice.
```

The [binding](https://github.com/simplesamlphp/saml2-legacy/blob/v4.21.4/src/SAML2/HTTPArtifact.php#L151-L169)
copies `RelayState` and adds the outer `ArtifactResponse` as a validator
for the inner `Response`. [Message::validate](https://github.com/simplesamlphp/saml2-legacy/blob/v4.21.4/src/SAML2/Message.php#L250-L273)
stops at the first validator that completes without an exception.
The SP does not require both signatures. By default,
[processResponse](https://github.com/simplesamlphp/simplesamlphp/blob/v2.5.6/modules/saml/src/Message.php#L672-L679)
allows a signed assertion when the response lacks a signature
([assertion check](https://github.com/simplesamlphp/simplesamlphp/blob/v2.5.6/modules/saml/src/Message.php#L765-L770)).
Setting `response.require_signed` in `saml2int.conf.php` requires the
response check to pass. It still uses the combined validators.

The check reparses the SOAP reply and calls `checkSign` on each element
with the IdP certificate. The fresh inner message has no outer validator.
PHP accepts that message alone and the binding result. The check also
compares the response IDs, the subject `alice`, and the decoded
`RelayState` value `https://sp.example.org/return?a=+&b=%25`.
For unsolicited logins, the [ACS](https://github.com/simplesamlphp/simplesamlphp/blob/v2.5.6/modules/saml/src/Controller/ServiceProvider.php#L384-L391)
checks the return URL before it processes the response. The check calls
the same `checkURLAllowed` method on the recovered value.
