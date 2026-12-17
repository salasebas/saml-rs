# Request a known account over HTTP-Redirect

The Rust IdP exposed the persistent NameID `alice` and one bearer
confirmation. When the application supplied the same authenticated account,
the POST response contained the same NameID and format. An unsigned request
alone does not authenticate Alice.

[Keycloak 26.8.2](https://github.com/keycloak/keycloak/blob/26.8.2/testsuite/integration-arquillian/tests/base/src/test/java/org/keycloak/testsuite/broker/AbstractSamlLoginHintTest.java#L21-L42)
uses a requested subject to prefill the username when the broker forwards
a login hint. [ruby-saml 1.18.1](https://github.com/SAML-Toolkits/ruby-saml/blob/v1.18.1/lib/onelogin/ruby-saml/authrequest.rb#L131-L147)
adds a bearer confirmation whenever you set `name_identifier_value_requested`.
[Profiles §4.1.4.1](../../docs/conformance/web-browser-sso-generation.md)
forbids SPs to include that confirmation. The Rust IdP accepts it on receipt.

## Repeat the check

Use a disposable checkout and Ruby 3.4.9. From the repository root, copy
the receipt tests to reuse their SP metadata, test signing key and POST
decoder. The SP supplies only metadata. Ruby generates the entire request.

```sh
gem install ruby-saml -v 1.18.1
cp tests/authn_request_receipt.rs tests/ruby_probe.rs
cat >> tests/ruby_probe.rs <<'RUST'
#[test]
fn ruby_requested_subject() -> Result<(), Box<dyn std::error::Error>> {
    let idp = IdentityProvider::new(
        IdpConfig::builder(
            EntityId::try_new(IDP_ENTITY_ID)?,
            SsoEndpoint::redirect("https://idp.example.com/sso")?,
        )
        .credentials(signing_credentials())
        .build()?,
    );
    let peer = SpDescriptor::from_metadata_xml(
        EntityId::try_new(SP_ENTITY_ID)?,
        sp()?.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    let query = std::env::var("RUBY_QUERY")?;
    let received = idp.receive_sso(&peer, Inbound::redirect(&query), validation())?;
    let subject = received
        .message()
        .requested_subject()
        .ok_or("missing Subject")?;
    let alice = NameId::new("alice").with_format(NameIdFormat::Persistent);
    assert_eq!(subject.name_id(), Some(&alice));
    assert_eq!(subject.confirmations().len(), 1);
    assert!(subject.confirmations()[0].raw_xml().contains(BEARER));
    let response = idp.respond_sso(
        &peer,
        &received,
        SsoAssertion::new(alice, SystemTime::now()),
        RespondSso::post(),
    )?;
    let xml = response_xml(&response)?;
    let doc = roxmltree::Document::parse(&xml)?;
    let name = doc
        .descendants()
        .find(|n| n.has_tag_name((ASSERTION, "NameID")))
        .ok_or("missing NameID")?;
    assert_eq!(name.text(), Some("alice"));
    assert_eq!(name.attribute("Format"), Some(PERSISTENT_FORMAT));
    Ok(())
}
RUST
```

Generate a fresh query just before running the test. Keep the
[defaults](https://github.com/SAML-Toolkits/ruby-saml/blob/v1.18.1/lib/onelogin/ruby-saml/settings.rb#L267-L299)
for compression and unsigned Redirect requests. The last line of Ruby
output contains the query after any debug logging.

```sh
RUBY_QUERY=$(ruby <<'RUBY' | tail -1
gem "ruby-saml", "1.18.1"
require "onelogin/ruby-saml"
s = OneLogin::RubySaml::Settings.new
s.sp_entity_id = "https://sp.example.com/metadata"
s.assertion_consumer_service_url = "https://sp.example.com/acs"
s.idp_sso_service_url = "https://idp.example.com/sso"
s.name_identifier_format = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
s.name_identifier_value_requested = "alice"
puts URI(OneLogin::RubySaml::Authrequest.new.create(s)).query
RUBY
)
RUBY_QUERY="$RUBY_QUERY" cargo test --locked --test ruby_probe ruby_requested_subject
```

The ordinary `authn_request_receipt` tests already check subject extraction,
bearer confirmation and refusal of a different account. This one-time check
adds no capture to the crate.
