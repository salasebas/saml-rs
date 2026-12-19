use crate::{measure, measure_batched, now, sp_credentials};
use base64::{engine::general_purpose::STANDARD, Engine};
use criterion::Criterion;
use saml_rs::{
    metadata::{IdpMetadata, SpMetadata},
    AcsEndpoint, AssertionSignaturePolicy, AuthnRequestSigningPolicy, EntityId, IdpDescriptor,
    InMemoryReplayCache, Inbound, MetadataTrustPolicy, ResponseSignaturePolicy, SamlError,
    SamlValidationContext, ServiceProvider, SpConfig, SpValidationPolicy, StartSso,
};
use std::hint::black_box;

pub(super) const IDP: &str = "urn:example:simplesamlphp";
pub(super) const SP: &str = "http://localhost:3499/saml/metadata";
pub(super) const ACS: &str = "http://localhost:3499/saml/acs";
pub(super) const SSO: &str = "http://127.0.0.1:8499/module.php/saml/idp/singleSignOnService";

pub(super) fn run(c: &mut Criterion) {
    metadata_benchmarks(c);
    redirect_benchmarks(c);
    post_benchmarks(c);
}

fn metadata_benchmarks(c: &mut Criterion) {
    let idp = || IdpMetadata::from_xml(black_box(fixture!("idp.xml"))).unwrap();
    let sp = || SpMetadata::from_xml(black_box(fixture!("sp-metadata.xml"))).unwrap();
    let entity = "https://sp.example.test/saml2";
    assert_eq!(idp().as_metadata().entity_id(), Some(IDP));
    assert_eq!(sp().as_metadata().entity_id(), Some(entity));
    measure(c, "metadata/idp/saml-rs", idp);
    measure(c, "metadata/sp/saml-rs", sp);
    #[cfg(feature = "gamlastan")]
    {
        crate::reference::metadata(c, "idp", fixture!("idp.xml"), IDP);
        crate::reference::metadata(c, "sp", fixture!("sp-metadata.xml"), entity);
    }
}

fn providers() -> (IdpDescriptor, saml_rs::SpConfigBuilder) {
    let idp = IdpDescriptor::from_metadata_xml(
        EntityId::try_new(IDP).unwrap(),
        fixture!("idp.xml"),
        MetadataTrustPolicy::Unverified,
    )
    .unwrap();
    let config = SpConfig::builder(
        EntityId::try_new(SP).unwrap(),
        AcsEndpoint::post(ACS).unwrap(),
    );
    (idp, config)
}

pub(super) fn check_redirect(url: &str, signed: bool) {
    let (destination, query) = url.split_once('?').unwrap();
    assert_eq!(destination, SSO);
    assert!(query.starts_with("SAMLRequest="));
    assert_eq!(query.contains("&Signature="), signed);
}

fn redirect_benchmarks(c: &mut Criterion) {
    for signed in [false, true] {
        let (idp, mut builder) = providers();
        if signed {
            let mut policy = SpValidationPolicy::default();
            policy.authn_request_signing = AuthnRequestSigningPolicy::Sign;
            builder = builder.validation(policy).credentials(sp_credentials());
        }
        let sp = ServiceProvider::new(builder.build().unwrap());
        let group = if signed {
            "redirect/signed"
        } else {
            "redirect/unsigned"
        };
        let start = || sp.start_sso(black_box(&idp), StartSso::redirect()).unwrap();

        check_redirect(start().outbound.redirect_url().unwrap(), signed);
        measure(c, &format!("{group}/saml-rs"), start);
        #[cfg(feature = "gamlastan")]
        crate::reference::redirect(c, group, signed);
    }
}

fn post_benchmarks(c: &mut Criterion) {
    for (count, xml) in [(1, fixture!("response.xml")), (2, fixture!("both.xml"))] {
        let body = STANDARD.encode(xml);
        let mut policy = SpValidationPolicy::default();
        policy.response_signatures = ResponseSignaturePolicy::RequireSigned;
        policy.assertion_signatures = if count == 2 {
            AssertionSignaturePolicy::RequireSigned
        } else {
            AssertionSignaturePolicy::AllowUnsigned
        };
        let (idp, config) = providers();
        let sp = ServiceProvider::new(config.validation(policy).build().unwrap());
        let input = |value: &str| Inbound::post_pairs([("SAMLResponse", value)]);
        let accept = |cache: &mut InMemoryReplayCache, inbound| {
            sp.accept_unsolicited_sso(
                &idp,
                inbound,
                SamlValidationContext::with_cache(now(), cache),
            )
        };
        let receive = |cache: &mut InMemoryReplayCache, value: &str| accept(cache, input(value));
        let mut cache = InMemoryReplayCache::with_clock(now);
        let session = receive(&mut cache, &body).unwrap();
        assert_eq!(session.verified_xml_signatures().len(), count);
        assert_eq!(session.name_id_value(), Some("alice@example.com"));
        measure(c, &format!("post/signatures-{count}/saml-rs"), || {
            receive(&mut InMemoryReplayCache::with_clock(now), black_box(&body)).unwrap()
        });
        measure_batched(
            c,
            &format!("post-prepared/signatures-{count}/saml-rs"),
            || input(&body),
            |inbound| {
                let session = accept(&mut InMemoryReplayCache::with_clock(now), inbound).unwrap();
                drop(black_box(session));
            },
        );
        #[cfg(feature = "gamlastan")]
        crate::reference::post(c, xml, &body, count);
        if count == 1 {
            let resolve = || {
                sp.accept_unsolicited_sso_with_resolver(
                    Inbound::post_pairs([("SAMLResponse", black_box(&body))]),
                    SamlValidationContext::with_cache(
                        now(),
                        &mut InMemoryReplayCache::with_clock(now),
                    ),
                    |issuer| (issuer == IDP).then_some(&idp),
                )
                .unwrap()
            };
            assert_eq!(resolve().name_id_value(), Some("alice@example.com"));
            measure(c, "post/resolve-idp/saml-rs", resolve);
            let mut replay = || receive(&mut cache, &body).unwrap_err();
            assert!(matches!(replay(), SamlError::ReplayDetected { .. }));
            measure(c, "reject/replay/saml-rs", replay);
            let invalid =
                || receive(&mut InMemoryReplayCache::with_clock(now), black_box("!")).unwrap_err();
            assert!(matches!(invalid(), SamlError::Base64 { .. }));
            measure(c, "reject/base64/saml-rs", invalid);
            let doc = roxmltree::Document::parse(xml).unwrap();
            let node = doc
                .descendants()
                .find(|n| n.has_tag_name(("http://www.w3.org/2000/09/xmldsig#", "SignatureValue")))
                .unwrap();
            let mut damaged = xml.as_bytes().to_vec();
            let at = node.first_child().unwrap().range().start;
            damaged[at] = if damaged[at] == b'A' { b'B' } else { b'A' };
            let bad_body = STANDARD.encode(damaged);
            #[cfg(feature = "gamlastan")]
            crate::reference::reject_signature(c, &bad_body);
            let reject = || {
                receive(
                    &mut InMemoryReplayCache::with_clock(now),
                    black_box(&bad_body),
                )
                .unwrap_err()
            };
            assert!(matches!(reject(), SamlError::SignatureVerification { .. }));
            measure(c, "reject/signature/saml-rs", reject);
        }
    }
}
