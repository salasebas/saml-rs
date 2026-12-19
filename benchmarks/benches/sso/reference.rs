use crate::{
    comparison::{ACS, IDP, SP, SSO},
    measure, now,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use criterion::Criterion;
use gamlastan::{
    bindings::redirect::{redirect_encode, RedirectEncodeParams},
    bindings::BindingError,
    core::protocol::response::{Response, ResponseRef},
    crypto::CryptoError,
    crypto::{keys::build_idp_keys_manager, KeysManager, SamlSigner, SamlVerifier, VerifyResult},
    metadata::EntityDescriptorRef,
    profiles::sso::{
        sp::{create_authn_request, process_response_with_verified_signatures},
        web_browser::{AuthnRequestOptions, AuthnResult},
    },
    profiles::ProfileError,
    security::{
        config::SecurityConfig,
        replay::{InMemoryReplayCache as ReplayStore, ReplayCache},
    },
    xml::{parse_saml, parse_secure, SamlSerialize},
};
use jiff::Timestamp;
use std::hint::black_box;

pub(super) fn components(c: &mut Criterion) {
    use gamlastan::bindings::{
        deflate::{deflate_compress, deflate_decompress},
        encoding::{base64_decode, base64_encode, url_encode},
    };
    use gamlastan::crypto::keys::loader;
    use saml_rs::constants::signature_algorithm::RSA_SHA256;

    let encoded = base64_encode(fixture!("response.xml").as_bytes());
    let decode = || base64_decode(black_box(&encoded)).unwrap();
    assert_eq!(decode(), fixture!("response.xml").as_bytes());
    measure(c, "binding/base64/gamlastan", decode);
    let request = include_bytes!("../../../tests/fixtures/misc/request.xml");
    let compress = || deflate_compress(black_box(request)).unwrap();
    let compressed = compress();
    let inflate = || deflate_decompress(black_box(&compressed)).unwrap();
    assert_eq!(inflate(), request);
    measure(c, "binding/deflate/gamlastan", compress);
    measure(c, "binding/inflate/gamlastan", inflate);

    let load_key = || {
        loader::load_pem_auto(black_box(fixture!("sp-signing-key.pem").as_bytes()), None).unwrap()
    };
    let load_cert = || {
        loader::load_x509_cert_pem(black_box(fixture!("sp-signing-cert.pem").as_bytes())).unwrap()
    };
    measure(c, "keys/private/gamlastan", load_key);
    measure(c, "keys/cert/gamlastan", load_cert);
    let signer =
        SamlSigner::new(build_idp_keys_manager(fixture!("sp-signing-key.pem").as_bytes()).unwrap());
    let mut keys = KeysManager::new();
    let mut cert = load_cert();
    cert.usage = gamlastan::crypto::KeyUsage::Verify;
    keys.add_key(cert);
    let verifier = SamlVerifier::new(keys);
    let query = format!(
        "SAMLRequest={}&SigAlg={}",
        url_encode(&base64_encode(&compressed)),
        url_encode(RSA_SHA256),
    );
    let sign = || {
        base64_encode(
            &signer
                .sign_redirect_query(black_box(query.as_bytes()), RSA_SHA256)
                .unwrap(),
        )
    };
    let signature = sign();
    let verify = || {
        verifier
            .verify_redirect_query(
                black_box(query.as_bytes()),
                &base64_decode(&signature).unwrap(),
                RSA_SHA256,
            )
            .unwrap()
    };
    assert!(verify());
    measure(c, "crypto/sign/gamlastan", sign);
    measure(c, "crypto/verify/gamlastan", verify);
}

pub(super) fn metadata(c: &mut Criterion, role: &str, xml: &str, expected: &str) {
    let parse = || {
        let doc = parse_secure(black_box(xml)).unwrap();
        parse_saml::<EntityDescriptorRef>(&doc).unwrap().to_owned()
    };
    assert_eq!(parse().entity_id, expected);
    measure(c, &format!("metadata/{role}/gamlastan"), parse);
}

pub(super) fn redirect(c: &mut Criterion, group: &str, signed: bool) {
    let signer =
        SamlSigner::new(build_idp_keys_manager(fixture!("sp-signing-key.pem").as_bytes()).unwrap());
    let opts = AuthnRequestOptions {
        sp_entity_id: SP.into(),
        acs_url: Some(ACS.into()),
        destination: Some(SSO.into()),
        protocol_binding: Some("urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST".into()),
        ..Default::default()
    };
    let redirect = || {
        let xml = create_authn_request(black_box(&opts))
            .unwrap()
            .to_xml_string()
            .unwrap();
        redirect_encode(&RedirectEncodeParams {
            saml_xml: xml.as_bytes(),
            is_request: true,
            destination: SSO,
            relay_state: None,
            signer: signed
                .then_some((&signer, saml_rs::constants::signature_algorithm::RSA_SHA256)),
        })
        .unwrap()
    };

    super::comparison::check_redirect(&redirect(), signed);
    measure(c, &format!("{group}/gamlastan"), redirect);
}

pub(crate) fn verifier(metadata: &str) -> SamlVerifier {
    let doc = parse_secure(metadata).unwrap();
    let metadata = parse_saml::<EntityDescriptorRef>(&doc).unwrap().to_owned();
    let der = metadata.idp_sso_descriptors()[0]
        .signing_certificates_der()
        .remove(0);
    let mut keys = KeysManager::new();
    let mut key = gamlastan::crypto::keys::loader::load_x509_cert_der(&der).unwrap();
    key.usage = gamlastan::crypto::KeyUsage::Verify;
    keys.add_key(key);
    keys.add_trusted_cert(der);
    SamlVerifier::new(keys)
}

// Gamlastan checks cache expiry against the system clock even with a fixed validation time.
#[derive(Default)]
pub(crate) struct FixtureCache(ReplayStore);

impl ReplayCache for FixtureCache {
    fn check_and_insert(&self, id: &str, expiry: Timestamp) -> bool {
        let lifetime = expiry - Timestamp::try_from(now()).unwrap();
        self.0.check_and_insert(id, Timestamp::now() + lifetime)
    }

    fn cleanup(&self) {
        self.0.cleanup();
    }
}

fn verified_response(xml: &str, verifier: &SamlVerifier) -> (Response, Vec<VerifyResult>) {
    let doc = parse_secure(xml).unwrap();
    let signatures = verifier.verify_all_enveloped_document(&doc).unwrap();
    let response = parse_saml::<ResponseRef>(&doc).unwrap().to_owned();
    (response, signatures)
}

struct Receiver<'a> {
    verifier: SamlVerifier,
    security: SecurityConfig,
    sp: &'a str,
    idp: &'a str,
    acs: &'a str,
    request: Option<&'a str>,
}

impl Receiver<'_> {
    fn process(&self, body: &str, cache: &FixtureCache) -> Result<AuthnResult, ProfileError> {
        self.process_for(body, cache, self.request)
    }

    fn process_for(
        &self,
        body: &str,
        cache: &FixtureCache,
        request: Option<&str>,
    ) -> Result<AuthnResult, ProfileError> {
        let bytes = gamlastan::bindings::encoding::base64_decode(body)?;
        let (response, mut signatures) =
            verified_response(std::str::from_utf8(&bytes).unwrap(), &self.verifier);
        let mut ids = Vec::new();
        for signature in &mut signatures {
            let references = match signature {
                VerifyResult::Valid { references, .. } => references,
                VerifyResult::Invalid { reason } => {
                    return Err(CryptoError::VerificationFailed(std::mem::take(reason)).into());
                }
            };
            for r in references {
                assert!(r.digest_verified);
                ids.push(r.uri.strip_prefix('#').unwrap());
            }
        }
        process_response_with_verified_signatures(
            &response,
            &self.security,
            cache,
            self.sp,
            self.acs,
            request,
            self.idp,
            &ids,
            Timestamp::try_from(now()).unwrap(),
        )
    }
}

pub(super) fn reject_signature(c: &mut Criterion, body: &str) {
    let receiver = post_receiver(1);
    let reject = || {
        let bytes = gamlastan::bindings::encoding::base64_decode(black_box(body)).unwrap();
        let doc = parse_secure(std::str::from_utf8(&bytes).unwrap()).unwrap();
        receiver
            .verifier
            .verify_all_enveloped_document(&doc)
            .unwrap()
    };
    assert!(matches!(
        reject().as_slice(),
        [VerifyResult::Invalid { .. }]
    ));
    measure(c, "reject/signature-verify/gamlastan", reject);
    let receive = || {
        receiver
            .process(black_box(body), &FixtureCache::default())
            .unwrap_err()
    };
    assert!(matches!(
        receive(),
        ProfileError::Crypto(CryptoError::VerificationFailed(_))
    ));
    measure(c, "reject/signature/gamlastan", receive);
}

fn post_receiver(count: usize) -> Receiver<'static> {
    Receiver {
        verifier: verifier(fixture!("idp.xml")),
        security: SecurityConfig {
            require_signed_responses: true,
            require_signed_assertions: count == 2,
            allow_unsolicited_responses: true,
            ..Default::default()
        },
        sp: SP,
        idp: IDP,
        acs: ACS,
        request: None,
    }
}

pub(super) fn post(c: &mut Criterion, xml: &str, body: &str, count: usize) {
    let receiver = post_receiver(count);
    let gamlastan_cache = FixtureCache::default();
    assert_eq!(
        receiver.process(body, &gamlastan_cache).unwrap().name_id,
        "alice@example.com"
    );
    assert_eq!(gamlastan_cache.0.len(), 1);
    assert!(matches!(receiver.process(body, &gamlastan_cache),
            Err(ProfileError::AssertionValidation(errors)) if errors.contains("replay")));
    measure(c, &format!("post/signatures-{count}/gamlastan"), || {
        receiver
            .process(black_box(body), &FixtureCache::default())
            .unwrap()
    });

    if count == 1 {
        measure(c, "reject/replay/gamlastan", || {
            receiver
                .process(black_box(body), &gamlastan_cache)
                .unwrap_err()
        });
        let decode = || gamlastan::bindings::encoding::base64_decode(black_box("!")).unwrap_err();
        assert!(matches!(decode(), BindingError::Base64Decode(_)));
        measure(c, "reject/base64-decode/gamlastan", decode);
        let invalid = || {
            receiver
                .process(black_box("!"), &FixtureCache::default())
                .unwrap_err()
        };
        assert!(matches!(
            invalid(),
            ProfileError::Binding(BindingError::Base64Decode(_))
        ));
        measure(c, "reject/base64/gamlastan", invalid);
        let resolve = || {
            let bytes = gamlastan::bindings::encoding::base64_decode(black_box(body)).unwrap();
            let doc = parse_secure(std::str::from_utf8(&bytes).unwrap()).unwrap();
            let response = parse_saml::<ResponseRef>(&doc).unwrap();
            let peer = (response.base.issuer.as_ref().unwrap().value == IDP)
                .then_some(&receiver)
                .unwrap();
            peer.process(body, &FixtureCache::default()).unwrap()
        };
        assert_eq!(resolve().name_id, "alice@example.com");
        measure(c, "post/resolve-idp/gamlastan", resolve);
    }
    let parse = || {
        let doc = parse_secure(black_box(xml)).unwrap();
        parse_saml::<ResponseRef>(&doc).unwrap().to_owned()
    };
    let verify = || verified_response(black_box(xml), &receiver.verifier);
    assert_eq!(verify().1.len(), count);
    measure(c, &format!("parse/signatures-{count}/gamlastan"), parse);
    measure(c, &format!("verify/signatures-{count}/gamlastan"), verify);
}

pub(super) fn check_attributes(result: &AuthnResult, session: &saml_rs::SsoSession) {
    assert_eq!(
        result.attributes.len(),
        session.attributes().as_slice().len()
    );
    for (attribute, expected) in result.attributes.iter().zip(session.attributes().iter()) {
        assert_eq!(attribute.name, expected.name());
        assert_eq!(attribute.values.len(), expected.values().len());
        for (value, expected) in attribute.values.iter().zip(expected.values()) {
            assert_eq!(value.as_str(), expected.as_str());
        }
    }
}

pub(super) fn correlated(
    c: &mut Criterion,
    name: &str,
    metadata: &str,
    session: &saml_rs::SsoSession,
    body: &str,
) {
    use crate::login;
    use gamlastan::core::assertion::name_id::NameId;
    use gamlastan::profiles::sso::{
        idp::create_signed_response,
        web_browser::{ResponseOptions, ResponseTimes},
    };

    let request = session.in_response_to().unwrap().as_str();
    let sign_assertion = session.verified_xml_signatures().len() == 2;
    let receiver = Receiver {
        verifier: verifier(metadata),
        security: SecurityConfig {
            require_signed_responses: true,
            require_signed_assertions: sign_assertion,
            ..Default::default()
        },
        sp: login::SP,
        idp: login::IDP,
        acs: login::ACS,
        request: Some(request),
    };
    let process = || {
        receiver
            .process(black_box(body), &FixtureCache::default())
            .unwrap()
    };
    let accepted = process();
    assert_eq!(accepted.name_id, login::USER);
    assert_eq!(accepted.response_id, session.response_id().as_str());
    check_attributes(&accepted, session);
    measure(c, &format!("finish/{name}/gamlastan"), process);

    if name == "rsa" || name.starts_with("groups-") {
        let bytes = STANDARD.decode(body).unwrap();
        let xml = std::str::from_utf8(&bytes).unwrap();
        let parse = || {
            let doc = parse_secure(black_box(xml)).unwrap();
            parse_saml::<ResponseRef>(&doc).unwrap().to_owned()
        };
        let verify = || verified_response(black_box(xml), &receiver.verifier);
        assert_eq!(verify().1.len(), 1);
        measure(c, &format!("parse/{name}/gamlastan"), parse);
        measure(c, &format!("verify/{name}/gamlastan"), verify);
    }
    let user = NameId {
        value: login::USER.into(),
        format: Some(saml_rs::NameIdFormat::EmailAddress.as_uri().into()),
        name_qualifier: None,
        sp_name_qualifier: None,
        sp_provided_id: None,
    };
    let opts = ResponseOptions {
        idp_entity_id: login::IDP.into(),
        sp_entity_id: login::SP.into(),
        acs_url: login::ACS.into(),
        in_response_to: Some(request.into()),
        session_index: accepted.session_index,
        authn_context_class_ref: accepted.authn_context_class_ref,
        assertion_lifetime_seconds: 300,
        attributes: accepted.attributes,
        ..Default::default()
    };
    let key = if name == "ecdsa-p256" {
        include_bytes!("../../../tests/fixtures/key/prime256v1/privkey.pkcs8.pem").as_slice()
    } else {
        crate::IDP_KEY.as_bytes()
    };
    let signer = SamlSigner::new(build_idp_keys_manager(key).unwrap());
    let doc = parse_secure(metadata).unwrap();
    let entity = parse_saml::<EntityDescriptorRef>(&doc).unwrap().to_owned();
    let cert = STANDARD.encode(&entity.idp_sso_descriptors()[0].signing_certificates_der()[0]);
    let times = ResponseTimes::at(Timestamp::try_from(now()).unwrap());
    let issue_for = |options: &ResponseOptions| {
        let xml = create_signed_response(
            black_box(options),
            &user,
            times,
            &signer,
            &cert,
            sign_assertion,
            true,
        )
        .unwrap();
        STANDARD.encode(xml)
    };
    let issue = || issue_for(&opts);
    let result = receiver
        .process(&issue(), &FixtureCache::default())
        .unwrap();
    assert_eq!(result.name_id, login::USER);
    check_attributes(&result, session);
    measure(c, &format!("issue/{name}/gamlastan"), issue);
    if name != "ecdsa-p256" {
        for signed in [false, true] {
            if signed && name != "rsa" {
                continue;
            }
            let exchange = crate::requests::exchange(signed);
            let flow = || {
                let mut options = opts.clone();
                options.in_response_to = Some(exchange());
                let response = issue_for(&options);
                receiver
                    .process_for(
                        &response,
                        &FixtureCache::default(),
                        options.in_response_to.as_deref(),
                    )
                    .unwrap()
            };
            assert_eq!(flow().name_id, login::USER);
            let case = if signed { "signed-request" } else { name };
            measure(c, &format!("login/{case}/gamlastan"), flow);
        }
    }
}
