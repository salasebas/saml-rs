use crate::{
    login::{ACS, SP},
    measure, sp_credentials,
};
use criterion::Criterion;
use gamlastan::{
    bindings::{
        encoding::{base64_decode, base64_encode},
        redirect::{redirect_decode, redirect_encode, RedirectDecoded, RedirectEncodeParams},
        HttpRequest,
    },
    core::{constants::BINDING_HTTP_POST, protocol::request::AuthnRequestRef},
    crypto::{
        keys::{build_idp_keys_manager, loader},
        KeyUsage, KeysManager, SamlSigner, SamlVerifier,
    },
    metadata::{types::sp::SpSsoDescriptor, EntityDescriptorRef},
    profiles::sso::{
        idp::{
            process_authn_request, signature_template, verify_request_signatures,
            ProcessedAuthnRequest,
        },
        sp::create_authn_request,
        web_browser::AuthnRequestOptions,
    },
    security::replay::{InMemoryReplayCache, ReplayCache},
    xml::{parse_saml, parse_secure, SamlSerialize},
};
use jiff::{SignedDuration, Timestamp};
use saml_rs::{constants::signature_algorithm::RSA_SHA256, AcsEndpoint, ServiceProvider};
use std::hint::black_box;

const POST: &str = "https://idp.example/post";
const REDIRECT: &str = "https://idp.example/login";

struct Redirect<'a>(&'a str);

impl HttpRequest for Redirect<'_> {
    fn method(&self) -> &str {
        "GET"
    }
    fn url(&self) -> &str {
        self.0
    }
    fn query_param(&self, name: &str) -> Option<&str> {
        self.0
            .split_once('?')?
            .1
            .split('&')
            .find_map(|pair| pair.strip_prefix(name)?.strip_prefix('='))
    }
    fn form_param(&self, _: &str) -> Option<&str> {
        None
    }
    fn header(&self, _: &str) -> Option<&str> {
        None
    }
    fn body(&self) -> &[u8] {
        &[]
    }
    fn remote_addr(&self) -> Option<&str> {
        None
    }
}

struct Requests {
    sp: SpSsoDescriptor,
    signer: SamlSigner,
    verifier: SamlVerifier,
    cert: String,
    signed: bool,
}

fn options(destination: &str) -> AuthnRequestOptions {
    AuthnRequestOptions {
        sp_entity_id: SP.into(),
        acs_url: Some(ACS.into()),
        destination: Some(destination.into()),
        protocol_binding: Some(BINDING_HTTP_POST.into()),
        ..Default::default()
    }
}

impl Requests {
    fn new(signed: bool) -> Self {
        let provider = ServiceProvider::builder(SP)
            .acs_endpoint(AcsEndpoint::post(ACS).unwrap().with_default().with_index(0))
            .credentials(sp_credentials())
            .build()
            .unwrap();
        let doc = parse_secure(provider.metadata_xml()).unwrap();
        let entity = parse_saml::<EntityDescriptorRef>(&doc).unwrap().to_owned();
        let mut sp = entity.sp_sso_descriptors()[0].clone();
        sp.authn_requests_signed = Some(signed);
        let der = sp.signing_certificates_der().remove(0);
        let mut keys = KeysManager::new();
        let mut key = loader::load_x509_cert_der(&der).unwrap();
        key.usage = KeyUsage::Verify;
        keys.add_key(key);
        let cert = base64_encode(&der);
        keys.add_trusted_cert(der);
        Self {
            sp,
            cert,
            signed,
            verifier: SamlVerifier::new(keys),
            signer: SamlSigner::new(
                build_idp_keys_manager(fixture!("sp-signing-key.pem").as_bytes()).unwrap(),
            ),
        }
    }

    fn post(&self, opts: &AuthnRequestOptions) -> String {
        let request = create_authn_request(opts).unwrap();
        let mut xml = request.to_xml_string().unwrap();
        if self.signed {
            let template = signature_template(&request.base.id, &self.cert, RSA_SHA256);
            let doc = roxmltree::Document::parse(&xml).unwrap();
            let issuer = doc
                .root_element()
                .children()
                .find(|n| n.has_tag_name(("urn:oasis:names:tc:SAML:2.0:assertion", "Issuer")))
                .unwrap();
            xml.insert_str(issuer.range().end, &template);
            xml = self.signer.sign_enveloped_owned(xml).unwrap();
        }
        base64_encode(xml.as_bytes())
    }

    fn redirect(&self, opts: &AuthnRequestOptions) -> String {
        let xml = create_authn_request(opts).unwrap().to_xml_string().unwrap();
        redirect_encode(&RedirectEncodeParams {
            saml_xml: xml.as_bytes(),
            is_request: true,
            destination: REDIRECT,
            relay_state: None,
            signer: self.signed.then_some((&self.signer, RSA_SHA256)),
        })
        .unwrap()
    }

    fn receive(&self, bytes: &[u8], redirect: Option<&RedirectDecoded>) -> ProcessedAuthnRequest {
        let xml = std::str::from_utf8(bytes).unwrap();
        let doc = parse_secure(xml).unwrap();
        let request = parse_saml::<AuthnRequestRef>(&doc).unwrap().to_owned();
        let verified =
            verify_request_signatures(Some(&self.verifier), redirect, xml, &request.base.id)
                .unwrap();
        assert_eq!(verified, self.signed);
        let destination = if redirect.is_some() { REDIRECT } else { POST };
        assert_eq!(request.base.destination.as_deref(), Some(destination));
        let processed = process_authn_request(&request, &self.sp, verified).unwrap();
        assert_eq!(processed.sp_entity_id, SP);
        let expiry = request.base.issue_instant + SignedDuration::from_secs(300);
        assert!(Timestamp::now() < expiry);
        assert!(InMemoryReplayCache::new().check_and_insert(&processed.request_id, expiry));
        processed
    }

    fn receive_redirect(&self, url: &str) -> ProcessedAuthnRequest {
        let decoded = redirect_decode(&Redirect(url)).unwrap();
        assert!(decoded.is_request);
        self.receive(&decoded.saml_xml, Some(&decoded))
    }
}

pub(super) fn exchange(signed: bool) -> impl Fn() -> String {
    let requests = Requests::new(signed);
    let opts = options(REDIRECT);
    move || {
        requests
            .receive_redirect(&requests.redirect(&opts))
            .request_id
    }
}

pub(super) fn run(c: &mut Criterion) {
    logout(c);
    for (name, signed) in [("unsigned", false), ("signed", true)] {
        let requests = Requests::new(signed);
        let opts = options(POST);
        let start = || requests.post(black_box(&opts));
        let body = start();
        let post = || requests.receive(&base64_decode(black_box(&body)).unwrap(), None);
        assert_eq!(post().acs_url, ACS);
        measure(c, &format!("request/post-{name}/gamlastan"), start);
        measure(c, &format!("receive/post-{name}/gamlastan"), post);
        let url = requests.redirect(&options(REDIRECT));
        let redirect = || requests.receive_redirect(black_box(&url));
        assert_eq!(redirect().acs_url, ACS);
        measure(c, &format!("receive/redirect-{name}/gamlastan"), redirect);
    }
}

fn logout(c: &mut Criterion) {
    use crate::login::{IDP, USER};
    use gamlastan::{
        bindings::soap::{soap_envelope_unwrap, soap_envelope_wrap},
        core::{
            assertion::name_id::NameId,
            protocol::logout::{LogoutRequestRef, LogoutResponseRef},
        },
        profiles::logout::{
            create_logout_response_success, create_sp_logout_request,
            validate_logout_request_with_replay, SpLogoutRequestOptions,
        },
    };
    const SLO_IDP: &str = "https://idp.example/slo";
    const SLO_SP: &str = "https://sp.example/slo";
    let sp = Requests::new(true);
    let signer = SamlSigner::new(build_idp_keys_manager(crate::IDP_KEY.as_bytes()).unwrap());
    let cert = crate::IDP_CERT
        .lines()
        .filter(|s| !s.starts_with("-----"))
        .collect::<String>();
    let mut keys = KeysManager::new();
    let mut key = loader::load_x509_cert_pem(crate::IDP_CERT.as_bytes()).unwrap();
    key.usage = KeyUsage::Verify;
    keys.add_key(key);
    keys.add_trusted_cert(base64_decode(&cert).unwrap());
    let verifier = SamlVerifier::new(keys);
    for (binding, idp_url, sp_url) in [
        ("redirect", SLO_IDP, SLO_SP),
        (
            "soap",
            "https://idp.example/soap",
            "https://sp.example/soap",
        ),
        (
            "post",
            "https://idp.example/logout",
            "https://sp.example/logout",
        ),
    ] {
        let options = SpLogoutRequestOptions {
            sp_entity_id: SP.into(),
            name_id: NameId {
                value: USER.into(),
                format: None,
                name_qualifier: None,
                sp_name_qualifier: None,
                sp_provided_id: None,
            },
            session_indexes: vec!["_session".into()],
            reason: None,
            destination: Some(idp_url.into()),
            not_on_or_after: None,
        };
        let transfer = |mut xml: String, id: &str, is_request: bool| {
            let (signer, verifier, cert, destination) = if is_request {
                (&sp.signer, &sp.verifier, &sp.cert, idp_url)
            } else {
                (&signer, &verifier, &cert, sp_url)
            };
            let decoded = if binding == "redirect" {
                let url = redirect_encode(&RedirectEncodeParams {
                    saml_xml: xml.as_bytes(),
                    is_request,
                    destination,
                    relay_state: None,
                    signer: Some((signer, RSA_SHA256)),
                })
                .unwrap();
                let decoded = redirect_decode(&Redirect(&url)).unwrap();
                assert_eq!(decoded.is_request, is_request);
                xml = String::from_utf8(decoded.saml_xml.clone()).unwrap();
                Some(decoded)
            } else {
                let template = signature_template(id, cert, RSA_SHA256);
                let doc = roxmltree::Document::parse(&xml).unwrap();
                let end = doc
                    .root_element()
                    .children()
                    .find(|n| n.has_tag_name(("urn:oasis:names:tc:SAML:2.0:assertion", "Issuer")))
                    .unwrap()
                    .range()
                    .end;
                xml.insert_str(end, &template);
                let signed = signer.sign_enveloped_owned(xml).unwrap();
                xml = if binding == "soap" {
                    let envelope = soap_envelope_wrap(&signed, None);
                    soap_envelope_unwrap(envelope.as_bytes()).unwrap().body_xml
                } else {
                    let body = base64_encode(signed.as_bytes());
                    String::from_utf8(base64_decode(&body).unwrap()).unwrap()
                };
                None
            };
            assert!(verify_request_signatures(Some(verifier), decoded.as_ref(), &xml, id).unwrap());
            xml
        };
        let flow = || {
            let request = create_sp_logout_request(&options).unwrap();
            let xml = transfer(request.to_xml_string().unwrap(), &request.id, true);
            let doc = parse_secure(&xml).unwrap();
            let received = parse_saml::<LogoutRequestRef>(&doc).unwrap().to_owned();
            assert_eq!(received.destination.as_deref(), Some(idp_url));
            validate_logout_request_with_replay(
                &received,
                SP,
                true,
                Timestamp::now(),
                0,
                300,
                &InMemoryReplayCache::new(),
            )
            .unwrap();
            let response = create_logout_response_success(IDP, &received.id, Some(sp_url));
            let xml = transfer(response.to_xml_string().unwrap(), &response.id, false);
            let doc = parse_secure(&xml).unwrap();
            let result = parse_saml::<LogoutResponseRef>(&doc).unwrap();
            assert_eq!(result.issuer.as_ref().unwrap().value, IDP);
            assert_eq!(result.destination, Some(sp_url));
            assert_eq!(result.in_response_to, Some(request.id.as_str()));
            assert!(result.status.is_success());
            assert!(InMemoryReplayCache::new()
                .check_and_insert(result.id, Timestamp::now() + SignedDuration::from_secs(300)));
        };
        flow();
        measure(c, &format!("logout/{binding}/gamlastan"), flow);
    }
}
