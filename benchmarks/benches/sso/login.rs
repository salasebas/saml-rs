pub(super) mod rss;
use crate::{idp_credentials, measure, measure_batched, now, sp_credentials};
use base64::{engine::general_purpose::STANDARD, Engine};
use criterion::Criterion;
use saml_rs::{
    AcsEndpoint, AlgorithmPolicy, AssertionSignaturePolicy, Attribute, AttributeEncryptionPolicy,
    Attributes, AuthnRequest, AuthnRequestSigningPolicy, CertificatePem, Credentials,
    DataEncryptionAlgorithm, DigestAlgorithm, EntityId, IdentityProvider, IdpDescriptor,
    InMemoryReplayCache, Inbound, KeyEncryptionAlgorithm, LogoutSubject, MaskGenerationFunction,
    MessageAuthentication, MetadataTrustPolicy, NameId, NameIdFormat, Outbound,
    PendingAuthnRequest, PrivateKeyPem, Received, RespondSlo, SamlError, SamlValidationContext,
    ServiceProvider, SessionIndex, SignatureAlgorithm, SloEndpoint, SoapChannel, SpDescriptor,
    SpValidationPolicy, SsoAssertion, SsoEndpoint, SsoResponse, SsoResponseBinding, SsoSession,
    StartSlo, Status, XmlPolicy,
};
use std::{error::Error, hint::black_box, time::Duration};

pub(super) const SP: &str = "https://sp.example/metadata";
pub(super) const IDP: &str = "https://idp.example/metadata";
pub(super) const ACS: &str = "https://sp.example/acs";
pub(super) const USER: &str = "alice@example.com";
const AGE: Duration = Duration::from_secs(300);

#[derive(Clone, Copy, PartialEq)]
enum Case {
    Standard,
    SignedRequest,
    TwoSignatures,
    EncryptedAssertion,
    EncryptedNameId,
    EncryptedAttributes,
    Ecdsa,
    SimpleSign,
}

struct Peers {
    sp: ServiceProvider,
    idp: IdentityProvider,
    issuer: IdpDescriptor,
    recipient: SpDescriptor,
}

fn cache() -> InMemoryReplayCache {
    InMemoryReplayCache::with_clock(now)
}

fn query(url: &str) -> &str {
    url.split_once('?').unwrap().1
}

fn assertion(groups: usize) -> SsoAssertion {
    let mut attrs = vec![
        Attribute::text("mail", [USER]),
        Attribute::text("givenName", ["Alice"]),
        Attribute::text("sn", ["Smith"]),
    ];
    if groups > 0 {
        attrs.push(Attribute::text(
            "groups",
            (0..groups).map(|i| format!("engineering-team-{i:04}")),
        ));
    }
    SsoAssertion::new(
        NameId::new(USER).with_format(NameIdFormat::EmailAddress),
        now(),
    )
    .attributes(Attributes::new(attrs))
}

impl Peers {
    fn new(case: Case) -> Result<Self, SamlError> {
        let mut policy = SpValidationPolicy::default();
        if case == Case::SignedRequest {
            policy.authn_request_signing = AuthnRequestSigningPolicy::Sign;
        }
        if case == Case::TwoSignatures {
            policy.assertion_signatures = AssertionSignaturePolicy::RequireSigned;
        }
        let decryption = sp_credentials().signing_credential().unwrap().clone();
        let sp = ServiceProvider::builder(SP)
            .acs_endpoint(AcsEndpoint::post(ACS)?.with_default().with_index(0))
            .acs_endpoint(AcsEndpoint::simple_sign("https://sp.example/simple")?.with_index(1))
            .slo_redirect("https://sp.example/slo")
            .slo_endpoint(SloEndpoint::post("https://sp.example/logout")?)
            .slo_endpoint(SloEndpoint::soap("https://sp.example/soap")?)
            .credentials(sp_credentials().with_decryption_credential(decryption))
            .validation(policy)
            .build()?
            .with_clock(now);

        let mut xml = XmlPolicy::default();
        let mut algorithms = AlgorithmPolicy::default();
        let mut credentials = idp_credentials();
        if case == Case::Ecdsa {
            algorithms.signature = SignatureAlgorithm::EcdsaSha256;
            credentials = Credentials::signing(
                CertificatePem::new(include_str!(
                    "../../../tests/fixtures/key/prime256v1/cert.pem"
                )),
                PrivateKeyPem::new(include_str!(
                    "../../../tests/fixtures/key/prime256v1/privkey.pkcs8.pem"
                )),
            );
        }
        if case == Case::EncryptedAttributes {
            xml.encryption.attributes = AttributeEncryptionPolicy::EncryptAttributes;
        }
        algorithms.data_encryption = DataEncryptionAlgorithm::Aes256Gcm;
        algorithms.key_encryption = KeyEncryptionAlgorithm::RsaOaep {
            digest: DigestAlgorithm::Sha256,
            mgf: MaskGenerationFunction::Mgf1Sha256,
        };
        let config = IdentityProvider::builder(IDP)
            .sso_redirect("https://idp.example/login")
            .sso_post("https://idp.example/post")
            .sso_endpoint(SsoEndpoint::simple_sign("https://idp.example/simple")?)
            .slo_redirect("https://idp.example/slo")
            .slo_endpoint(SloEndpoint::post("https://idp.example/logout")?)
            .slo_endpoint(SloEndpoint::soap("https://idp.example/soap")?)
            .credentials(credentials)
            .xml(xml)
            .into_config_builder()?
            .algorithms(algorithms)
            .build()?;
        let idp = IdentityProvider::new(config).with_clock(now);
        let trust = MetadataTrustPolicy::Unverified;
        let issuer =
            IdpDescriptor::from_metadata_xml(EntityId::try_new(IDP)?, idp.metadata_xml(), trust)?;
        let recipient =
            SpDescriptor::from_metadata_xml(EntityId::try_new(SP)?, sp.metadata_xml(), trust)?;
        Ok(Self {
            sp,
            idp,
            issuer,
            recipient,
        })
    }

    fn request(
        &self,
        case: Case,
    ) -> Result<(PendingAuthnRequest, Received<AuthnRequest>), SamlError> {
        let binding = if case == Case::SimpleSign {
            SsoResponseBinding::SimpleSign
        } else {
            SsoResponseBinding::Post
        };
        let started = self
            .sp
            .identity_provider(&self.issuer)
            .login()
            .response_binding(binding)
            .redirect()?;
        let request = self
            .idp
            .service_provider(&self.recipient)
            .receive_login(AGE)
            .redirect(query(started.outbound.redirect_url()?), &mut cache())?;
        Ok((started.pending, request))
    }

    fn issue(
        &self,
        case: Case,
        request: &Received<AuthnRequest>,
        user: SsoAssertion,
    ) -> Result<Outbound<SsoResponse>, SamlError> {
        let response = self
            .idp
            .service_provider(&self.recipient)
            .respond_login(request, user);
        match case {
            Case::EncryptedAssertion => response.require_encrypted_assertion().post(),
            Case::EncryptedNameId => response.require_encrypted_id().post(),
            Case::SimpleSign => response.simple_sign(),
            _ => response.post(),
        }
    }

    fn finish(
        &self,
        case: Case,
        pending: &PendingAuthnRequest,
        response: &Outbound<SsoResponse>,
    ) -> Result<SsoSession, SamlError> {
        let login = self
            .sp
            .identity_provider(&self.issuer)
            .finish_login(pending);
        let fields = response.post_form()?.fields().to_vec();
        if case == Case::SimpleSign {
            login.simple_sign(fields, &mut cache())
        } else {
            login.post(fields, &mut cache())
        }
    }
}

pub(super) fn run(c: &mut Criterion) -> Result<(), Box<dyn Error>> {
    requests(c)?;
    for (name, case, groups) in [
        ("rsa", Case::Standard, 0),
        ("signed-request", Case::SignedRequest, 0),
        ("two-signatures", Case::TwoSignatures, 0),
        ("encrypted-assertion", Case::EncryptedAssertion, 0),
        ("encrypted-name-id", Case::EncryptedNameId, 0),
        ("encrypted-attributes", Case::EncryptedAttributes, 0),
        ("ecdsa-p256", Case::Ecdsa, 0),
        ("simple-sign", Case::SimpleSign, 0),
        ("groups-100", Case::Standard, 100),
        ("groups-500", Case::Standard, 500),
        ("two-signatures-groups-500", Case::TwoSignatures, 500),
        ("encrypted-groups-500", Case::EncryptedAssertion, 500),
    ] {
        let peers = Peers::new(case)?;
        let user = assertion(groups);
        let (pending, request) = peers.request(case)?;
        let issue = || peers.issue(case, &request, user.clone()).unwrap();
        let response = issue();
        let finish = || peers.finish(case, &pending, black_box(&response)).unwrap();
        let session = finish();
        assert_eq!(session.name_id_value(), Some(USER));
        assert_eq!(session.in_response_to(), Some(pending.request_id()));
        assert_eq!(
            session.attributes().as_slice().len(),
            3 + usize::from(groups > 0)
        );
        assert_eq!(
            session.attributes().first_value("mail").unwrap().as_str(),
            Some(USER)
        );
        if groups > 0 {
            let values = session
                .attributes()
                .by_name("groups")
                .next()
                .unwrap()
                .values();
            assert_eq!(values.len(), groups);
            for (i, value) in values.iter().enumerate() {
                assert_eq!(value.as_str().unwrap(), format!("engineering-team-{i:04}"));
            }
        }
        let count = match case {
            Case::SimpleSign => 0,
            Case::TwoSignatures => 2,
            _ => 1,
        };
        assert_eq!(session.verified_xml_signatures().len(), count);
        let form = response.post_form()?;
        let body = form.value("SAMLResponse").unwrap();
        let xml = STANDARD.decode(body)?;
        if let Some(directory) = std::env::var_os("SAML_BENCH_CORPUS").filter(|_| {
            matches!(
                case,
                Case::Standard | Case::TwoSignatures | Case::EncryptedAssertion
            )
        }) {
            let directory = std::path::Path::new(&directory);
            std::fs::create_dir_all(directory)?;
            std::fs::write(directory.join(format!("{name}.xml")), &xml)?;
            let fixture = serde_json::json!({
                "idpMetadata": peers.idp.metadata_xml(),
                "requestID": pending.request_id().as_str(),
                "samlResponse": form.value("SAMLResponse").unwrap(),
            });
            std::fs::write(
                directory.join(format!("{name}.json")),
                serde_json::to_vec(&fixture)?,
            )?;
        }
        #[cfg(feature = "gamlastan")]
        if case == Case::EncryptedAssertion {
            crate::encryption::run(c, name, body, peers.idp.metadata_xml(), &session);
        }
        let doc = roxmltree::Document::parse(std::str::from_utf8(&xml)?)?;
        let encrypted = doc
            .descendants()
            .filter(|n| n.has_tag_name(("http://www.w3.org/2001/04/xmlenc#", "EncryptedData")))
            .count();
        assert_eq!(
            encrypted,
            match case {
                Case::EncryptedAssertion | Case::EncryptedNameId => 1,
                Case::EncryptedAttributes => 3,
                _ => 0,
            }
        );
        #[cfg(feature = "gamlastan")]
        if matches!(case, Case::Standard | Case::TwoSignatures | Case::Ecdsa) {
            crate::reference::correlated(
                c,
                name,
                peers.idp.metadata_xml(),
                &session,
                form.value("SAMLResponse").unwrap(),
            );
        }
        if matches!(
            (case, groups),
            (
                Case::Standard | Case::TwoSignatures | Case::EncryptedAssertion,
                0 | 500
            ) | (Case::Ecdsa, 0)
        ) {
            measure_batched(
                c,
                &format!("finish-prepared/{name}/saml-rs"),
                || form.fields().to_vec(),
                |fields| {
                    let session = peers
                        .sp
                        .identity_provider(&peers.issuer)
                        .finish_login(&pending)
                        .post(fields, &mut cache())
                        .unwrap();
                    drop(black_box(session));
                },
            );
        }
        if case != Case::SignedRequest {
            measure(c, &format!("issue/{name}/saml-rs"), issue);
            measure(c, &format!("finish/{name}/saml-rs"), finish);
        }
        if matches!(
            case,
            Case::Standard | Case::SignedRequest | Case::EncryptedAssertion | Case::TwoSignatures
        ) {
            measure(c, &format!("login/{name}/saml-rs"), || {
                let (pending, request) = peers.request(case).unwrap();
                let response = peers.issue(case, &request, user.clone()).unwrap();
                peers.finish(case, &pending, &response).unwrap()
            });
        }
        if case == Case::Standard && groups == 0 {
            measure(c, "post/render-html/saml-rs", || {
                black_box(form).to_html_document()
            });
            let encode = || serde_json::to_vec(&pending.snapshot()).unwrap();
            let data = encode();
            let decode = || {
                PendingAuthnRequest::from_snapshot(
                    serde_json::from_slice(black_box(&data)).unwrap(),
                )
                .unwrap()
            };
            assert_eq!(pending, decode());
            measure(c, "pending/save/saml-rs", encode);
            measure(c, "pending/load/saml-rs", decode);
            logout(c, &peers)?;
        }
    }
    Ok(())
}

fn requests(c: &mut Criterion) -> Result<(), SamlError> {
    for (name, case) in [
        ("unsigned", Case::Standard),
        ("signed", Case::SignedRequest),
    ] {
        let peers = Peers::new(case)?;
        let provider = peers.sp.identity_provider(&peers.issuer);
        let app = peers.idp.service_provider(&peers.recipient);
        let expected = if case == Case::SignedRequest {
            MessageAuthentication::Authenticated
        } else {
            MessageAuthentication::Unauthenticated
        };
        let start = || provider.login().post().unwrap();
        let started = start();
        let fields = started.outbound.post_form()?.fields();
        let post = || {
            app.receive_login(AGE)
                .post(fields.to_vec(), &mut cache())
                .unwrap()
        };
        assert_eq!(post().authentication(), expected);
        measure(c, &format!("request/post-{name}/saml-rs"), start);
        measure(c, &format!("receive/post-{name}/saml-rs"), post);
        let redirect = provider.login().redirect()?;
        let raw = query(redirect.outbound.redirect_url()?);
        let receive = || {
            app.receive_login(AGE)
                .redirect(black_box(raw), &mut cache())
                .unwrap()
        };
        assert_eq!(receive().authentication(), expected);
        measure(c, &format!("receive/redirect-{name}/saml-rs"), receive);
        if case == Case::SignedRequest {
            let send = || provider.login().simple_sign().unwrap();
            let started = send();
            let fields = started.outbound.post_form()?.fields();
            let accept = || {
                app.receive_login(AGE)
                    .simple_sign(fields.to_vec(), &mut cache())
                    .unwrap()
            };
            assert_eq!(accept().authentication(), expected);
            measure(c, "request/simple-sign/saml-rs", send);
            measure(c, "receive/simple-sign/saml-rs", accept);
        }
    }
    Ok(())
}

fn logout(c: &mut Criterion, peers: &Peers) -> Result<(), SamlError> {
    let subject = LogoutSubject::new(NameId::new(USER))
        .with_session_index(SessionIndex::try_new("_session")?);
    for (name, start, respond) in [
        ("redirect", StartSlo::redirect(), RespondSlo::redirect()),
        ("post", StartSlo::post(), RespondSlo::post()),
        ("soap", StartSlo::soap(), RespondSlo::soap()),
    ] {
        let exchange = || -> Result<_, SamlError> {
            let started = peers.sp.start_slo(&peers.issuer, &subject, start.clone())?;
            let input = if name == "redirect" {
                Inbound::redirect(query(started.outbound.redirect_url()?))
            } else if name == "soap" {
                Inbound::soap(
                    started.outbound.soap_request()?.envelope(),
                    SoapChannel::unattested(),
                )
            } else {
                Inbound::post(started.outbound.post_form()?.fields().to_vec())
            };
            let received = peers.idp.receive_slo(
                &peers.recipient,
                input,
                SamlValidationContext::with_cache(now(), &mut cache())
                    .with_logout_request_fallback_max_age(AGE),
            )?;
            let response = peers.idp.respond_slo(
                &peers.recipient,
                &received,
                &Status::success(),
                respond.clone(),
            )?;
            let input = if name == "redirect" {
                Inbound::redirect(query(response.redirect_url()?))
            } else if name == "soap" {
                Inbound::soap(
                    response.soap_response()?.envelope(),
                    SoapChannel::unattested(),
                )
            } else {
                Inbound::post(response.post_form()?.fields().to_vec())
            };
            peers.sp.finish_slo(
                &peers.issuer,
                &started.pending,
                input,
                SamlValidationContext::with_cache(now(), &mut cache()).with_replay_retention(AGE),
            )
        };
        exchange()?;
        measure(c, &format!("logout/{name}/saml-rs"), || exchange().unwrap());
    }
    Ok(())
}
