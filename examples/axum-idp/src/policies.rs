mod release;
mod session;

use saml_rs::{
    metadata::{AttributeConsumingService, RequestedAttribute},
    Attribute, AttributeNameFormat, AuthnContextReference, AuthnContextStrengths, AuthnRequest,
    CertificatePem, Credentials, EntityId, IdentityProvider, IdpConfig, IdpDescriptor,
    IdpValidationPolicy, InMemoryReplayCache, LocalizedValue, Login, MessageAuthentication,
    MetadataTrustPolicy, NameId, PrivateKeyPem, Received, SamlError, ServiceProvider,
    ServiceProviderPeer, SpDescriptor, SsoAssertion, SsoEndpoint, SsoOutcome, SsoResponseBinding,
    SsoSession, Status,
};
use std::time::{Duration, SystemTime};

const PASSWORD: &str = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport";
const MFA: &str = "https://idp.example.org/classes/mfa";
const IDP: &str = "https://idp.example.org";
const LIBRARY: &str = "https://library.example.org";
const REPORTS: &str = "https://reports.example.org";
type Error = Box<dyn std::error::Error>;

fn alice_id(peer: &str) -> Result<NameId, SamlError> {
    let value = match peer {
        LIBRARY => "95fe3698d955479f8bb92fe423c9bcba",
        REPORTS => "b527e1347f2a4c349f17d9b189a541b8",
        _ => return Err(SamlError::Invalid("no account link".into())),
    };
    Ok(NameId::persistent(value)?
        .with_name_qualifier(IDP)
        .with_sp_name_qualifier(peer))
}

fn now() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(2_208_988_800)
}

fn service() -> AttributeConsumingService {
    let mut service = AttributeConsumingService::new(
        7,
        LocalizedValue::new("en", "Account"),
        RequestedAttribute::new(
            Attribute::new("mail", []).with_name_format(AttributeNameFormat::Basic),
        ),
    );
    service
        .requested_attributes
        .push(RequestedAttribute::new(Attribute::text(
            "groups",
            ["reader", "admin"],
        )));
    service
}

fn exchange(
    peer: &str,
    service: Option<AttributeConsumingService>,
    configure: impl FnOnce(Login<'_>) -> Login<'_>,
    age: Option<Duration>,
    interactive: bool,
) -> Result<SsoSession, SamlError> {
    let credentials = match peer {
        LIBRARY => Credentials::signing(
            CertificatePem::new(include_str!(
                "../../../tests/fixtures/key/sp/cert.unencrypted.pkcs8.cer"
            )),
            PrivateKeyPem::new(include_str!(
                "../../../tests/fixtures/key/sp/privkey.unencrypted.pkcs8.pem"
            )),
        ),
        REPORTS => Credentials::signing(
            CertificatePem::new(include_str!("../../axum-sp/keys/sp-cert.pem")),
            PrivateKeyPem::new(include_str!("../../axum-sp/keys/sp-key.pem")),
        ),
        _ => return Err(SamlError::Invalid("unregistered client".into())),
    };
    let mut builder = ServiceProvider::builder(peer)
        .acs_post(format!("{peer}/acs"))
        .credentials(credentials);
    if let Some(service) = service {
        builder = builder.attribute_consuming_service(service);
    }
    let sp = builder.build()?.with_clock(now);
    let password = AuthnContextReference::class(PASSWORD)?;
    let mfa = AuthnContextReference::class(MFA)?;
    let strengths = AuthnContextStrengths::try_new([(password.clone(), 1), (mfa.clone(), 2)])?;
    let idp = IdentityProvider::new(
        IdpConfig::builder(
            EntityId::try_new(IDP)?,
            SsoEndpoint::post("https://idp.example.org/sso")?,
        )
        .credentials(super::idp_credentials())
        .validation(IdpValidationPolicy::default().require_signed_authn_requests())
        .authn_context_strengths(strengths)
        .build()?,
    )
    .with_clock(now);
    let methods = session::Methods {
        password,
        mfa,
        strengths: idp
            .authn_context_strengths()
            .ok_or_else(|| SamlError::Invalid("missing authentication context strengths".into()))?,
    };
    let client = SpDescriptor::from_metadata_xml(
        EntityId::try_new(peer)?,
        sp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    let issuer = IdpDescriptor::from_metadata_xml(
        EntityId::try_new(IDP)?,
        idp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    let provider = sp.identity_provider(&issuer);
    let app = idp.service_provider(&client);
    let mut replay = InMemoryReplayCache::new();
    let started = configure(provider.login().omit_name_id_policy()).post()?;
    let request = app
        .receive_login(super::MAX_AGE)
        .post(started.outbound.post_form()?.fields().to_vec(), &mut replay)?;
    let outcome = decide(app, &request, &methods, age, interactive)?;
    let response = app.respond_login(&request, outcome).post()?;
    provider
        .finish_login(&started.pending)
        .post(response.post_form()?.fields().to_vec(), &mut replay)
}

pub(super) fn run() -> Result<(), Error> {
    for peer in [LIBRARY, REPORTS] {
        let session = exchange(
            peer,
            Some(service()),
            |login| login.passive(),
            Some(Duration::from_secs(60)),
            false,
        )?;
        let statement = session
            .authn_statements()
            .first()
            .ok_or("missing authentication")?;
        println!(
            "{peer} accepted {} at {} ({})",
            session.name_id_value().ok_or("missing NameID")?,
            statement.authn_instant(),
            statement.authn_context_class_uri().ok_or("missing class")?
        );
        for attribute in session.attributes().iter() {
            println!(
                "  {} = {}",
                attribute.name(),
                attribute.text_values()?.join(", ")
            );
        }
    }
    Ok(())
}

fn decide(
    app: ServiceProviderPeer<'_>,
    request: &Received<AuthnRequest>,
    methods: &session::Methods<'_>,
    age: Option<Duration>,
    interactive: bool,
) -> Result<SsoOutcome, SamlError> {
    if request.authentication() != MessageAuthentication::Authenticated {
        return Ok(SsoOutcome::request_denied());
    }
    let selected = app.attribute_consuming_service(request, SsoResponseBinding::Post)?;
    let peer = request.message().issuer().as_str();
    let Some(attributes) = release::for_alice(peer, selected) else {
        return Ok(SsoOutcome::request_denied());
    };
    let (context, instant) = match methods.authenticate(request.message(), now(), age, interactive)
    {
        Ok(login) => login,
        Err(reason) => {
            return Ok(SsoOutcome::Failure(
                Status::responder().with_subordinate(reason),
            ))
        }
    };
    Ok(SsoAssertion::new(alice_id(peer)?, instant)
        .authn_context(context.clone())
        .attributes(attributes)
        .into())
}

#[cfg(all(
    test,
    any(
        feature = "crypto-bergshamra",
        feature = "crypto-rustcrypto",
        feature = "crypto-aws-lc",
        feature = "crypto-fips"
    )
))]
mod tests {
    use super::*;
    use saml_rs::{Status, SubordinateStatusCode};

    const FRESH: Option<Duration> = Some(Duration::from_secs(60));
    const STALE: Option<Duration> = Some(Duration::from_secs(900));

    #[test]
    fn interactive_login_respects_the_first_supported_preference() -> Result<(), Error> {
        use saml_rs::{AuthnContextComparison, RequestedAuthnContext};
        for (first, second) in [(MFA, PASSWORD), (PASSWORD, MFA)] {
            let requested = RequestedAuthnContext::try_new(
                AuthnContextComparison::Exact,
                [
                    AuthnContextReference::class(first)?,
                    AuthnContextReference::class(second)?,
                ],
            )?;
            let session = exchange(
                LIBRARY,
                None,
                |login| login.requested_authn_context(requested),
                None,
                true,
            )?;
            let [statement] = session.authn_statements() else {
                return Err("expected one authentication statement".into());
            };
            assert_eq!(statement.authn_context_class_uri(), Some(first));
        }
        Ok(())
    }

    #[test]
    fn stronger_login_meets_better_and_maximum() -> Result<(), Error> {
        use saml_rs::{AuthnContextComparison, RequestedAuthnContext};
        for (comparison, class) in [
            (AuthnContextComparison::Better, PASSWORD),
            (AuthnContextComparison::Maximum, MFA),
        ] {
            let requested =
                RequestedAuthnContext::try_new(comparison, [AuthnContextReference::class(class)?])?;
            let session = exchange(
                LIBRARY,
                None,
                |login| login.requested_authn_context(requested),
                FRESH,
                true,
            )?;
            let [statement] = session.authn_statements() else {
                return Err("expected one authentication statement".into());
            };
            assert_eq!(statement.authn_context_class_uri(), Some(MFA));
            assert_eq!(statement.authn_instant().as_str(), "2040-01-01T00:00:00Z");
        }
        Ok(())
    }

    fn refused(result: Result<SsoSession, SamlError>, code: SubordinateStatusCode) {
        assert_eq!(
            result.as_ref().err().and_then(SamlError::status),
            Some(&Status::responder().with_subordinate(code)),
            "{result:?}"
        );
    }

    #[test]
    fn only_library_receives_mail() -> Result<(), Error> {
        let reports = exchange(
            REPORTS,
            Some(service()),
            |login| login.attribute_consuming_service_index(7),
            None,
            true,
        )?;
        assert_eq!(
            reports.attributes().as_slice(),
            &[Attribute::text("groups", ["reader"])]
        );
        let library = exchange(LIBRARY, Some(service()), |login| login, None, true)?;
        assert_eq!(
            library.attributes().as_slice(),
            &[Attribute::text("mail", ["alice@example.com"])
                .with_name_format(AttributeNameFormat::Basic)]
        );
        for session in [&reports, &library] {
            assert!(session
                .verified_xml_signatures()
                .iter()
                .any(|sig| sig.coverage() == saml_rs::VerifiedXmlSignatureCoverage::ResponseRoot));
            assert_eq!(
                session.name_id().and_then(NameId::format),
                Some(&saml_rs::NameIdFormat::Persistent)
            );
        }
        assert_ne!(reports.name_id_value(), library.name_id_value());
        let again = exchange(LIBRARY, None, |login| login, FRESH, false)?;
        assert_eq!(library.name_id(), again.name_id());
        assert!(again.attributes().as_slice().is_empty());
        Ok(())
    }

    #[test]
    fn format_and_required_values_limit_release() -> Result<(), Error> {
        let mut wrong = service();
        wrong.requested_attributes[0].attribute = Attribute::new("mail", []);
        let accepted = exchange(LIBRARY, Some(wrong), |login| login, FRESH, false)?;
        assert!(accepted.attributes().as_slice().is_empty());
        let mut required = service();
        required.requested_attributes[1].attribute = Attribute::text("groups", ["admin"]);
        required.requested_attributes[1].is_required = Some(true);
        refused(
            exchange(REPORTS, Some(required), |login| login, FRESH, false),
            SubordinateStatusCode::request_denied(),
        );
        refused(
            exchange(
                LIBRARY,
                Some(service()),
                |login| login.attribute_consuming_service_index(99),
                FRESH,
                false,
            ),
            SubordinateStatusCode::request_denied(),
        );
        Ok(())
    }

    #[test]
    fn passive_and_unavailable_interaction() -> Result<(), Error> {
        refused(
            exchange(
                REPORTS,
                Some(service()),
                |login| login.force_authentication().passive(),
                FRESH,
                true,
            ),
            SubordinateStatusCode::no_passive(),
        );
        refused(
            exchange(REPORTS, None, |login| login.passive(), STALE, true),
            SubordinateStatusCode::no_passive(),
        );
        refused(
            exchange(REPORTS, None, |login| login, None, false),
            SubordinateStatusCode::authn_failed(),
        );
        Ok(())
    }

    #[test]
    fn accepted_authentication_evidence() -> Result<(), Error> {
        use saml_rs::{AuthnContextComparison, RequestedAuthnContext};
        let minimum = RequestedAuthnContext::try_new(
            AuthnContextComparison::Minimum,
            [AuthnContextReference::class(PASSWORD)?],
        )?;
        let reused = exchange(
            LIBRARY,
            None,
            |login| login.passive().requested_authn_context(minimum),
            FRESH,
            false,
        )?;
        let forced = exchange(
            LIBRARY,
            None,
            |login| login.force_authentication(),
            FRESH,
            true,
        )?;
        let renewed = exchange(LIBRARY, None, |login| login, STALE, true)?;
        for (session, instant) in [
            (reused, "2039-12-31T23:59:00Z"),
            (forced, "2040-01-01T00:00:00Z"),
            (renewed, "2040-01-01T00:00:00Z"),
        ] {
            let [statement] = session.authn_statements() else {
                return Err("expected one authentication statement".into());
            };
            assert_eq!(statement.authn_instant().as_str(), instant);
            assert_eq!(statement.authn_context_class_uri(), Some(PASSWORD));
        }
        let maximum = RequestedAuthnContext::try_new(
            AuthnContextComparison::Maximum,
            [AuthnContextReference::class(MFA)?],
        )?;
        let passive = exchange(
            LIBRARY,
            None,
            |login| login.passive().requested_authn_context(maximum),
            FRESH,
            true,
        )?;
        let [statement] = passive.authn_statements() else {
            return Err("expected one authentication statement".into());
        };
        assert_eq!(statement.authn_context_class_uri(), Some(PASSWORD));
        assert_eq!(statement.authn_instant().as_str(), "2039-12-31T23:59:00Z");
        let better = RequestedAuthnContext::try_new(
            AuthnContextComparison::Better,
            [AuthnContextReference::class(MFA)?],
        )?;
        refused(
            exchange(
                LIBRARY,
                None,
                |login| login.requested_authn_context(better),
                FRESH,
                true,
            ),
            SubordinateStatusCode::no_authn_context(),
        );
        Ok(())
    }
}
