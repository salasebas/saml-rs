use super::*;
use bergshamra::{
    dsig::sign::{sign_enveloped_xml, EnvelopedSignatureOptions},
    keys::loader::load_rsa_private_pem,
    DsigContext, KeysManager,
};

fn signed(xml: &str, id: &str) -> TestResult<String> {
    let mut keys = KeysManager::new();
    keys.add_key(load_rsa_private_pem(IDP_PRIVATE_KEY.as_bytes())?);
    let mut options = EnvelopedSignatureOptions::default();
    options.reference_id = Some(id);
    Ok(sign_enveloped_xml(&DsigContext::new(keys), xml, options)?)
}

#[derive(Clone, Copy, Debug)]
enum Envelope {
    Signed,
    Unsigned,
}

fn login_response(
    request: &str,
    issued: &str,
    level: u8,
    envelope: Envelope,
) -> TestResult<String> {
    let issuer = format!(
        r#"<saml:Issuer Format="urn:oasis:names:tc:SAML:2.0:nameid-format:entity">{IDP_ENTITY_ID}</saml:Issuer>"#
    );
    let acs = format!("{SP_ORIGIN}{}", paths::ACS);
    let assertion = signed(
        &format!(
            r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_assertion" Version="2.0" IssueInstant="{issued}">
{issuer}
<saml:Subject>
<saml:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:transient" NameQualifier="{IDP_ENTITY_ID}">alice</saml:NameID>
<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
<saml:SubjectConfirmationData Recipient="{acs}" InResponseTo="{request}" NotOnOrAfter="2030-01-01T00:10:00Z"/>
</saml:SubjectConfirmation>
</saml:Subject>
<saml:Conditions NotBefore="2030-01-01T00:00:00Z" NotOnOrAfter="2030-01-01T00:10:00Z">
<saml:AudienceRestriction><saml:Audience>{SP_ENTITY_ID}</saml:Audience></saml:AudienceRestriction>
</saml:Conditions>
<saml:AuthnStatement AuthnInstant="2030-01-01T00:00:00Z">
<saml:AuthnContext><saml:AuthnContextClassRef>https://www.spid.gov.it/SpidL{level}</saml:AuthnContextClassRef></saml:AuthnContext>
</saml:AuthnStatement>
</saml:Assertion>"#
        ),
        "_assertion",
    )?;
    let response = format!(
        r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_response" Version="2.0" Destination="{acs}" InResponseTo="{request}" IssueInstant="{issued}">
{issuer}
<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
{assertion}
</samlp:Response>"#
    );
    match envelope {
        Envelope::Signed => signed(&response, "_response"),
        Envelope::Unsigned => Ok(response),
    }
}

#[tokio::test]
async fn strict_login_uses_the_original_request_time_and_minimum() -> TestResult {
    for (issued, level, envelope, accepted) in [
        ("2029-12-31T23:55:00Z", 2, Envelope::Signed, true),
        ("2029-12-31T23:54:59.999Z", 2, Envelope::Signed, false),
        ("2030-01-01T00:05:10.0000000000Z", 3, Envelope::Signed, true),
        (
            "2030-01-01T00:05:10.0000000001Z",
            3,
            Envelope::Signed,
            false,
        ),
        ("2030-01-01T00:00:00Z", 1, Envelope::Signed, false),
        ("2030-01-01T00:00:00Z", 2, Envelope::Unsigned, false),
    ] {
        let mut harness = Harness::new().await?;
        let seconds = Arc::clone(&harness.clock_seconds);
        let clock = move || UNIX_EPOCH + Duration::from_secs(seconds.load(Ordering::SeqCst));
        harness.start = UNIX_EPOCH + Duration::from_secs(1_893_456_000);
        harness.set_clock(Duration::ZERO)?;
        harness.router = axum_sp::strict_spid_router(
            Config {
                public_base_url: Url::parse(SP_BASE_URL)?,
                idp_entity_id: IDP_ENTITY_ID.to_owned(),
                idp_metadata_xml: harness.idp.metadata_xml().to_owned(),
                sp_signing_credential: X509Credential::new(
                    CertificatePem::new(SP_CERTIFICATE),
                    PrivateKeyPem::new(SP_PRIVATE_KEY),
                ),
                max_session_lifetime: MAX_SESSION_LIFETIME,
            },
            Arc::new(clock.clone()),
            Arc::new(Mutex::new(InMemoryReplayCache::with_clock(clock))),
            "2",
            SP_PRIVATE_KEY,
        )?;
        let login = harness.get(paths::LOGIN_POST, None).await?;
        let pending = pending_cookie_pair(&login)?;
        let page = body_text(login).await?;
        let doc = roxmltree::Document::parse_with_options(
            &page,
            roxmltree::ParsingOptions {
                allow_dtd: true,
                ..Default::default()
            },
        )?;
        let input = |name| {
            doc.descendants()
                .find(|n| n.attribute("name") == Some(name))
                .and_then(|n| n.attribute("value"))
                .ok_or("missing form field")
        };
        let xml = String::from_utf8(STANDARD.decode(input("SAMLRequest")?)?)?;
        let request = roxmltree::Document::parse(&xml)?;
        let id = request.root_element().attribute("ID").ok_or("missing ID")?;
        let fields = [
            ("RelayState".to_owned(), input("RelayState")?.to_owned()),
            (
                "SAMLResponse".to_owned(),
                STANDARD.encode(login_response(id, issued, level, envelope)?),
            ),
        ];
        harness.set_clock(Duration::from_secs(10))?;
        let response = harness.post(paths::ACS, &fields, Some(&pending)).await?;
        let cookie = set_cookie(&response, "__Host-sp_session");
        if accepted {
            assert_eq!(
                response.status(),
                StatusCode::SEE_OTHER,
                "{issued} {envelope:?}"
            );
            assert!(harness
                .protected_page(&cookie.ok_or("missing session")?)
                .await?
                .is_some());
        } else {
            assert_eq!(
                response.status(),
                StatusCode::FORBIDDEN,
                "{issued} {envelope:?}"
            );
            assert!(cookie.is_none());
            assert!(harness.protected_page(&pending).await?.is_none());
        }
    }
    Ok(())
}
