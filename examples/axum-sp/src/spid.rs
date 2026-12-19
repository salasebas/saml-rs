use std::sync::{Arc, Mutex};

use axum::{http::header, routing::get, Router};
use saml_rs::{
    metadata::{AttributeConsumingService, RequestedAttribute},
    AcsEndpoint, Attribute, AuthnContextComparison, AuthnContextReference, ContactPerson,
    ContactType, EndpointUrl, InMemoryReplayCache, LocalizedValue, NameIdFormat, Organization,
    RequestedAuthnContext, SamlError, ServiceProvider, ServiceProviderBuilder,
};

use crate::{handlers, paths, shared_routes, AppState, Clock, Config};

mod acs;
pub(crate) use acs::PendingSpid;

const POST_ACS: u16 = 0;
const EMAIL_SERVICE: u16 = 1;

/// Build the local public SPID test fixture with POST login only.
///
/// Set `level` to "1", "2", or "3". This requests a minimum level.
/// Pass the unencrypted RSA PEM from the SP signing credential as `key`.
/// The fixture does not enforce the returned level.
///
/// # Errors
///
/// Returns an error for an unknown level or invalid SP or IdP configuration.
pub fn spid_router(
    config: Config,
    clock: Clock,
    replay_cache: Arc<Mutex<InMemoryReplayCache>>,
    level: &str,
    key: &str,
) -> Result<Router, SamlError> {
    build_router(config, clock, replay_cache, level, key, false)
}

/// Build the public SPID fixture with signed Response and assertion checks.
///
/// # Errors
///
/// Returns an error for an unknown level or invalid SP or IdP configuration.
pub fn strict_spid_router(
    config: Config,
    clock: Clock,
    replay_cache: Arc<Mutex<InMemoryReplayCache>>,
    level: &str,
    key: &str,
) -> Result<Router, SamlError> {
    build_router(config, clock, replay_cache, level, key, true)
}

fn build_router(
    config: Config,
    clock: Clock,
    replay_cache: Arc<Mutex<InMemoryReplayCache>>,
    level: &str,
    key: &str,
    strict: bool,
) -> Result<Router, SamlError> {
    let requested = match level {
        "1" => 1,
        "2" => 2,
        "3" => 3,
        _ => return Err(SamlError::Invalid("SPID_LEVEL must be 1, 2, or 3".into())),
    };
    let minimum = strict.then_some(requested);
    let context = RequestedAuthnContext::try_new(
        AuthnContextComparison::Minimum,
        [AuthnContextReference::class(format!(
            "https://www.spid.gov.it/SpidL{level}"
        ))?],
    )?;
    let certificate = config.sp_signing_credential.certificate().clone();
    let state = AppState::new(
        config,
        clock,
        replay_cache,
        Arc::default(),
        |builder, acs| {
            let builder = if strict {
                let mut policy = saml_rs::SpValidationPolicy::default();
                policy.authn_request_signing = saml_rs::AuthnRequestSigningPolicy::Sign;
                policy.assertion_signatures = saml_rs::AssertionSignaturePolicy::RequireSigned;
                policy.response_signatures = saml_rs::ResponseSignaturePolicy::RequireSigned;
                builder.validation(policy)
            } else {
                builder
            };
            provider(builder, acs)
        },
    )?;
    let metadata = public_metadata(state.sp.metadata_xml(), key)?;
    let entity = state
        .public_base_url
        .join(paths::METADATA)
        .map_err(|error| SamlError::Invalid(error.to_string()))?;
    saml_rs::SpDescriptor::from_signed_metadata(entity.as_str(), &metadata, &[certificate])?;
    let login = get(move |state, query| {
        handlers::login(state, query, minimum, move |login| {
            let login = if requested > 1 {
                login.force_authentication()
            } else {
                login
            };
            login
                .spid_issuer()
                .acs_index(POST_ACS)
                .attribute_consuming_service_index(EMAIL_SERVICE)
                .requested_authn_context(context)
                .post()
        })
    });
    Ok(shared_routes()
        .route("/", get(handlers::home))
        .route(
            paths::METADATA,
            get(move || async move {
                (
                    [(header::CONTENT_TYPE, "application/samlmetadata+xml")],
                    metadata,
                )
            }),
        )
        .route(paths::LOGIN, login.clone())
        .route(paths::LOGIN_POST, login)
        .with_state(Arc::new(state)))
}

fn provider(
    builder: ServiceProviderBuilder,
    acs: &EndpointUrl,
) -> Result<ServiceProvider, SamlError> {
    let name = "Comune di Esempio";
    let mut organization = Organization::default();
    organization.names.push(LocalizedValue::new("it", name));
    organization
        .display_names
        .push(LocalizedValue::new("it", name));
    organization
        .urls
        .push(LocalizedValue::new("it", "https://localhost/"));
    let mut contact = ContactPerson::new(ContactType::Other);
    contact.company = Some(name.into());
    let config = builder
        .organization(organization)
        .contact(contact)
        .acs_endpoint(
            AcsEndpoint::post(acs.as_str())?
                .with_index(POST_ACS)
                .with_default(),
        )
        .attribute_consuming_service(AttributeConsumingService::new(
            EMAIL_SERVICE,
            LocalizedValue::new("it", "Posta elettronica"),
            RequestedAttribute::new(Attribute::new("email", [])),
        ))
        .into_config_builder()?
        .name_id_format(NameIdFormat::Transient)
        .build()?;
    Ok(ServiceProvider::new(config))
}

#[cfg(not(any(
    feature = "crypto-bergshamra",
    feature = "crypto-rustcrypto",
    feature = "crypto-aws-lc",
    feature = "crypto-fips"
)))]
fn public_metadata(_: &str, _: &str) -> Result<String, SamlError> {
    Err(SamlError::Unsupported(
        "SPID metadata signing requires a crypto provider".into(),
    ))
}

#[cfg(any(
    feature = "crypto-bergshamra",
    feature = "crypto-rustcrypto",
    feature = "crypto-aws-lc",
    feature = "crypto-fips"
))]
fn public_metadata(unsigned: &str, key: &str) -> Result<String, SamlError> {
    use bergshamra::{
        dsig::sign::{sign_enveloped_xml, EnvelopedSignatureOptions},
        keys::loader::load_rsa_private_pem,
        DsigContext, KeysManager,
    };

    const MD: &str = "urn:oasis:names:tc:SAML:2.0:metadata";
    let document = roxmltree::Document::parse(unsigned)
        .map_err(|error| SamlError::Invalid(error.to_string()))?;
    let company = document
        .root_element()
        .children()
        .find(|node| {
            node.has_tag_name((MD, "ContactPerson"))
                && node.attribute("contactType") == Some("other")
        })
        .and_then(|contact| {
            contact
                .children()
                .find(|node| node.has_tag_name((MD, "Company")))
        })
        .ok_or_else(|| SamlError::Invalid("missing SPID contact company".into()))?;
    let mut xml = unsigned.to_owned();
    xml.insert_str(
        company.range().end,
        "<EmailAddress>spid@example.org</EmailAddress>",
    );
    xml.insert_str(
        company.range().start,
        concat!(
            r#"<Extensions xmlns:spid="https://spid.gov.it/saml-extensions">"#,
            "<spid:IPACode>testpa</spid:IPACode><spid:Public/></Extensions>"
        ),
    );
    let root = document.root_element();
    let key_info = root
        .descendants()
        .find(|node| node.has_tag_name(("http://www.w3.org/2000/09/xmldsig#", "KeyInfo")))
        .ok_or_else(|| SamlError::Invalid("missing SP signing key".into()))?;
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(|error| SamlError::Invalid(error.to_string()))?;
    let id = format!("_{:032x}", u128::from_be_bytes(bytes));
    xml.insert_str(
        root.attribute_node("entityID")
            .ok_or_else(|| SamlError::Invalid("missing SP entityID".into()))?
            .range()
            .end,
        &format!(r#" ID="{id}""#),
    );
    let mut keys = KeysManager::new();
    keys.add_key(
        load_rsa_private_pem(key.as_bytes())
            .map_err(|error| SamlError::Invalid(error.to_string()))?,
    );
    let mut options = EnvelopedSignatureOptions::default();
    options.reference_id = Some(&id);
    options.key_info_xml = Some(&unsigned[key_info.range()]);
    sign_enveloped_xml(&DsigContext::new(keys), &xml, options)
        .map_err(|error| SamlError::Invalid(error.to_string()))
}
