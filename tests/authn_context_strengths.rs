//! Identity-provider check of the `minimum`, `better`, and `maximum`
//! comparisons of a `RequestedAuthnContext` against the configured strength
//! levels.
//!
//! SAML Core §3.3.2.2.1, with errata E45.
#![cfg(crypto)]

mod common;

use common::signing_credentials;

use std::time::SystemTime;

use saml_rs::{
    AcsEndpoint, AuthnContextCandidate, AuthnContextComparison, AuthnContextReference,
    AuthnContextStrengths, EntityId, IdentityProvider, IdpConfig, IdpDescriptor, Inbound,
    MetadataTrustPolicy, NameId, NameIdFormat, ReplayPolicy, RequestedAuthnContext, RespondSso,
    SamlError, SamlValidationContext, ServiceProvider, SpConfig, SpDescriptor, SsoAssertion,
    SsoEndpoint, StartSso,
};

const SP_ENTITY_ID: &str = "https://sp.example.com/metadata";
const IDP_ENTITY_ID: &str = "https://idp.example.com/metadata";
const SP_ACS: &str = "https://sp.example.com/acs";
const IDP_SSO_POST: &str = "https://idp.example.com/sso/post";
const LOW: &str = "http://eidas.europa.eu/LoA/low";
const SUBSTANTIAL: &str = "http://eidas.europa.eu/LoA/substantial";
const HIGH: &str = "http://eidas.europa.eu/LoA/high";
const LOCAL_SUBSTANTIAL: &str = "https://idp.example.com/loa/substantial";
const UNRANKED: &str = "urn:oasis:names:tc:SAML:2.0:ac:classes:Smartcard";

struct Parties {
    sp: ServiceProvider,
    idp: IdentityProvider,
    sp_descriptor: SpDescriptor,
    idp_descriptor: IdpDescriptor,
}

fn parties(strengths: AuthnContextStrengths) -> Result<Parties, SamlError> {
    let sp = ServiceProvider::new(
        SpConfig::builder(
            EntityId::try_new(SP_ENTITY_ID)?,
            AcsEndpoint::post(SP_ACS)?.with_default(),
        )
        .credentials(signing_credentials())
        .name_id_format(NameIdFormat::Unspecified)
        .build()?,
    );
    let idp = IdentityProvider::new(
        IdpConfig::builder(
            EntityId::try_new(IDP_ENTITY_ID)?,
            SsoEndpoint::post(IDP_SSO_POST)?,
        )
        .credentials(signing_credentials())
        .authn_context_strengths(strengths)
        .build()?,
    );
    let sp_descriptor = SpDescriptor::from_metadata_xml(
        EntityId::try_new(SP_ENTITY_ID)?,
        sp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    let idp_descriptor = IdpDescriptor::from_metadata_xml(
        EntityId::try_new(IDP_ENTITY_ID)?,
        idp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    Ok(Parties {
        sp,
        idp,
        sp_descriptor,
        idp_descriptor,
    })
}

fn respond(
    parties: &Parties,
    comparison: AuthnContextComparison,
    requested: &[AuthnContextReference],
    assertion: SsoAssertion,
) -> Result<Result<(), SamlError>, Box<dyn std::error::Error>> {
    let started = parties.sp.start_sso(
        &parties.idp_descriptor,
        StartSso::post().requested_authn_context(RequestedAuthnContext::try_new(
            comparison,
            requested.to_vec(),
        )?),
    )?;
    let received = parties.idp.receive_sso(
        &parties.sp_descriptor,
        Inbound::post(started.outbound.post_form()?.fields().to_vec()),
        SamlValidationContext::new(SystemTime::now(), ReplayPolicy::NoCache),
    )?;
    Ok(parties
        .idp
        .respond_sso(
            &parties.sp_descriptor,
            &received,
            assertion,
            RespondSso::post(),
        )
        .map(|_| ()))
}

fn assert_outcome(
    result: Result<(), SamlError>,
    comparison: AuthnContextComparison,
    requested: &[AuthnContextReference],
    achieved: &AuthnContextReference,
    met: bool,
) {
    let comparison_name = format!("{comparison:?}").to_lowercase();
    let outcome_matches = match &result {
        Ok(()) => met,
        Err(SamlError::Invalid(message)) => {
            !met && message.contains(achieved.uri()) && message.contains(&comparison_name)
        }
        Err(_) => false,
    };
    assert!(
        outcome_matches,
        "{comparison:?} of {requested:?} with {achieved:?}: expected met = {met}, got {result:?}"
    );
}

#[test]
fn respond_sso_checks_minimum_better_and_maximum_against_the_configured_strengths(
) -> Result<(), Box<dyn std::error::Error>> {
    use AuthnContextComparison::{Better, Exact, Maximum, Minimum};
    let class = AuthnContextReference::class;
    let strengths = AuthnContextStrengths::try_new([
        (class(LOW)?, 1),
        (class(SUBSTANTIAL)?, 2),
        (class(LOCAL_SUBSTANTIAL)?, 2),
        (class(HIGH)?, 3),
        (AuthnContextReference::declaration(HIGH)?, 3),
    ])?;
    let parties = parties(strengths)?;
    let strengths = parties
        .idp
        .authn_context_strengths()
        .ok_or("missing configured strengths")?;
    let substantial = vec![class(SUBSTANTIAL)?];
    let rows = [
        (Minimum, substantial.clone(), class(HIGH)?, true),
        (
            Minimum,
            substantial.clone(),
            class(LOCAL_SUBSTANTIAL)?,
            true,
        ),
        (Minimum, substantial.clone(), class(LOW)?, false),
        (Minimum, substantial.clone(), class(UNRANKED)?, false),
        (Minimum, vec![class(UNRANKED)?], class(UNRANKED)?, true),
        (Minimum, vec![class(UNRANKED)?], class(HIGH)?, false),
        (
            Minimum,
            vec![class(HIGH)?, class(LOW)?],
            class(SUBSTANTIAL)?,
            true,
        ),
        (
            Minimum,
            substantial.clone(),
            AuthnContextReference::declaration(HIGH)?,
            false,
        ),
        (Better, substantial.clone(), class(HIGH)?, true),
        (Better, substantial.clone(), class(SUBSTANTIAL)?, false),
        (Maximum, substantial.clone(), class(LOW)?, true),
        (
            Maximum,
            substantial.clone(),
            class(LOCAL_SUBSTANTIAL)?,
            true,
        ),
        (Maximum, substantial.clone(), class(HIGH)?, false),
        (Maximum, vec![class(UNRANKED)?], class(UNRANKED)?, true),
        (Exact, substantial.clone(), class(SUBSTANTIAL)?, true),
        (Exact, substantial, class(HIGH)?, false),
    ];
    for (comparison, requested, achieved, met) in rows {
        let request = RequestedAuthnContext::try_new(comparison, requested.clone())?;
        assert_eq!(
            strengths.satisfies(&request, &achieved),
            met,
            "{request:?} with {achieved:?}"
        );
        let assertion = SsoAssertion::new(NameId::new("alice"), SystemTime::now())
            .authn_context(achieved.clone());
        let result = respond(&parties, comparison, &requested, assertion)?;
        assert_outcome(result, comparison, &requested, &achieved, met);
    }
    Ok(())
}

#[test]
fn paired_context_uses_the_requested_kind() -> Result<(), Box<dyn std::error::Error>> {
    let class = AuthnContextReference::class(LOW)?;
    let declaration = AuthnContextReference::declaration(HIGH)?;
    let strengths = AuthnContextStrengths::try_new([
        (class.clone(), 1),
        (declaration.clone(), 3),
        (AuthnContextReference::class(SUBSTANTIAL)?, 2),
        (AuthnContextReference::declaration(SUBSTANTIAL)?, 2),
    ])?;
    let parties = parties(strengths)?;
    let strengths = parties
        .idp
        .authn_context_strengths()
        .ok_or("missing configured strengths")?;
    let candidate = AuthnContextCandidate::with_declaration(&class, &declaration)?;
    assert!(matches!(
        AuthnContextCandidate::with_declaration(&declaration, &declaration),
        Err(SamlError::Invalid(_))
    ));
    assert!(matches!(
        AuthnContextCandidate::with_declaration(&class, &class),
        Err(SamlError::Invalid(_))
    ));
    let comparison = AuthnContextComparison::Minimum;
    for (reference, achieved, met) in [
        (AuthnContextReference::class(SUBSTANTIAL)?, &class, false),
        (
            AuthnContextReference::declaration(SUBSTANTIAL)?,
            &declaration,
            true,
        ),
    ] {
        let request = RequestedAuthnContext::try_new(comparison, [reference])?;
        assert_eq!(strengths.satisfies(&request, candidate), met, "{request:?}");
        let assertion = SsoAssertion::new(NameId::new("alice"), SystemTime::now())
            .authn_context_with_declaration(class.uri(), declaration.uri())?;
        let result = respond(&parties, comparison, request.references(), assertion)?;
        assert_outcome(result, comparison, request.references(), achieved, met);
    }
    Ok(())
}

#[test]
fn respond_sso_with_strengths_without_levels_accepts_only_a_requested_context(
) -> Result<(), Box<dyn std::error::Error>> {
    let parties = parties(AuthnContextStrengths::default())?;
    let requested = [AuthnContextReference::class(SUBSTANTIAL)?];
    let achieved = AuthnContextReference::class(HIGH)?;
    let comparison = AuthnContextComparison::Minimum;
    let assertion =
        SsoAssertion::new(NameId::new("alice"), SystemTime::now()).authn_context(achieved.clone());
    let result = respond(&parties, comparison, &requested, assertion)?;
    assert_outcome(result, comparison, &requested, &achieved, false);
    Ok(())
}

#[test]
fn authn_context_strengths_refuse_a_reference_with_two_levels() -> Result<(), SamlError> {
    let result = AuthnContextStrengths::try_new([
        (AuthnContextReference::class(SUBSTANTIAL)?, 2),
        (AuthnContextReference::class(HIGH)?, 3),
        (AuthnContextReference::class(SUBSTANTIAL)?, 2),
    ]);
    assert!(
        matches!(&result, Err(SamlError::Invalid(message)) if message.contains(SUBSTANTIAL)),
        "{result:?}"
    );
    Ok(())
}
