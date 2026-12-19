//! Run with no arguments for the login page. Supply the raw GET query from
//! /selected as the first argument to simulate a callback in the same session.
//! Set SAML_IDP to simulate one raw _saml_idp cookie on the login page.

#[cfg(crypto)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use saml_rs::{
        DiscoveryService, MetadataAggregate, MetadataTrustPolicy, ServiceProvider, XmlLimits,
    };

    let sp = ServiceProvider::builder("https://sp.example.org/metadata")
        .acs_post("https://sp.example.org/acs")
        .discovery_service(DiscoveryService::try_new(
            "https://chooser.example.org/select",
            "https://sp.example.org/selected",
        )?)
        .build()?;
    let peers = MetadataAggregate::from_xml(
        include_str!("discovery/peers.xml"),
        MetadataTrustPolicy::Unverified,
        XmlLimits::default(),
    )?;

    let Some(query) = std::env::args().nth(1) else {
        let cookie = std::env::var("SAML_IDP").ok();
        if let Some(idp) = sp.suggested_idp_from_cookie(cookie.as_deref().as_slice(), &peers) {
            println!("Previously used: {}", idp.entity_id().as_str());
        }
        println!("Choose your provider: {}", sp.discovery_request()?);
        return Ok(());
    };

    let Ok(Some(idp)) = sp.discovered_idp(&query, &peers) else {
        println!(
            "No valid selection. Choose again: {}",
            sp.discovery_request()?
        );
        return Ok(());
    };
    let login = sp.identity_provider(&idp).login().post()?;
    println!("POST to {}", login.outbound.post_form()?.action().as_str());
    Ok(())
}

#[cfg(not(crypto))]
fn main() {
    eprintln!("Run this example with a crypto provider.");
}
