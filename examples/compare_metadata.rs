//! Compare peer metadata before a rotation.
//!
//! Choose `idp` or `sp`, the expected entity ID and a signer certificate
//! obtained independently. Read each revision from stdin and compare the
//! reports only if both imports succeed.
//!
//! ```sh
//! cargo build --locked --example compare_metadata
//! compare=target/debug/examples/compare_metadata
//! "$compare" idp https://idp.example.org --verify signer.pem < old.xml > old.txt &&
//! "$compare" idp https://idp.example.org --verify signer.pem < new.xml > new.txt &&
//! diff -u old.txt new.txt
//! ```
//!
//! For an unsigned fixture, skip signature verification explicitly.
//! Anyone who can change the XML can change the reported endpoints and keys.
//!
//! ```sh
//! cargo run --example compare_metadata -- sp https://sp.example.test/saml2 --unverified \
//!   < tests/fixtures/interop/simplesamlphp-2.5.2/sp-metadata.xml
//! ```
//!
//! The report lists every SSO and logout location per binding and the
//! default ACS. Browser delivery can prefer a later HTTPS URL. For logout,
//! an absent `ResponseLocation` defaults to the same row's `Location`.
//! SOAP replies travel on the request exchange. A malformed URL stops
//! the report before it prints. Import reports `validUntil` without
//! enforcing freshness. The report groups certificate fingerprints by
//! declared use and includes chain issuers.
//! Moving an issuer into a separate `X509Data` can add a verification key
//! without changing the reported fingerprints.

use std::error::Error;
use std::io::{self, Read};
use std::time::SystemTime;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use saml_rs::constants::CertUse;
use saml_rs::metadata::SingleLogoutService;
use saml_rs::{
    CertificatePem, EndpointUrl, EntityId, IdpDescriptor, LogoutBinding, MetadataTrustPolicy,
    SamlError, SpDescriptor, SsoRequestBinding, SsoResponseBinding, XmlPolicy,
};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

const USAGE: &str =
    "usage: compare_metadata idp|sp ENTITY_ID (--unverified | --verify SIGNER.pem) < metadata.xml";

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [role, entity, options @ ..] = args.as_slice() else {
        return Err(USAGE.into());
    };
    if !matches!(role.as_str(), "idp" | "sp") {
        return Err(USAGE.into());
    }
    let expected = EntityId::try_new(entity)?;
    let pins;
    let trust = match options {
        [flag] if flag == "--unverified" => MetadataTrustPolicy::Unverified,
        [flag, path] if flag == "--verify" => {
            pins = [CertificatePem::new(std::fs::read_to_string(path)?)];
            MetadataTrustPolicy::RequireSignature {
                trusted_certificates: &pins,
            }
        }
        _ => return Err(USAGE.into()),
    };

    let mut xml = String::new();
    let limit = XmlPolicy::default().limits.max_bytes;
    io::stdin()
        .lock()
        .take(limit as u64 + 1)
        .read_to_string(&mut xml)?;
    let mut lines = Vec::new();
    let verified = if role == "idp" {
        let peer = IdpDescriptor::from_metadata_xml(expected, &xml, trust)?;
        for binding in [
            SsoRequestBinding::Redirect,
            SsoRequestBinding::Post,
            SsoRequestBinding::SimpleSign,
            SsoRequestBinding::Artifact,
        ] {
            for location in peer.single_sign_on_locations(binding) {
                lines.push(format!("SSO {binding:?} {:?}", location?.as_str()));
            }
        }
        logout(&mut lines, |b| peer.single_logout_services(b))?;
        deadlines(
            &mut lines,
            peer.root_valid_until()?,
            peer.effective_valid_until()?,
        );
        certificates(&mut lines, |usage| peer.x509_certificates(usage))?;
        peer.signed_metadata_xml().is_some()
    } else {
        let peer = SpDescriptor::from_metadata_xml(expected, &xml, trust)?;
        for binding in [
            SsoResponseBinding::Post,
            SsoResponseBinding::SimpleSign,
            SsoResponseBinding::Artifact,
        ] {
            if let Some(url) = peer.assertion_consumer_location(binding)? {
                lines.push(format!("default ACS {binding:?} {:?}", url.as_str()));
            }
        }
        logout(&mut lines, |b| peer.single_logout_services(b))?;
        deadlines(
            &mut lines,
            peer.root_valid_until()?,
            peer.effective_valid_until()?,
        );
        certificates(&mut lines, |usage| peer.x509_certificates(usage))?;
        peer.signed_metadata_xml().is_some()
    };

    println!("{role} {entity:?}");
    if verified {
        println!("metadata signature verified with pinned certificate");
    } else {
        println!("metadata parsed without signature verification");
    }
    println!("{}", lines.join("\n"));
    Ok(())
}

fn logout<I>(
    lines: &mut Vec<String>,
    services: impl Fn(LogoutBinding) -> I,
) -> Result<(), SamlError>
where
    I: Iterator<Item = Result<SingleLogoutService<EndpointUrl>, SamlError>>,
{
    let display = |url: Option<EndpointUrl>| {
        url.map_or_else(|| "absent".to_owned(), |url| format!("{:?}", url.as_str()))
    };
    for binding in [
        LogoutBinding::Redirect,
        LogoutBinding::Post,
        LogoutBinding::SimpleSign,
        LogoutBinding::Soap,
    ] {
        for service in services(binding) {
            let service = service?;
            lines.push(format!(
                "SLO {binding:?} Location={} ResponseLocation={}",
                display(service.location),
                display(service.response_location),
            ));
        }
    }
    Ok(())
}

fn deadlines(lines: &mut Vec<String>, root: Option<SystemTime>, effective: Option<SystemTime>) {
    for (scope, deadline) in [("root", root), ("effective", effective)] {
        let value = deadline.map_or_else(
            || "absent".to_owned(),
            |t| OffsetDateTime::from(t).to_string(),
        );
        lines.push(format!("{scope} validUntil {value}"));
    }
}

fn certificates<'a>(
    lines: &mut Vec<String>,
    declared: impl Fn(CertUse) -> &'a [String],
) -> Result<(), base64::DecodeError> {
    for usage in [CertUse::Signing, CertUse::Encryption] {
        for cert in declared(usage) {
            let der = STANDARD.decode(cert.split_ascii_whitespace().collect::<String>())?;
            lines.push(format!(
                "declared {} certificate SHA-256 (base64) {}",
                usage.as_str(),
                STANDARD.encode(Sha256::digest(der))
            ));
        }
    }
    Ok(())
}
