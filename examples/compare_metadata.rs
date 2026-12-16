//! Read one peer's metadata from stdin. Compare successful reports with `diff -u`.

use std::error::Error;
use std::io::{self, Read};
use std::time::SystemTime;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use saml_rs::constants::CertUse;
use saml_rs::metadata::{IdpMetadata, Metadata, SpMetadata};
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
        ] {
            endpoint(
                &mut lines,
                "SSO",
                binding,
                peer.single_sign_on_location(binding)?,
            );
        }
        logout(&mut lines, |b| {
            Ok((
                peer.single_logout_location(b)?,
                peer.single_logout_response_location(b)?,
            ))
        })?;
        deadlines(
            &mut lines,
            peer.root_valid_until()?,
            peer.effective_valid_until()?,
        );
        certificates(&mut lines, IdpMetadata::from_xml(&xml)?.as_metadata())?;
        peer.signed_metadata_xml().is_some()
    } else {
        let peer = SpDescriptor::from_metadata_xml(expected, &xml, trust)?;
        for binding in [
            SsoResponseBinding::Post,
            SsoResponseBinding::SimpleSign,
            SsoResponseBinding::Artifact,
        ] {
            endpoint(
                &mut lines,
                "default ACS",
                binding,
                peer.assertion_consumer_location(binding)?,
            );
        }
        logout(&mut lines, |b| {
            Ok((
                peer.single_logout_location(b)?,
                peer.single_logout_response_location(b)?,
            ))
        })?;
        deadlines(
            &mut lines,
            peer.root_valid_until()?,
            peer.effective_valid_until()?,
        );
        certificates(&mut lines, SpMetadata::from_xml(&xml)?.as_metadata())?;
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

fn endpoint(
    lines: &mut Vec<String>,
    service: &str,
    binding: impl std::fmt::Debug,
    location: Option<EndpointUrl>,
) {
    if let Some(url) = location {
        lines.push(format!("{service} {binding:?} {:?}", url.as_str()));
    }
}

fn logout(
    lines: &mut Vec<String>,
    locations: impl Fn(LogoutBinding) -> Result<(Option<EndpointUrl>, Option<EndpointUrl>), SamlError>,
) -> Result<(), SamlError> {
    for binding in [
        LogoutBinding::Redirect,
        LogoutBinding::Post,
        LogoutBinding::SimpleSign,
        LogoutBinding::Soap,
    ] {
        let (request, response) = locations(binding)?;
        endpoint(lines, "SLO request", binding, request);
        endpoint(lines, "SLO published response", binding, response);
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

fn certificates(lines: &mut Vec<String>, metadata: &Metadata) -> Result<(), base64::DecodeError> {
    for usage in [CertUse::Signing, CertUse::Encryption] {
        for cert in metadata.x509_certificates(usage) {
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
