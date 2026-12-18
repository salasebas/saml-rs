use std::hint::black_box;

use super::measure;
use saml_rs::constants::{namespace, signature_algorithm::RSA_SHA256, Binding};
use saml_rs::crypto::{keys::read_private_key, sign_saml_xml};
use saml_rs::metadata::{generate_metadata_aggregate, Endpoint, IdpMetadataInput, MetadataMember};
use saml_rs::xml::protocol_element::parse_saml_with_limits;
use saml_rs::xml::write::XmlWriter;
use saml_rs::{CertificatePem, EntityId, MetadataAggregate, MetadataTrustPolicy, XmlLimits};

const CERT: &str = include_str!("../../../tests/fixtures/key/sp/cert.unencrypted.pkcs8.cer");
const KEY: &str = include_str!("../../../tests/fixtures/key/sp/privkey.unencrypted.pkcs8.pem");

#[test]
#[ignore = "release benchmark of aggregate metadata operations"]
fn aggregate_components() -> Result<(), Box<dyn std::error::Error>> {
    let pins = [CertificatePem::new(CERT)];
    let key = read_private_key(KEY, None)?;
    for (name, count, trust) in [
        ("minimal", 1000, MetadataTrustPolicy::Unverified),
        (
            "signed",
            400,
            MetadataTrustPolicy::RequireSignature {
                trusted_certificates: &pins,
            },
        ),
    ] {
        let signed = matches!(trust, MetadataTrustPolicy::RequireSignature { .. });
        let entities: Vec<_> = (0..count)
            .map(|i| {
                let mut entity = IdpMetadataInput {
                    entity_id: format!("https://idp-{i}.example"),
                    single_sign_on_services: vec![Endpoint::new(
                        Binding::Redirect,
                        format!("https://idp-{i}.example/login"),
                    )],
                    ..Default::default()
                };
                if signed {
                    entity.signing_certs.push(CERT.to_owned());
                }
                entity
            })
            .collect();
        let members: Vec<_> = entities.iter().map(MetadataMember::Idp).collect();
        let flat = generate_metadata_aggregate(&members, None)?;
        let mut nested = XmlWriter::new();
        nested.start(
            "EntitiesDescriptor",
            &[
                ("xmlns", namespace::METADATA),
                ("validUntil", "2035-01-01T00:00:00Z"),
            ],
        );
        nested.raw(&flat);
        nested.end("EntitiesDescriptor");
        let id = EntityId::try_new(format!("https://idp-{}.example", count - 1))?;
        let limits = XmlLimits::default();
        for (shape, mut xml) in [("flat", flat), ("nested", nested.finish())] {
            if signed {
                let root = parse_saml_with_limits(&xml, limits)?;
                let mut attrs = vec![("ID", "_root"), ("xmlns", namespace::METADATA)];
                attrs.extend(
                    root.attrs
                        .iter()
                        .map(|(_, name, value)| (name.as_str(), value.as_str())),
                );
                let mut writer = XmlWriter::new();
                writer.start("EntitiesDescriptor", &attrs);
                for member in &root.children {
                    writer.raw(&xml[member.start..member.end]);
                }
                writer.end("EntitiesDescriptor");
                xml = sign_saml_xml(&writer.finish(), true, &key, CERT, RSA_SHA256, &[], None)?;
            }
            let case = format!("aggregate/{name}-{count}/{shape}");
            let import = || MetadataAggregate::from_xml(black_box(&xml), trust, limits);
            let aggregate = import()?;
            let lookup = || aggregate.idp_descriptor(black_box(&id));
            assert_eq!(lookup()?.entity_id(), &id);
            measure(&format!("{case}/parse"), || {
                parse_saml_with_limits(black_box(&xml), limits)
            })?;
            aggregate.measure_index(&case, count)?;
            measure(&format!("{case}/import"), import)?;
            measure(&format!("{case}/lookup"), lookup)?;
        }
    }
    Ok(())
}
