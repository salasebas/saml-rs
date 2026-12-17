use crate::{idp_credentials, login::IDP, measure, measure_batched, now, IDP_CERT};
use criterion::Criterion;
#[cfg(feature = "gamlastan")]
use gamlastan::{
    metadata::EntitiesDescriptorRef,
    xml::{parse_saml, parse_secure},
};
use saml_rs::{
    constants::Binding,
    metadata::{generate_metadata_aggregate, Endpoint, IdpMetadataInput, MetadataMember},
    AssertionId, CertificatePem, EntityId, IdentityProvider, IdpDescriptor, InMemoryReplayCache,
    MdqResolver, MessageId, MetadataAggregate, MetadataLifetime, MetadataTrustPolicy, ReplayCache,
    ReplayKey, SamlError, XmlLimits,
};
use std::{
    hint::black_box,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};

pub(super) fn run(c: &mut Criterion) -> Result<(), SamlError> {
    let hour = Duration::from_secs(3600);
    let build = || {
        IdentityProvider::builder(IDP)
            .sso_redirect("https://idp.example/login")
            .credentials(idp_credentials())
            .into_config_builder()
            .unwrap()
            .metadata_lifetime(MetadataLifetime::ValidUntil(now() + hour))
            .build()
            .unwrap()
    };
    let idp = IdentityProvider::new(build());
    let keys = idp_credentials();
    let publisher = keys.signing_credential().unwrap();
    let sign = || idp.signed_metadata_xml(publisher).unwrap();
    let signed = sign();
    let pins = [CertificatePem::new(IDP_CERT)];
    let import = || IdpDescriptor::from_signed_metadata(IDP, black_box(&signed), &pins).unwrap();
    assert_eq!(import().entity_id().as_str(), IDP);
    measure(c, "metadata/build-idp/saml-rs", build);
    measure(c, "metadata/sign/saml-rs", sign);
    measure(c, "metadata/verify/saml-rs", import);
    let mut resolver =
        MdqResolver::new("https://md.example", EntityId::try_new(IDP)?, &pins, hour)?;
    resolver.import_idp(&signed, now())?;
    measure(c, "metadata/cached-mdq/saml-rs", || {
        black_box(&resolver).cached_idp(black_box(now())).unwrap()
    });
    aggregate(c)?;
    replay(c)
}

fn aggregate(c: &mut Criterion) -> Result<(), SamlError> {
    let entities: Vec<_> = (0..1000)
        .map(|i| {
            let mut entity = IdpMetadataInput::default();
            entity.entity_id = format!("https://idp-{i}.example");
            entity.single_sign_on_services.push(Endpoint::new(
                Binding::Redirect,
                format!("https://idp-{i}.example/login"),
            ));
            entity
        })
        .collect();
    let members: Vec<_> = entities.iter().map(MetadataMember::Idp).collect();
    let xml = generate_metadata_aggregate(&members, None)?;
    let parse = || {
        MetadataAggregate::from_xml(
            black_box(&xml),
            MetadataTrustPolicy::Unverified,
            XmlLimits::default(),
        )
        .unwrap()
    };
    let aggregate = parse();
    let id = EntityId::try_new("https://idp-999.example")?;
    let lookup = || aggregate.idp_descriptor(black_box(&id)).unwrap();
    assert_eq!(lookup().entity_id(), &id);
    measure(c, "metadata/aggregate-1000/saml-rs", parse);
    measure(c, "metadata/lookup-1000/saml-rs", lookup);
    #[cfg(feature = "gamlastan")]
    {
        let parse_reference = || {
            let doc = parse_secure(black_box(&xml)).unwrap();
            parse_saml::<EntitiesDescriptorRef>(&doc)
                .unwrap()
                .to_owned()
        };
        assert_eq!(parse_reference().children.len(), entities.len());
        measure(c, "metadata/aggregate-1000/gamlastan", parse_reference);
    }
    Ok(())
}

fn replay(c: &mut Criterion) -> Result<(), SamlError> {
    let deadline = now() + Duration::from_secs(300);
    let message = ReplayKey::SsoResponse(MessageId::try_new("_response")?);
    let assertion = ReplayKey::Assertion(AssertionId::try_new("_assertion")?);
    let insert = |store: &mut InMemoryReplayCache| {
        store.check_and_store_sso(
            (message.clone(), deadline),
            vec![(assertion.clone(), deadline)],
        )
    };
    let empty = || InMemoryReplayCache::with_clock(now);
    let store_pair = |mut cache| {
        insert(&mut cache).unwrap();
        cache
    };
    measure_batched(c, "cache/insert-pair/saml-rs", empty, store_pair);
    let fill = |expire| {
        let advanced = Arc::new(AtomicBool::new(false));
        let clock = advanced.clone();
        let expires = now() + Duration::from_secs(60);
        let mut store = InMemoryReplayCache::with_clock(move || {
            if clock.load(Ordering::Relaxed) {
                expires
            } else {
                now()
            }
        });
        for i in 0..10_000 {
            let key =
                ReplayKey::Assertion(AssertionId::try_new(format!("_assertion-{i}")).unwrap());
            store.check_and_store(key, expires).unwrap();
        }
        advanced.store(expire, Ordering::Relaxed);
        store
    };
    let mut store = fill(false);
    insert(&mut store)?;
    let mut duplicate = || insert(&mut store).unwrap_err();
    assert!(matches!(duplicate(), SamlError::ReplayDetected { .. }));
    measure(c, "cache/duplicate-10000/saml-rs", duplicate);
    measure_batched(c, "cache/expire-10000/saml-rs", || fill(true), store_pair);
    Ok(())
}
