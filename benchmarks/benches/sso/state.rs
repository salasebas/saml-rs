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

pub(crate) fn metadata_config() -> saml_rs::IdpConfig {
    IdentityProvider::builder(IDP)
        .sso_redirect("https://idp.example/login")
        .credentials(idp_credentials())
        .into_config_builder()
        .unwrap()
        .metadata_lifetime(MetadataLifetime::ValidUntil(
            now() + Duration::from_secs(3600),
        ))
        .build()
        .unwrap()
}

pub(super) fn run(c: &mut Criterion) -> Result<(), SamlError> {
    let hour = Duration::from_secs(3600);
    let idp = IdentityProvider::new(metadata_config());
    let keys = idp_credentials();
    let publisher = keys.signing_credential().unwrap();
    let sign = || idp.signed_metadata_xml(publisher).unwrap();
    let signed = sign();
    let pins = [CertificatePem::new(IDP_CERT)];
    let import = || IdpDescriptor::from_signed_metadata(IDP, black_box(&signed), &pins).unwrap();
    assert_eq!(import().entity_id().as_str(), IDP);
    measure(c, "metadata/build-idp/saml-rs", metadata_config);
    measure(c, "metadata/sign/saml-rs", sign);
    measure(c, "metadata/verify/saml-rs", import);
    #[cfg(feature = "gamlastan")]
    {
        use gamlastan::{crypto::VerifyResult, metadata::EntityDescriptorRef};
        let verifier = crate::reference::verifier(idp.metadata_xml());
        let verify = || {
            let doc = parse_secure(black_box(&signed)).unwrap();
            let result = verifier.verify_enveloped_document(&doc).unwrap();
            assert!(matches!(result, VerifyResult::Valid { .. }));
            parse_saml::<EntityDescriptorRef>(&doc).unwrap().to_owned()
        };
        assert_eq!(verify().entity_id, IDP);
        measure(c, "metadata/verify/gamlastan", verify);
    }
    let mut resolver =
        MdqResolver::new("https://md.example", EntityId::try_new(IDP)?, &pins, hour)?;
    resolver.import_idp(&signed, now())?;
    measure(c, "metadata/cached-mdq/saml-rs", || {
        black_box(&resolver).cached_idp(black_box(now())).unwrap()
    });
    measure(c, "metadata/refresh-mdq/saml-rs", || {
        black_box(
            resolver
                .import_idp(black_box(&signed), black_box(now()))
                .unwrap(),
        );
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
    if let Some(directory) = std::env::var_os("SAML_BENCH_CORPUS") {
        std::fs::write(
            std::path::Path::new(&directory).join("aggregate-1000.xml"),
            &xml,
        )
        .unwrap();
    }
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
        let reference = parse_reference();
        assert_eq!(reference.children.len(), entities.len());
        let lookup = || {
            reference
                .entity_descriptors()
                .into_iter()
                .find(|e| e.entity_id == black_box(id.as_str()))
                .unwrap()
                .clone()
        };
        assert_eq!(lookup().entity_id, id.as_str());
        measure(c, "metadata/lookup-1000/gamlastan", lookup);
        measure(c, "metadata/aggregate-1000/gamlastan", parse_reference);
    }
    Ok(())
}

fn replay(c: &mut Criterion) -> Result<(), SamlError> {
    let deadline = now() + Duration::from_secs(300);
    let message = ReplayKey::SsoResponse(MessageId::try_new("_response")?);
    let assertion = ReplayKey::Assertion(AssertionId::try_new("_assertion")?);
    let prepare = || {
        (
            (message.clone(), deadline),
            vec![(assertion.clone(), deadline)],
        )
    };
    let insert = |store: &mut InMemoryReplayCache| {
        let (response, assertions) = prepare();
        store.check_and_store_sso(response, assertions)
    };
    #[cfg(feature = "gamlastan")]
    {
        use gamlastan::security::replay::{InMemoryReplayCache as Store, ReplayCache as _};
        let expiry = jiff::Timestamp::now() + Duration::from_secs(300);
        let pair = |store: Store| {
            assert!(store.check_and_insert("_response", expiry));
            assert!(store.check_and_insert("_assertion", expiry));
            store
        };
        measure_batched(c, "cache/insert-pair/gamlastan", Store::new, pair);
        let store = pair(Store::new());
        for i in 0..10_000 {
            assert!(store.check_and_insert(&format!("_assertion-{i}"), expiry));
        }
        let duplicate = || store.check_and_insert(black_box("_response"), expiry);
        assert!(!duplicate());
        measure(c, "cache/duplicate-10000/gamlastan", duplicate);
    }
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
    measure(c, "cache/prepare-pair/saml-rs", prepare);
    measure_batched(
        c,
        "cache/duplicate-prepared/saml-rs",
        prepare,
        |(response, assertions)| store.check_and_store_sso(response, assertions).unwrap_err(),
    );
    measure_batched(
        c,
        "cache/duplicate-single/saml-rs",
        || message.clone(),
        |key| store.check_and_store(key, deadline).unwrap_err(),
    );
    measure(c, "cache/report-duplicate/saml-rs", || {
        SamlError::ReplayDetected {
            key: black_box(&message).clone(),
        }
    });
    for count in [1, 32] {
        let mut assertions = vec![(assertion.clone(), deadline)];
        for i in 1..count {
            assertions.push((
                ReplayKey::Assertion(AssertionId::try_new(format!("_extra-{i}"))?),
                deadline,
            ));
        }
        let batch = || ((message.clone(), deadline), assertions.clone());

        measure_batched(
            c,
            &format!("cache/insert-prepared-{count}/saml-rs"),
            || (empty(), batch()),
            |(mut cache, (response, assertions))| {
                cache.check_and_store_sso(response, assertions).unwrap();
                cache
            },
        );
        let mut full = empty().with_max_entries(1);
        full.check_and_store(
            ReplayKey::Assertion(AssertionId::try_new("_occupied")?),
            deadline,
        )?;
        let mut reject =
            |(response, assertions)| full.check_and_store_sso(response, assertions).unwrap_err();
        assert!(matches!(
            reject(batch()),
            SamlError::ReplayCacheUnavailable { .. }
        ));
        measure_batched(
            c,
            &format!("cache/refuse-capacity-{count}/saml-rs"),
            batch,
            reject,
        );
        let mut seen = empty();
        seen.check_and_store(assertions.last().unwrap().0.clone(), deadline)?;
        let mut duplicate =
            |(response, assertions)| seen.check_and_store_sso(response, assertions).unwrap_err();
        assert!(matches!(
            duplicate(batch()),
            SamlError::ReplayDetected { .. }
        ));
        measure_batched(
            c,
            &format!("cache/duplicate-last-{count}/saml-rs"),
            batch,
            duplicate,
        );
    }
    measure_batched(c, "cache/expire-10000/saml-rs", || fill(true), store_pair);
    Ok(())
}
