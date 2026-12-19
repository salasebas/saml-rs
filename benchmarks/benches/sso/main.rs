use criterion::{BatchSize, Criterion};
use saml_rs::{CertificatePem, Credentials, PrivateKeyPem};
use std::{
    error::Error,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

macro_rules! fixture {
    ($file:literal) => {
        include_str!(concat!(
            "../../../tests/fixtures/interop/simplesamlphp-2.5.2/",
            $file
        ))
    };
}

#[cfg(feature = "mimalloc")]
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

mod comparison;
#[cfg(feature = "gamlastan")]
mod encryption;
mod login;
mod protocols;
#[cfg(feature = "gamlastan")]
mod reference;
#[cfg(feature = "gamlastan")]
mod requests;
mod state;

fn now() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_797_465_880)
}

fn sp_credentials() -> Credentials {
    Credentials::signing(
        CertificatePem::new(fixture!("sp-signing-cert.pem")),
        PrivateKeyPem::new(fixture!("sp-signing-key.pem")),
    )
}

const IDP_CERT: &str = include_str!("../../../tests/fixtures/interop/keycloak-26.8.3/sp-cert.pem");
const IDP_KEY: &str = include_str!("../../../tests/fixtures/interop/keycloak-26.8.3/sp-key.pem");

fn idp_credentials() -> Credentials {
    Credentials::signing(CertificatePem::new(IDP_CERT), PrivateKeyPem::new(IDP_KEY))
}

#[cfg(feature = "allocations")]
fn record_heap<T>(id: &str, operation: impl FnOnce() -> T) {
    let stats = allocation_counter::measure(|| drop(std::hint::black_box(operation())));
    println!(
        "heap,{id},{},{},{}",
        stats.count_total, stats.bytes_total, stats.bytes_max
    );
}

fn measure<T>(c: &mut Criterion, id: &str, mut operation: impl FnMut() -> T) {
    c.bench_function(id, |b| {
        b.iter(&mut operation);
        #[cfg(feature = "allocations")]
        for _ in 0..3 {
            record_heap(id, &mut operation);
        }
    });
}

fn measure_batched<I, T>(
    c: &mut Criterion,
    id: &str,
    mut setup: impl FnMut() -> I,
    mut operation: impl FnMut(I) -> T,
) {
    c.bench_function(id, |b| {
        b.iter_batched(&mut setup, &mut operation, BatchSize::PerIteration);
        #[cfg(feature = "allocations")]
        for _ in 0..3 {
            let input = setup();
            record_heap(id, || operation(input));
        }
    });
}

fn main() -> Result<(), Box<dyn Error>> {
    if let Ok(case) = std::env::var("SAML_BENCH_RSS") {
        return login::rss::run(&case);
    }
    #[cfg(feature = "allocations")]
    assert!(
        std::env::args().any(|arg| arg == "--test"),
        "Use -- --test for allocation counts. Run timing separately."
    );
    let mut c = Criterion::default()
        .warm_up_time(Duration::from_secs(1))
        .measurement_time(Duration::from_secs(3))
        .sample_size(40)
        .configure_from_args();
    #[cfg(feature = "gamlastan")]
    reference::components(&mut c);
    #[cfg(feature = "gamlastan")]
    requests::run(&mut c);
    comparison::run(&mut c);
    login::run(&mut c)?;
    protocols::run(&mut c)?;
    state::run(&mut c)?;
    c.final_summary();
    Ok(())
}
