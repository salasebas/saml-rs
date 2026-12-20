//! Loopback contract hosts and a separate signing peer.
#[path = "../../../crates/saml-rs-actix-web/examples/actix_contract.rs"]
mod actix_host;
#[path = "../../../crates/saml-rs-axum/examples/contract.rs"]
mod axum_host;
#[cfg(feature = "memory")]
mod memory;
mod peer;
#[path = "../../../crates/saml-rs-rocket/examples/rocket_contract.rs"]
mod rocket_host;
mod tenants;
#[path = "../../../crates/saml-rs-warp/examples/warp_contract.rs"]
mod warp_host;

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

fn main() -> Result {
    let mut args = std::env::args().skip(1);
    let mode = args.next().ok_or("missing mode")?;
    if mode == "peer" {
        return peer::run();
    }
    #[cfg(feature = "memory")]
    memory::start()?;
    let adapter = args.next().ok_or("missing adapter")?;
    if mode == "tenants" {
        return tenants::run(&adapter);
    }
    match adapter.as_str() {
        "axum" => axum_host::main(),
        "actix-web" => actix_host::main(),
        "rocket" => rocket_host::main(),
        "warp" => warp_host::main(),
        _ => Err("unknown adapter".into()),
    }
}
