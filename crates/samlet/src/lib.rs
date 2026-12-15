#![forbid(unsafe_code)]
//! Deprecated. Use [`saml-rs`](https://crates.io/crates/saml-rs) for future updates.
//!
//! To keep `samlet::` imports, add `package = "saml-rs"` to the `samlet`
//! dependency in `Cargo.toml`. Keep your version requirement and feature flags.
//!
//! ```
//! use samlet::ServiceProvider;
//!
//! let _: Option<ServiceProvider> = None;
//! ```

pub use saml_rs::*;
