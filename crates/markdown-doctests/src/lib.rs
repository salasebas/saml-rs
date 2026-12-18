//! Compiles the Rust code blocks of the README, the site guides for `main`,
//! and the newest migration guide as doctests.
//!
//! Run `cargo test -p markdown-doctests --features serde` to check file
//! selection and run the doctests.

#[cfg(doctest)]
include!(concat!(env!("OUT_DIR"), "/markdown.rs"));
