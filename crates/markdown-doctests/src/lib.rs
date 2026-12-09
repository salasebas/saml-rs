//! Compiles the Rust code blocks of the README, the site guides for `main`,
//! and the newest migration guide as doctests.
//!
//! `build.rs` lists the files. Run `cargo test --doc -p markdown-doctests
//! --features serde`.

#[cfg(doctest)]
include!(concat!(env!("OUT_DIR"), "/markdown.rs"));
