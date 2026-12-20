//! Writes one documented module per Markdown file, so that `cargo test --doc`
//! compiles the Rust code blocks of each file.
//!
//! Each module is a file of its own with the documentation on its first line,
//! because rustdoc adds the line of the `doc` attribute to the line it reports
//! for a code block. A doctest is then named for the Markdown path and line,
//! such as `docs_migrations_0_8_x_to_0_9_0_errors_md (line 436)`.

use std::error::Error;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::{env, fs};

mod discovery;

fn main() -> Result<(), Box<dyn Error>> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()?;
    let files = discovery::markdown_files(&root)?;

    let out_dir = PathBuf::from(env::var("OUT_DIR")?);
    let mut modules = String::new();
    for file in &files {
        let name = module_name(file.strip_prefix(&root)?);
        let module = out_dir.join(format!("{name}.rs"));
        fs::write(&module, format!("#![doc = include_str!({file:?})]\n"))?;
        writeln!(modules, "#[path = {module:?}]\nmod {name};")?;
    }
    fs::write(out_dir.join("markdown.rs"), modules)?;

    println!("cargo::rerun-if-changed=build.rs");
    for watched in discovery::INPUTS {
        println!("cargo::rerun-if-changed={}", root.join(watched).display());
    }
    Ok(())
}

fn module_name(relative: &Path) -> String {
    relative
        .to_string_lossy()
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() {
                character.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect()
}
