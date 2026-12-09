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

const README: &str = "README.md";
const SITE_DOCS: &str = "site/src/content/docs";
const SITE_GUIDES_FOR_PAST_RELEASES: &str = "site/src/content/docs/guides/upgrade";
const MIGRATION_GUIDES: &str = "docs/migrations";

fn main() -> Result<(), Box<dyn Error>> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()?;
    let mut files = vec![root.join(README)];
    collect_markdown(&root.join(SITE_DOCS), &mut files)?;
    collect_markdown(
        &newest_migration_guide(&root.join(MIGRATION_GUIDES))?,
        &mut files,
    )?;
    let past_releases = root.join(SITE_GUIDES_FOR_PAST_RELEASES);
    files.retain(|file| !file.starts_with(&past_releases));
    files.sort();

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
    for watched in [README, SITE_DOCS, MIGRATION_GUIDES] {
        println!("cargo::rerun-if-changed={}", root.join(watched).display());
    }
    Ok(())
}

fn newest_migration_guide(guides: &Path) -> Result<PathBuf, Box<dyn Error>> {
    let mut newest: Option<((u64, u64), PathBuf)> = None;
    for entry in fs::read_dir(guides)? {
        let path = entry?.path();
        if !path.is_dir() {
            continue;
        }
        let target = target_version(&path).ok_or_else(|| {
            format!(
                "{} is not named <from>.x-to-<major>.<minor>.0",
                path.display()
            )
        })?;
        if newest.as_ref().is_none_or(|(version, _)| target > *version) {
            newest = Some((target, path));
        }
    }
    let (_, path) = newest.ok_or_else(|| format!("{} has no guide", guides.display()))?;
    Ok(path)
}

fn target_version(guide: &Path) -> Option<(u64, u64)> {
    let (_, target) = guide.file_name()?.to_str()?.split_once(".x-to-")?;
    let (major, minor) = target.strip_suffix(".0")?.split_once('.')?;
    Some((major.parse().ok()?, minor.parse().ok()?))
}

fn collect_markdown(directory: &Path, files: &mut Vec<PathBuf>) -> Result<(), Box<dyn Error>> {
    for entry in fs::read_dir(directory)? {
        let path = entry?.path();
        if path.is_dir() {
            collect_markdown(&path, files)?;
        } else if matches!(
            path.extension().and_then(|extension| extension.to_str()),
            Some("md" | "mdx")
        ) {
            files.push(path);
        }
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
