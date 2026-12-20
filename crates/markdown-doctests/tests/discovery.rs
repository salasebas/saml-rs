use std::path::Path;
use std::{fs, process};

#[path = "../discovery.rs"]
mod discovery;

#[test]
fn compiles_current_guides_and_only_the_newest_migration() -> Result<(), Box<dyn std::error::Error>>
{
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("docs-{}", process::id()));
    let readme = root.join("README.md");
    let guide = root.join("docs/guides/login.md");
    let old = root.join("docs/migrations/1.8.x-to-1.9.0/login.md");
    let latest = root.join("docs/migrations/1.9.x-to-1.10.0/login.md");
    let record = root.join("docs/conformance/login.md");
    for file in [&readme, &guide, &old, &latest, &record] {
        fs::create_dir_all(file.parent().ok_or("missing fixture directory")?)?;
        fs::write(file, "")?;
    }

    let files = discovery::markdown_files(&root)?;
    fs::remove_dir_all(&root)?;
    assert_eq!(files, [readme, guide, latest]);
    Ok(())
}
