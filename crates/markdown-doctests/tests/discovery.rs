use std::path::Path;
use std::{fs, process};

#[path = "../discovery.rs"]
mod discovery;

#[test]
fn keeps_current_docs_when_conformance_pages_exist() -> Result<(), Box<dyn std::error::Error>> {
    let docs = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("site-docs-{}", process::id()));
    fs::create_dir(&docs)?;
    fs::create_dir_all(docs.join("guides/upgrade"))?;
    fs::create_dir_all(docs.join("reference/conformance"))?;
    let upgrade = docs.join("guides/upgrade.md");
    let guide = docs.join("reference/conformance-guide.mdx");
    fs::write(&upgrade, "")?;
    fs::write(&guide, "")?;
    fs::write(docs.join("guides/upgrade/past.md"), "")?;
    fs::write(docs.join("reference/conformance.md"), "")?;
    fs::write(docs.join("reference/conformance/example.md"), "")?;

    let mut files = discovery::site_docs(&docs)?;
    fs::remove_dir_all(&docs)?;
    files.sort();
    assert_eq!(files, [upgrade, guide]);
    Ok(())
}
