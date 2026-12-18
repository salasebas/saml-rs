use std::path::{Path, PathBuf};
use std::{fs, io};

pub(crate) fn site_docs(docs: &Path) -> io::Result<Vec<PathBuf>> {
    let excluded = [
        docs.join("guides/upgrade"),
        docs.join("reference/conformance.md"),
        docs.join("reference/conformance"),
    ];
    let mut files = Vec::new();
    collect_markdown(docs, &excluded, &mut files)?;
    Ok(files)
}

pub(crate) fn collect_markdown(
    directory: &Path,
    excluded: &[PathBuf],
    files: &mut Vec<PathBuf>,
) -> io::Result<()> {
    for entry in fs::read_dir(directory)? {
        let path = entry?.path();
        if excluded.contains(&path) {
            continue;
        }
        if path.is_dir() {
            collect_markdown(&path, excluded, files)?;
        } else if matches!(
            path.extension().and_then(|extension| extension.to_str()),
            Some("md" | "mdx")
        ) {
            files.push(path);
        }
    }
    Ok(())
}
