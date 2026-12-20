use std::path::{Path, PathBuf};
use std::{fs, io};

pub(crate) const INPUTS: [&str; 3] = ["README.md", "docs/guides", "docs/migrations"];

pub(crate) fn markdown_files(root: &Path) -> Result<Vec<PathBuf>, Box<dyn std::error::Error>> {
    let [readme, guides, migrations] = INPUTS.map(|path| root.join(path));
    let mut files = vec![readme];
    collect_markdown(&guides, &mut files)?;
    collect_markdown(&newest_migration_guide(&migrations)?, &mut files)?;
    files.sort();
    Ok(files)
}

fn collect_markdown(directory: &Path, files: &mut Vec<PathBuf>) -> io::Result<()> {
    for entry in fs::read_dir(directory)? {
        let path = entry?.path();
        if path.is_dir() {
            collect_markdown(&path, files)?;
        } else if path.extension().is_some_and(|ext| ext == "md") {
            files.push(path);
        }
    }
    Ok(())
}

fn newest_migration_guide(guides: &Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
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
