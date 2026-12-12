//! Dataset snapshots: the whole catalog (rules, OSV indexes, KEV and EPSS)
//! in one `.tar.gz`, so a scan can be rerun later against the same data.

use std::io::Read;
use std::path::{Component, Path, PathBuf};

use anyhow::{bail, Context, Result};
use exfil_report::DatasetVersion;
use exfil_store::Store;
use serde::{Deserialize, Serialize};

/// The manifest's name inside a snapshot.
pub const MANIFEST: &str = "snapshot.json";

/// Bumped when the layout changes in a way older exfils can't restore.
pub const FORMAT: u32 = 1;

/// Restoring stops past this much unpacked data. Ubuntu's OSV data, the
/// biggest dataset, is well under it.
const MAX_UNPACKED: u64 = 16 << 30;

/// What a snapshot holds and where it came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    /// The layout version, [`FORMAT`] when written.
    pub format: u32,
    /// The exfil version that took it.
    pub exfil: String,
    /// When it was taken, RFC 3339 UTC.
    pub created: String,
    /// The ruleset fingerprint scans against it record.
    pub ruleset: String,
    /// Each dataset it holds.
    pub datasets: Vec<DatasetVersion>,
}

/// Write the catalog at `catalog_dir` to `out` as a snapshot.
pub async fn write(
    catalog: &Store,
    catalog_dir: &Path,
    config: Option<&Path>,
    out: &Path,
) -> Result<Snapshot> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let osv = catalog_dir.join("osv");
    let snapshot = Snapshot {
        format: FORMAT,
        exfil: env!("CARGO_PKG_VERSION").to_string(),
        created: exfil_source::published::rfc3339(now),
        ruleset: crate::setup::ruleset_fingerprint(config).await,
        datasets: crate::setup::datasets_in(&osv),
    };

    let parent = match out.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let work = tempfile::Builder::new()
        .prefix(".exfil-snapshot-")
        .tempdir_in(parent)
        .with_context(|| format!("create a temporary directory in {}", parent.display()))?;
    let db = work.path().join("catalog.db");
    catalog.copy_to(&db).await?;

    let partial = work.path().join("snapshot.tar.gz");
    {
        let file = std::fs::File::create(&partial)
            .with_context(|| format!("create {}", partial.display()))?;
        let gz = flate2::write::GzEncoder::new(file, flate2::Compression::default());
        let mut tar = tar::Builder::new(gz);
        tar.follow_symlinks(false);
        let manifest = serde_json::to_vec_pretty(&snapshot)?;
        append_bytes(&mut tar, MANIFEST, &manifest)?;
        tar.append_path_with_name(&db, "catalog.db")?;
        for dir in ["osv", "threat"] {
            let path = catalog_dir.join(dir);
            if path.is_dir() {
                tar.append_dir_all(dir, &path)
                    .with_context(|| format!("add {}", path.display()))?;
            }
        }
        tar.into_inner()?.finish()?;
    }
    std::fs::rename(&partial, out).with_context(|| format!("write {}", out.display()))?;
    Ok(snapshot)
}

fn append_bytes<W: std::io::Write>(
    tar: &mut tar::Builder<W>,
    name: &str,
    bytes: &[u8],
) -> Result<()> {
    let mut header = tar::Header::new_gnu();
    header.set_size(bytes.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();
    tar.append_data(&mut header, name, bytes)?;
    Ok(())
}

/// Unpack the snapshot at `file` into `dir`, which must be empty or not
/// exist yet. Only the files a snapshot holds are written.
pub fn restore(file: &Path, dir: &Path) -> Result<Snapshot> {
    if dir.exists() {
        let mut entries =
            std::fs::read_dir(dir).with_context(|| format!("read {}", dir.display()))?;
        if entries.next().is_some() {
            bail!(
                "{} isn't empty; restore into a new directory",
                dir.display()
            );
        }
    }
    std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    let open = || -> Result<tar::Archive<flate2::read::GzDecoder<std::fs::File>>> {
        let f = std::fs::File::open(file).with_context(|| format!("open {}", file.display()))?;
        Ok(tar::Archive::new(flate2::read::GzDecoder::new(f)))
    };

    let snapshot = read_manifest(&mut open()?)?;
    if snapshot.format > FORMAT {
        bail!(
            "{} is a format {} snapshot from exfil {}; this exfil reads up to format {FORMAT}",
            file.display(),
            snapshot.format,
            snapshot.exfil
        );
    }

    let mut archive = open()?;
    let mut total = 0u64;
    for entry in archive.entries()? {
        let mut entry = entry?;
        let path = entry.path()?.into_owned();
        if !allowed(&path) {
            bail!("unexpected entry in snapshot: {}", path.display());
        }
        match entry.header().entry_type() {
            tar::EntryType::Directory => {
                std::fs::create_dir_all(dir.join(&path))?;
            }
            tar::EntryType::Regular => {
                total += entry.size();
                if total > MAX_UNPACKED {
                    bail!("snapshot unpacks to more than {} GiB", MAX_UNPACKED >> 30);
                }
                let dest = dir.join(&path);
                if let Some(parent) = dest.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                let mut out = std::fs::File::create(&dest)
                    .with_context(|| format!("write {}", dest.display()))?;
                // Bounded by the header's size, which counts toward the cap.
                let size = entry.size();
                std::io::copy(&mut (&mut entry).take(size), &mut out)?;
            }
            // Links and devices have no place in a snapshot.
            other => bail!("unexpected {other:?} entry in snapshot: {}", path.display()),
        }
    }
    Ok(snapshot)
}

/// Read only the manifest of the snapshot at `file`.
pub fn inspect(file: &Path) -> Result<Snapshot> {
    let f = std::fs::File::open(file).with_context(|| format!("open {}", file.display()))?;
    read_manifest(&mut tar::Archive::new(flate2::read::GzDecoder::new(f)))
}

fn read_manifest<R: Read>(archive: &mut tar::Archive<R>) -> Result<Snapshot> {
    for entry in archive.entries()? {
        let mut entry = entry?;
        if entry.path()?.as_ref() == Path::new(MANIFEST) {
            if entry.size() > 16 << 20 {
                bail!("snapshot manifest is too big");
            }
            let mut bytes = Vec::new();
            entry.read_to_end(&mut bytes)?;
            return serde_json::from_slice(&bytes).context("read the snapshot manifest");
        }
    }
    bail!("not an exfil snapshot: no {MANIFEST}")
}

/// The manifest, the database, and anything under `osv/` or `threat/`, with
/// no `..` or absolute parts.
fn allowed(path: &Path) -> bool {
    if !path.components().all(|c| matches!(c, Component::Normal(_))) {
        return false;
    }
    let first = path.components().next().map(|c| c.as_os_str().to_owned());
    match first.as_deref().and_then(|s| s.to_str()) {
        Some("osv" | "threat") => true,
        Some(MANIFEST | "catalog.db") => path.components().count() == 1,
        _ => false,
    }
}

/// The catalog directory a snapshot restores into by default: beside the
/// file, named after it.
pub fn default_restore_dir(file: &Path) -> PathBuf {
    let name = file
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("snapshot");
    let stem = name
        .strip_suffix(".tar.gz")
        .or_else(|| name.strip_suffix(".tgz"))
        .unwrap_or(name);
    file.with_file_name(stem)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_snapshot_files_are_allowed() {
        for ok in [
            "snapshot.json",
            "catalog.db",
            "osv/npm.json.gz",
            "threat/kev.json",
            "osv",
        ] {
            assert!(allowed(Path::new(ok)), "{ok}");
        }
        for bad in [
            "../catalog.db",
            "/etc/passwd",
            "osv/../../x",
            "config.toml",
            "catalog.db/x",
            "",
        ] {
            assert!(!allowed(Path::new(bad)), "{bad}");
        }
    }

    #[test]
    fn restores_next_to_the_file_by_default() {
        assert_eq!(
            default_restore_dir(Path::new("/x/pin-2026.tar.gz")),
            Path::new("/x/pin-2026")
        );
        assert_eq!(default_restore_dir(Path::new("a.tgz")), Path::new("a"));
    }

    #[tokio::test]
    async fn a_snapshot_round_trips() {
        let tmp = tempfile::tempdir().unwrap();
        let catalog_dir = tmp.path().join("catalog");
        std::fs::create_dir_all(catalog_dir.join("osv")).unwrap();
        std::fs::write(catalog_dir.join("osv/npm.json.gz"), b"osv bytes").unwrap();
        std::fs::create_dir_all(catalog_dir.join("threat")).unwrap();
        std::fs::write(catalog_dir.join("threat/kev.json"), b"{}").unwrap();
        // Not part of a snapshot.
        std::fs::write(catalog_dir.join("stray.txt"), b"x").unwrap();
        let store = Store::open_catalog(&catalog_dir).await.unwrap();
        store
            .upsert_feed("pinned", "https://example.test/feed")
            .await
            .unwrap();

        let out = tmp.path().join("pin.tar.gz");
        let config = tmp.path().join("config.toml");
        let taken = write(&store, &catalog_dir, Some(&config), &out)
            .await
            .unwrap();
        assert_eq!(taken.format, FORMAT);
        assert!(!taken.ruleset.is_empty());
        assert_eq!(inspect(&out).unwrap(), taken);

        let into = default_restore_dir(&out);
        let restored = restore(&out, &into).unwrap();
        assert_eq!(restored, taken);
        assert_eq!(
            std::fs::read(into.join("osv/npm.json.gz")).unwrap(),
            b"osv bytes"
        );
        assert!(into.join("threat/kev.json").is_file());
        assert!(!into.join("stray.txt").exists());
        let back = Store::open_catalog(&into).await.unwrap();
        let feeds = back.list_feeds().await.unwrap();
        assert!(feeds.iter().any(|(n, _)| n == "pinned"), "{feeds:?}");

        // A second restore into the same place is refused.
        let err = restore(&out, &into).unwrap_err().to_string();
        assert!(err.contains("isn't empty"), "{err}");
    }

    #[test]
    fn links_and_escapes_are_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("evil.tar.gz");
        {
            let gz = flate2::write::GzEncoder::new(
                std::fs::File::create(&file).unwrap(),
                flate2::Compression::default(),
            );
            let mut tar = tar::Builder::new(gz);
            let manifest = serde_json::to_vec(&Snapshot {
                format: FORMAT,
                exfil: "0".into(),
                created: String::new(),
                ruleset: String::new(),
                datasets: Vec::new(),
            })
            .unwrap();
            append_bytes(&mut tar, MANIFEST, &manifest).unwrap();
            let mut link = tar::Header::new_gnu();
            link.set_entry_type(tar::EntryType::Symlink);
            link.set_size(0);
            link.set_cksum();
            tar.append_link(&mut link, "osv/npm.json.gz", "/etc/passwd")
                .unwrap();
            tar.into_inner().unwrap().finish().unwrap();
        }
        let err = restore(&file, &tmp.path().join("out"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("Symlink"), "{err}");
    }
}
