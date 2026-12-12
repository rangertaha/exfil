//! Container images: pull from a registry, lay the layers over each other,
//! and present the result to the engine as a [`RemoteFs`](exfil_engine::RemoteFs).
//!
//! - [`layers`] turns decompressed layer tars into the image's final
//!   filesystem, honouring overlay whiteouts, and remembers the files later
//!   layers deleted (still in the image, still extractable).

//! - [`registry`] pulls one platform's layers into a verified local cache.
//! - [`archive`] reads an image saved to disk (`docker save`, OCI layout).
//! - [`fs`] lists and reads the result for a scan.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

pub mod archive;
pub mod auth;
pub mod fs;
pub mod layers;
pub mod reference;
pub mod registry;
#[cfg(any(test, feature = "testreg"))]
pub mod testreg;

/// Default `[plugins.image] max-size`: the most an image's layers may take
/// once downloaded (10 GiB).
pub const DEFAULT_MAX_BYTES: u64 = 10 << 30;

/// Where pulled layers are cached: `<catalog>/images/`.
pub fn cache_root() -> Result<PathBuf> {
    Ok(exfil_config::catalog_dir()?.join("images"))
}

/// `[plugins.image] max-size` from `config`, or the default.
pub fn max_bytes(config: Option<&Path>) -> Result<u64> {
    let raw = exfil_config::load(config)
        .ok()
        .and_then(|c| c.plugin_field("image", "max-size"));
    match raw {
        None => Ok(DEFAULT_MAX_BYTES),
        Some(raw) => parse_size(&raw).with_context(|| {
            format!("[plugins.image] max-size = {raw:?} is not a size like \"10GiB\"")
        }),
    }
}

/// A byte count: a bare number, or a number with a `K`/`M`/`G`/`T` unit
/// (`KiB`/`KB`/`K` are all 1024-based).
pub fn parse_size(raw: &str) -> Option<u64> {
    let s = raw.trim();
    let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let (num, unit) = s.split_at(split);
    let n: u64 = num.parse().ok()?;
    let unit = unit.trim().to_ascii_lowercase();
    let unit = unit.trim_end_matches('b').trim_end_matches('i');
    let shift = match unit {
        "" => 0,
        "k" => 10,
        "m" => 20,
        "g" => 30,
        "t" => 40,
        _ => return None,
    };
    n.checked_mul(1u64 << shift)
}

/// Delete the layer cache, returning the bytes freed.
pub fn prune_cache() -> Result<u64> {
    let root = cache_root()?;
    let freed = dir_size(&root);
    if root.exists() {
        std::fs::remove_dir_all(&root).with_context(|| format!("remove {}", root.display()))?;
    }
    Ok(freed)
}

fn dir_size(p: &Path) -> u64 {
    let Ok(rd) = std::fs::read_dir(p) else {
        return 0;
    };
    rd.flatten()
        .map(|e| match e.file_type() {
            Ok(t) if t.is_dir() => dir_size(&e.path()),
            Ok(_) => e.metadata().map(|m| m.len()).unwrap_or(0),
            Err(_) => 0,
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use super::parse_size;

    #[test]
    fn sizes_parse_with_binary_units() {
        assert_eq!(parse_size("1024"), Some(1024));
        assert_eq!(parse_size("10GiB"), Some(10 << 30));
        assert_eq!(parse_size("512 MB"), Some(512 << 20));
        assert_eq!(parse_size("2k"), Some(2048));
        assert_eq!(parse_size("ten"), None);
        assert_eq!(parse_size("5PB"), None);
    }
}
