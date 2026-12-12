//! Rust: `Cargo.lock`.

use anyhow::{Context, Result};

use super::{Lines, Parsed};
use crate::vuln::Ecosystem;

/// The `source` values Cargo writes for crates.io: the git index and the
/// sparse one.
const CRATES_IO: [&str; 2] = [
    "registry+https://github.com/rust-lang/crates.io-index",
    "sparse+https://index.crates.io/",
];

/// `Cargo.lock`: crates.io `[[package]]` entries. Workspace members (no
/// `source`), git/path sources and other registries are not crates.io
/// versions; a private crate can share a public crate's name.
pub(super) fn cargo_lock(content: &str) -> Result<Parsed> {
    let doc: toml::Value = toml::from_str(content).context("Cargo.lock is not valid TOML")?;
    let mut out = Parsed::default();
    let lines = Lines::new(content);
    let mut cursor = 0;
    for pkg in doc
        .get("package")
        .and_then(|p| p.as_array())
        .into_iter()
        .flatten()
    {
        let name = pkg.get("name").and_then(|v| v.as_str()).unwrap_or("");
        let version = pkg.get("version").and_then(|v| v.as_str()).unwrap_or("");
        cursor = lines.after(&format!("name = \"{name}\""), cursor);
        let source = pkg.get("source").and_then(|v| v.as_str()).unwrap_or("");
        if CRATES_IO.contains(&source) {
            out.push(Ecosystem::CratesIo, name, version, cursor);
        } else {
            out.skipped += 1;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::super::testutil::entries;
    use super::*;

    #[test]
    fn registry_packages_only() {
        let lock = "version = 3\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"smallvec\"\nversion = \"1.6.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n[[package]]\nname = \"forked\"\nversion = \"0.2.0\"\nsource = \"git+https://github.com/x/forked#abc\"\n";
        let p = cargo_lock(lock).unwrap();
        assert_eq!(entries(&p), vec!["smallvec@1.6.0:8"]);
        assert_eq!(p.skipped, 2);
    }

    #[test]
    fn crates_from_other_registries_are_not_matched_as_crates_io() {
        let lock = "[[package]]\nname = \"serde\"\nversion = \"1.0.0\"\nsource = \"sparse+https://index.crates.io/\"\n\n[[package]]\nname = \"smallvec\"\nversion = \"1.6.0\"\nsource = \"sparse+https://cargo.example.com/index/\"\n\n[[package]]\nname = \"time\"\nversion = \"0.1.0\"\nsource = \"registry+https://git.example.com/index\"\n";
        let p = cargo_lock(lock).unwrap();
        assert_eq!(entries(&p), vec!["serde@1.0.0:2"]);
        assert_eq!(p.skipped, 2);
    }

    #[test]
    fn same_crate_at_two_versions() {
        let lock = "[[package]]\nname = \"rand\"\nversion = \"0.7.3\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n[[package]]\nname = \"rand\"\nversion = \"0.8.5\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n";
        let p = cargo_lock(lock).unwrap();
        assert_eq!(entries(&p), vec!["rand@0.7.3:2", "rand@0.8.5:7"]);
    }
}
