//! The packages a lockfile or OS package database lists. Scans record them in
//! the store, the SBOM lists them, and the license checks look them up.

use std::collections::HashMap;
use std::path::Path;

use anyhow::Result;
use exfil_core::PackageRef;
use exfil_task::{Artifact, ArtifactKind, FileTask};

use crate::vuln::{lockfile, os};
use crate::{license, purl};

/// One package a file lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    /// The package.
    pub package: PackageRef,
    /// 1-based line, or 0 in a binary database.
    pub line: u32,
    /// The license the file records for it, when it records one.
    pub license: Option<String>,
}

/// What [`read`] finds in a file.
#[derive(Debug, Default)]
pub struct Listing {
    /// Packages at a known version.
    pub listed: Vec<Listed>,
    /// Requirements the file leaves to the registry that `versions` couldn't
    /// settle.
    pub unresolved: Vec<lockfile::Unresolved>,
}

/// Whether [`read`] understands the file at `path`.
pub fn applies(path: &str) -> bool {
    lockfile::detect(Path::new(path)).is_some() || os::db_kind(path).is_some()
}

/// The packages the file at `path` lists. `distro` is the purl namespace for
/// OS packages when the caller knows it, like `ubuntu`. Anything [`applies`]
/// rejects lists nothing.
pub fn read(
    path: &str,
    bytes: &[u8],
    distro: Option<&str>,
    versions: &crate::versions::Cache,
) -> Result<Listing> {
    if let Some(eco) = lockfile::detect(Path::new(path)) {
        let recorded: HashMap<(String, String), String> = license::read(path, bytes)
            .into_iter()
            .map(|l| ((l.name, l.version), l.license))
            .collect();
        let parsed = lockfile::parse_resolved(
            eco,
            Path::new(path),
            &String::from_utf8_lossy(bytes),
            versions,
        )?;
        return Ok(Listing {
            listed: parsed
                .packages
                .into_iter()
                .map(|p| Listed {
                    license: recorded.get(&(p.name.clone(), p.version.clone())).cloned(),
                    line: p.line,
                    package: purl::package(eco, &p.name, &p.version),
                })
                .collect(),
            unresolved: parsed.unparsed,
        });
    }
    let Some(kind) = os::db_kind(path) else {
        return Ok(Listing::default());
    };
    let ty = purl::db_type(kind);
    let ns = distro.unwrap_or(purl::default_distro(ty));
    let listed = os::parse(kind, bytes)?
        .into_iter()
        .map(|p| Listed {
            package: PackageRef {
                purl: purl::os_package(ty, ns, &p.name, &p.version),
                name: p.name,
                version: p.version,
            },
            line: p.line,
            license: p.license,
        })
        .collect();
    Ok(Listing {
        listed,
        unresolved: Vec::new(),
    })
}

/// Lists a file's packages, and the requirements it couldn't resolve, for
/// the store.
#[derive(Default)]
pub struct InventoryTask {
    versions: std::sync::Arc<crate::versions::Cache>,
}

impl InventoryTask {
    /// A task resolving requirements with `versions`.
    pub fn new(versions: std::sync::Arc<crate::versions::Cache>) -> Self {
        Self { versions }
    }
}

impl FileTask for InventoryTask {
    fn name(&self) -> &str {
        "inventory"
    }

    fn needs(&self) -> ArtifactKind {
        ArtifactKind::Bytes
    }

    fn provides(&self) -> ArtifactKind {
        ArtifactKind::Packages
    }

    fn applies(&self, path: &Path) -> bool {
        applies(&path.to_string_lossy())
    }

    /// rpmdb.sqlite is binary.
    fn binary_safe(&self) -> bool {
        true
    }

    /// A file that doesn't parse lists nothing here. The vulnerability
    /// scanner reports it, so it isn't reported twice.
    fn run(&self, path: &Path, input: &Artifact) -> Result<Artifact> {
        let Artifact::Bytes(bytes) = input else {
            anyhow::bail!("inventory: expected Bytes input");
        };
        let path = path.to_string_lossy();
        let found = read(&path, bytes, None, &self.versions).unwrap_or_default();
        let ecosystem = lockfile::detect(Path::new(path.as_ref()))
            .map(|e| e.osv_name().to_string())
            .unwrap_or_default();
        Ok(Artifact::Packages(exfil_core::Inventory {
            packages: found.listed.into_iter().map(|l| l.package).collect(),
            unresolved: found
                .unresolved
                .into_iter()
                .map(|u| exfil_core::Requirement {
                    ecosystem: ecosystem.clone(),
                    name: u.name,
                    spec: u.spec,
                })
                .collect(),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_lockfile_lists_its_packages_with_purls_and_recorded_licenses() {
        let lock = br#"{"name":"x","lockfileVersion":3,"packages":{
            "":{"name":"x"},
            "node_modules/lodash":{"version":"4.17.15","license":"MIT"}}}"#;
        let got = read("app/package-lock.json", lock, None, &Default::default())
            .unwrap()
            .listed;
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].package.purl, "pkg:npm/lodash@4.17.15");
        assert_eq!(got[0].license.as_deref(), Some("MIT"));
    }

    #[test]
    fn a_cargo_lock_lists_packages_without_licenses() {
        let lock = b"version = 3\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.200\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n";
        let got = read("Cargo.lock", lock, None, &Default::default())
            .unwrap()
            .listed;
        assert_eq!(got[0].package.purl, "pkg:cargo/serde@1.0.200");
        assert_eq!(got[0].license, None);
    }

    #[test]
    fn other_files_list_nothing() {
        assert!(
            read("src/main.rs", b"fn main() {}", None, &Default::default())
                .unwrap()
                .listed
                .is_empty()
        );
        assert!(!applies("README.md"));
    }
}
