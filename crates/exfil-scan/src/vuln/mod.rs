//! Known-vulnerability matching for pinned dependencies (software composition
//! analysis), against a local index built from the OSV.dev database.
//!
//! The index is downloaded by `exfil dataset update osv://<Ecosystem>` and
//! written under the catalog directory; a scan only ever reads it, so matching
//! never touches the network. This module owns the index's data model and its
//! on-disk format, so that the writer (`exfil-source::osv`) and the reader
//! (the scanner here) cannot drift apart.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use exfil_core::Severity;
use serde::{Deserialize, Serialize};

pub mod lockfile;
pub mod open;
pub mod os;
pub mod range;
pub mod scanner;
pub mod threat;
pub mod version;

/// A package ecosystem exfil can match, named as OSV names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Ecosystem {
    /// npm (package-lock, yarn, pnpm).
    Npm,
    /// Python Package Index.
    PyPI,
    /// Rust crates.
    CratesIo,
    /// Go modules.
    Go,
    /// Ruby gems.
    RubyGems,
    /// PHP Composer packages.
    Packagist,
    /// .NET packages (NuGet gallery).
    NuGet,
    /// Java packages (Maven Central and compatible repositories), named by
    /// `groupId:artifactId`.
    Maven,
    /// Dart and Flutter packages (pub.dev).
    Pub,
    /// Erlang and Elixir packages (hex.pm).
    Hex,
    /// Debian packages (advisories keyed by source package).
    Debian,
    /// Ubuntu packages (advisories keyed by source package).
    Ubuntu,
    /// Alpine packages (advisories keyed by origin package).
    Alpine,
    /// Rocky Linux rpms.
    RockyLinux,
    /// AlmaLinux rpms.
    AlmaLinux,
    /// Red Hat Enterprise Linux rpms.
    RedHat,
}

impl Ecosystem {
    /// Every supported ecosystem, in a stable order.
    pub const ALL: [Ecosystem; 16] = [
        Ecosystem::Npm,
        Ecosystem::PyPI,
        Ecosystem::CratesIo,
        Ecosystem::Go,
        Ecosystem::RubyGems,
        Ecosystem::Packagist,
        Ecosystem::NuGet,
        Ecosystem::Maven,
        Ecosystem::Pub,
        Ecosystem::Hex,
        Ecosystem::Debian,
        Ecosystem::Ubuntu,
        Ecosystem::Alpine,
        Ecosystem::RockyLinux,
        Ecosystem::AlmaLinux,
        Ecosystem::RedHat,
    ];

    /// What `osv://all` downloads: everything except Ubuntu, whose ~920 MB
    /// export is its own opt-in (`osv://ubuntu`).
    pub const DEFAULT_UPDATE: [Ecosystem; 15] = [
        Ecosystem::Npm,
        Ecosystem::PyPI,
        Ecosystem::CratesIo,
        Ecosystem::Go,
        Ecosystem::RubyGems,
        Ecosystem::Packagist,
        Ecosystem::NuGet,
        Ecosystem::Maven,
        Ecosystem::Pub,
        Ecosystem::Hex,
        Ecosystem::Debian,
        Ecosystem::Alpine,
        Ecosystem::RockyLinux,
        Ecosystem::AlmaLinux,
        Ecosystem::RedHat,
    ];

    /// Whether this is an operating-system package ecosystem, whose
    /// advisories are qualified by distribution release.
    pub fn is_os(self) -> bool {
        matches!(
            self,
            Ecosystem::Debian
                | Ecosystem::Ubuntu
                | Ecosystem::Alpine
                | Ecosystem::RockyLinux
                | Ecosystem::AlmaLinux
                | Ecosystem::RedHat
        )
    }

    /// Parse the name a user types after `osv://`: the OSV spelling or the
    /// file stem, case-insensitively.
    pub fn from_ref(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|e| {
            e.osv_name().eq_ignore_ascii_case(name) || e.file_stem().eq_ignore_ascii_case(name)
        })
    }

    /// The `exfil dataset update` reference that downloads this ecosystem.
    pub fn update_ref(self) -> String {
        if self.is_os() {
            format!("osv://{}", self.file_stem())
        } else {
            format!("osv://{}", self.osv_name())
        }
    }

    /// The ecosystem's name in OSV data and download URLs.
    pub fn osv_name(self) -> &'static str {
        match self {
            Ecosystem::Npm => "npm",
            Ecosystem::PyPI => "PyPI",
            Ecosystem::CratesIo => "crates.io",
            Ecosystem::Go => "Go",
            Ecosystem::RubyGems => "RubyGems",
            Ecosystem::Packagist => "Packagist",
            Ecosystem::NuGet => "NuGet",
            Ecosystem::Maven => "Maven",
            Ecosystem::Pub => "Pub",
            Ecosystem::Hex => "Hex",
            Ecosystem::Debian => "Debian",
            Ecosystem::Ubuntu => "Ubuntu",
            Ecosystem::Alpine => "Alpine",
            Ecosystem::RockyLinux => "Rocky Linux",
            Ecosystem::AlmaLinux => "AlmaLinux",
            Ecosystem::RedHat => "Red Hat",
        }
    }

    /// Parse an OSV ecosystem name (exact, as OSV spells it).
    pub fn from_osv_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|e| e.osv_name() == name)
    }

    /// A filesystem-safe stem for this ecosystem's index files.
    pub fn file_stem(self) -> &'static str {
        match self {
            Ecosystem::Npm => "npm",
            Ecosystem::PyPI => "pypi",
            Ecosystem::CratesIo => "crates-io",
            Ecosystem::Go => "go",
            Ecosystem::RubyGems => "rubygems",
            Ecosystem::Packagist => "packagist",
            Ecosystem::NuGet => "nuget",
            Ecosystem::Maven => "maven",
            Ecosystem::Pub => "pub",
            Ecosystem::Hex => "hex",
            Ecosystem::Debian => "debian",
            Ecosystem::Ubuntu => "ubuntu",
            Ecosystem::Alpine => "alpine",
            Ecosystem::RockyLinux => "rocky-linux",
            Ecosystem::AlmaLinux => "almalinux",
            Ecosystem::RedHat => "red-hat",
        }
    }

    /// Normalize a package name the way this ecosystem compares names, so a
    /// lockfile's spelling and an advisory's spelling meet in the index.
    ///
    /// PyPI folds case and treats runs of `-`, `_` and `.` as one `-`
    /// (PEP 503). Packagist and NuGet names are case-insensitive. Others
    /// compare exactly.
    pub fn normalize(self, name: &str) -> String {
        match self {
            Ecosystem::PyPI => {
                let mut out = String::with_capacity(name.len());
                let mut sep = false;
                for c in name.chars() {
                    if matches!(c, '-' | '_' | '.') {
                        sep = true;
                    } else {
                        if sep && !out.is_empty() {
                            out.push('-');
                        }
                        sep = false;
                        out.extend(c.to_lowercase());
                    }
                }
                out
            }
            // NuGet package IDs are compared case-insensitively.
            Ecosystem::Packagist | Ecosystem::NuGet => name.to_ascii_lowercase(),
            _ => name.to_string(),
        }
    }
}

/// The index key for an OS-ecosystem package: advisories are per
/// distribution release, so `Debian:11` and `Debian:12` never cross.
pub fn os_key(release: &str, name: &str) -> String {
    format!("{release}|{name}")
}

/// One dependency resolved from a lockfile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Package {
    /// The package name as the lockfile spells it.
    pub name: String,
    /// The exact resolved version.
    pub version: String,
    /// 1-based line where the entry is declared.
    pub line: u32,
}

/// Kind of an OSV version range. `GIT` ranges are dropped at index time:
/// they name commits, which a lockfile version cannot be compared against.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RangeKind {
    /// SemVer 2.0 ordering.
    Semver,
    /// The ecosystem's own version ordering.
    Ecosystem,
}

/// One OSV range event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Event {
    /// Versions from here on are affected (`"0"` means from the start).
    Introduced(String),
    /// This version and later are fixed (exclusive end).
    Fixed(String),
    /// This version is the last affected one (inclusive end).
    LastAffected(String),
    /// Exclusive upper limit on the range.
    Limit(String),
}

/// An OSV version range.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Range {
    /// How the range's versions are ordered.
    pub kind: RangeKind,
    /// The range's events, as published.
    pub events: Vec<Event>,
}

/// The parts of one OSV advisory, for one affected package, that matching
/// and reporting need.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Advisory {
    /// OSV id: `GHSA-…`, `PYSEC-…`, `RUSTSEC-…`, `GO-…`, `MAL-…`.
    pub id: String,
    /// Other ids for the same issue, e.g. `CVE-2020-8203`.
    #[serde(default)]
    pub aliases: Vec<String>,
    /// One-line summary.
    #[serde(default)]
    pub summary: String,
    /// Severity from the advisory's own label, when it has one.
    #[serde(default)]
    pub severity: Option<Severity>,
    /// A CVSS vector, when the advisory carries one.
    #[serde(default)]
    pub cvss: Option<String>,
    /// CWE ids, e.g. `CWE-1321`.
    #[serde(default)]
    pub cwe: Vec<String>,
    /// Affected version ranges.
    #[serde(default)]
    pub ranges: Vec<Range>,
    /// Explicitly enumerated affected versions.
    #[serde(default)]
    pub versions: Vec<String>,
}

/// Every advisory for one ecosystem, keyed by normalized package name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Index {
    /// The ecosystem the index covers.
    pub ecosystem: Ecosystem,
    /// Advisories per normalized package name.
    pub by_package: HashMap<String, Vec<Advisory>>,
}

/// When and what was downloaded, kept beside the index.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexMeta {
    /// The OSV ecosystem name.
    pub ecosystem: String,
    /// Download time, seconds since the Unix epoch.
    pub downloaded_unix: u64,
    /// Number of advisories indexed.
    pub advisories: usize,
}

/// Where Red Hat's open CVEs live under the catalog: an index in the same
/// format as OSV's, beside it.
pub fn vex_dir(catalog: &Path) -> PathBuf {
    catalog.join("vex")
}

/// Where an ecosystem's index lives under `dir`.
pub fn index_path(dir: &Path, eco: Ecosystem) -> PathBuf {
    dir.join(format!("{}.json.gz", eco.file_stem()))
}

/// Where an ecosystem's index metadata lives under `dir`.
pub fn meta_path(dir: &Path, eco: Ecosystem) -> PathBuf {
    dir.join(format!("{}.meta.json", eco.file_stem()))
}

/// Write `index` and `meta` under `dir`, each via a temp file and a rename,
/// so a failed update never leaves a half-written index a scan would trust.
/// The index is written before its metadata: metadata present means the index
/// beside it is complete.
pub fn write_index(dir: &Path, index: &Index, meta: &IndexMeta) -> Result<()> {
    use std::io::Write;
    std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;

    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    serde_json::to_writer(&mut gz, index).context("encode vulnerability index")?;
    gz.flush()?;
    write_atomic(&index_path(dir, index.ecosystem), &gz.finish()?)?;

    let meta_json = serde_json::to_vec_pretty(meta).context("encode index metadata")?;
    write_atomic(&meta_path(dir, index.ecosystem), &meta_json)
}

/// Write `bytes` to a sibling temp file, then rename it over `path`.
pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes).with_context(|| format!("write {}", tmp.display()))?;
    std::fs::rename(&tmp, path).with_context(|| format!("replace {}", path.display()))
}

/// Read an ecosystem's index. `Ok(None)` when none was ever downloaded; an
/// error when one exists but cannot be read, which a scan must report rather
/// than treat as "no vulnerabilities".
pub fn read_index(dir: &Path, eco: Ecosystem) -> Result<Option<(Index, IndexMeta)>> {
    let ipath = index_path(dir, eco);
    let mpath = meta_path(dir, eco);
    if !ipath.exists() && !mpath.exists() {
        return Ok(None);
    }
    let meta_bytes = std::fs::read(&mpath).with_context(|| format!("read {}", mpath.display()))?;
    let meta: IndexMeta = serde_json::from_slice(&meta_bytes)
        .with_context(|| format!("parse {}", mpath.display()))?;
    let file = std::fs::File::open(&ipath).with_context(|| format!("open {}", ipath.display()))?;
    let reader = std::io::BufReader::new(flate2::read::GzDecoder::new(file));
    let index: Index =
        serde_json::from_reader(reader).with_context(|| format!("parse {}", ipath.display()))?;
    if index.ecosystem != eco {
        anyhow::bail!(
            "{} holds {} data, not {}",
            ipath.display(),
            index.ecosystem.osv_name(),
            eco.osv_name()
        );
    }
    Ok(Some((index, meta)))
}

/// Read only an ecosystem's metadata, when present and readable.
pub fn read_meta(dir: &Path, eco: Ecosystem) -> Option<IndexMeta> {
    let bytes = std::fs::read(meta_path(dir, eco)).ok()?;
    serde_json::from_slice(&bytes).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> (Index, IndexMeta) {
        let adv = Advisory {
            id: "GHSA-p6mc-m468-83gw".into(),
            aliases: vec!["CVE-2020-8203".into()],
            summary: "Prototype Pollution in lodash".into(),
            severity: Some(Severity::High),
            cvss: None,
            cwe: vec!["CWE-1321".into()],
            ranges: vec![Range {
                kind: RangeKind::Semver,
                events: vec![
                    Event::Introduced("0".into()),
                    Event::Fixed("4.17.19".into()),
                ],
            }],
            versions: vec![],
        };
        let index = Index {
            ecosystem: Ecosystem::Npm,
            by_package: HashMap::from([("lodash".to_string(), vec![adv])]),
        };
        let meta = IndexMeta {
            ecosystem: "npm".into(),
            downloaded_unix: 1_700_000_000,
            advisories: 1,
        };
        (index, meta)
    }

    #[test]
    fn index_round_trips() {
        let dir = tempfile::tempdir().unwrap();
        let (index, meta) = sample();
        write_index(dir.path(), &index, &meta).unwrap();
        let (got, got_meta) = read_index(dir.path(), Ecosystem::Npm).unwrap().unwrap();
        assert_eq!(got, index);
        assert_eq!(got_meta, meta);
        assert_eq!(read_meta(dir.path(), Ecosystem::Npm), Some(meta));
    }

    #[test]
    fn write_creates_the_directory() {
        let dir = tempfile::tempdir().unwrap();
        let nested = dir.path().join("osv");
        let (index, meta) = sample();
        write_index(&nested, &index, &meta).unwrap();
        assert!(index_path(&nested, Ecosystem::Npm).is_file());
    }

    #[test]
    fn absent_index_is_none() {
        let dir = tempfile::tempdir().unwrap();
        assert!(read_index(dir.path(), Ecosystem::Npm).unwrap().is_none());
    }

    #[test]
    fn corrupt_index_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let (index, meta) = sample();
        write_index(dir.path(), &index, &meta).unwrap();
        std::fs::write(index_path(dir.path(), Ecosystem::Npm), b"not gzip").unwrap();
        assert!(read_index(dir.path(), Ecosystem::Npm).is_err());
    }

    #[test]
    fn pypi_names_normalize() {
        assert_eq!(
            Ecosystem::PyPI.normalize("Django_Rest.Framework"),
            "django-rest-framework"
        );
        assert_eq!(
            Ecosystem::PyPI.normalize("zope..interface"),
            "zope-interface"
        );
        assert_eq!(Ecosystem::Npm.normalize("@scope/Pkg"), "@scope/Pkg");
        assert_eq!(
            Ecosystem::Packagist.normalize("Symfony/HTTP-Kernel"),
            "symfony/http-kernel"
        );
    }

    #[test]
    fn ecosystem_names_round_trip() {
        for e in Ecosystem::ALL {
            assert_eq!(Ecosystem::from_osv_name(e.osv_name()), Some(e));
        }
        assert_eq!(
            Ecosystem::from_osv_name("crates.io"),
            Some(Ecosystem::CratesIo)
        );
        assert_eq!(Ecosystem::from_osv_name("pypi"), None);
    }

    #[test]
    fn os_ecosystems_round_trip_and_default_update_skips_ubuntu() {
        for e in Ecosystem::ALL {
            assert_eq!(Ecosystem::from_osv_name(e.osv_name()), Some(e));
            assert_eq!(Ecosystem::from_ref(e.file_stem()), Some(e));
        }
        assert_eq!(
            Ecosystem::from_ref("Rocky Linux"),
            Some(Ecosystem::RockyLinux)
        );
        assert!(!Ecosystem::DEFAULT_UPDATE.contains(&Ecosystem::Ubuntu));
        assert_eq!(Ecosystem::Ubuntu.update_ref(), "osv://ubuntu");
        assert_eq!(Ecosystem::Npm.update_ref(), "osv://npm");
        assert!(Ecosystem::Alpine.is_os() && !Ecosystem::Go.is_os());
    }
}
