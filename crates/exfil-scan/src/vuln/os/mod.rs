//! Operating-system packages: which distribution an image is, and what its
//! package manager says is installed.
//!
//! Distro advisories are published per release (`Debian:12`, `Alpine:v3.20`),
//! so a package list is meaningless without the release it came from:
//! [`release::detect`] reads `/etc/os-release`, and [`parse`] reads the
//! package database itself. Matching lives in the vuln scanner.

use anyhow::Result;

use super::Ecosystem;

pub mod apk;
pub mod dpkg;
pub mod release;
pub mod rpm;

/// The distribution release an image is built on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsRelease {
    /// The OSV ecosystem its advisories are published under.
    pub eco: Ecosystem,
    /// The release qualifier OSV uses (`12`, `22.04:LTS`, `v3.20`, `9`).
    pub release: String,
    /// Human name, from `PRETTY_NAME` when present.
    pub pretty: String,
}

/// One installed OS package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsPackage {
    /// Binary package name (what the user upgrades).
    pub name: String,
    /// Installed version (rpm: `[epoch:]version-release`).
    pub version: String,
    /// Source package name (Debian/Ubuntu/Alpine advisories are keyed by it).
    pub source: String,
    /// Source package version.
    pub source_version: String,
    /// 1-based line in the database where the entry starts (0: binary db).
    pub line: u32,
    /// The license the database records, when it records one (apk, rpm).
    pub license: Option<String>,
}

/// Which package database a file is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DbKind {
    /// `var/lib/dpkg/status`.
    Dpkg,
    /// `var/lib/dpkg/status.d/<pkg>` (distroless).
    DpkgStatusD,
    /// `lib/apk/db/installed`.
    Apk,
    /// `var/lib/rpm/rpmdb.sqlite`.
    RpmSqlite,
    /// `var/lib/rpm/Packages` (BerkeleyDB).
    RpmBdb,
    /// `Packages.db` (NDB).
    RpmNdb,
}

/// The package database `path` is, judged by its path inside the image.
pub fn db_kind(path: &str) -> Option<DbKind> {
    let p = path
        .rsplit('!')
        .next()
        .unwrap_or(path)
        .trim_start_matches('/');
    if p == "var/lib/dpkg/status" {
        return Some(DbKind::Dpkg);
    }
    if let Some(rest) = p.strip_prefix("var/lib/dpkg/status.d/") {
        return (!rest.is_empty() && !rest.contains('/') && !rest.ends_with(".md5sums"))
            .then_some(DbKind::DpkgStatusD);
    }
    match p {
        "lib/apk/db/installed" => Some(DbKind::Apk),
        "var/lib/rpm/rpmdb.sqlite" | "usr/lib/sysimage/rpm/rpmdb.sqlite" => Some(DbKind::RpmSqlite),
        "var/lib/rpm/Packages" => Some(DbKind::RpmBdb),
        "var/lib/rpm/Packages.db" | "usr/lib/sysimage/rpm/Packages.db" => Some(DbKind::RpmNdb),
        _ => None,
    }
}

/// The packages in a database of kind `kind`.
pub fn parse(kind: DbKind, content: &[u8]) -> Result<Vec<OsPackage>> {
    match kind {
        DbKind::Dpkg | DbKind::DpkgStatusD => Ok(dpkg::parse(&String::from_utf8_lossy(content))),
        DbKind::Apk => Ok(apk::parse(&String::from_utf8_lossy(content))),
        DbKind::RpmSqlite => rpm::parse_sqlite(content),
        DbKind::RpmBdb => rpm::parse_bdb(content),
        DbKind::RpmNdb => rpm::parse_ndb(content),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn database_paths_are_recognised_inside_images() {
        assert_eq!(
            db_kind("img@sha256:1!/var/lib/dpkg/status"),
            Some(DbKind::Dpkg)
        );
        assert_eq!(
            db_kind("img@sha256:1!/var/lib/dpkg/status.d/libssl3"),
            Some(DbKind::DpkgStatusD)
        );
        assert_eq!(
            db_kind("img@sha256:1!/var/lib/dpkg/status.d/libssl3.md5sums"),
            None
        );
        assert_eq!(db_kind("/lib/apk/db/installed"), Some(DbKind::Apk));
        assert_eq!(
            db_kind("x!/var/lib/rpm/rpmdb.sqlite"),
            Some(DbKind::RpmSqlite)
        );
        assert_eq!(db_kind("x!/var/lib/rpm/Packages"), Some(DbKind::RpmBdb));
        assert_eq!(db_kind("x!/etc/passwd"), None);
    }

    /// Package databases copied out of real images (Dec 2026): debian:12,
    /// alpine:3.20, and ubi9/ubi-micro (its rpmdb.sqlite cut to the 15
    /// smallest real headers, to keep the fixture small; two are gpg-pubkey).
    fn fixture(name: &str) -> Vec<u8> {
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/os")
            .join(name);
        std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
    }

    fn find<'a>(pkgs: &'a [OsPackage], name: &str) -> &'a OsPackage {
        pkgs.iter().find(|p| p.name == name).unwrap_or_else(|| {
            let names: Vec<&str> = pkgs.iter().map(|p| p.name.as_str()).collect();
            panic!("no {name} in {names:?}")
        })
    }

    #[test]
    fn a_real_debian_12_status_file_parses() {
        let pkgs = parse(DbKind::Dpkg, &fixture("debian12-status")).unwrap();
        assert_eq!(pkgs.len(), 88);
        let libc = find(&pkgs, "libc6");
        assert_eq!(libc.version, "2.36-9+deb12u14");
        assert_eq!(libc.source, "glibc");
        assert_eq!(libc.source_version, "2.36-9+deb12u14");
    }

    #[test]
    fn a_real_alpine_3_20_installed_file_parses() {
        let pkgs = parse(DbKind::Apk, &fixture("alpine320-installed")).unwrap();
        assert_eq!(pkgs.len(), 14);
        let musl = find(&pkgs, "musl");
        assert_eq!(musl.version, "1.2.5-r3");
        assert_eq!(musl.source, "musl");
    }

    #[test]
    fn a_real_ubi9_rpm_sqlite_database_parses() {
        let pkgs = parse(DbKind::RpmSqlite, &fixture("ubi9-micro-rpmdb.sqlite")).unwrap();
        // 15 headers, less the two gpg-pubkey entries (keys, not software).
        assert_eq!(pkgs.len(), 13, "{pkgs:?}");
        let glibc = find(&pkgs, "glibc-minimal-langpack");
        assert_eq!(glibc.version, "2.34-290.el9_9");
        assert_eq!(glibc.source, "glibc");
        assert!(pkgs.iter().all(|p| p.version.contains(".el9")), "{pkgs:?}");
        assert!(
            pkgs.iter()
                .all(|p| !p.source.is_empty() && !p.source.ends_with(".rpm")),
            "{pkgs:?}"
        );
    }

    #[test]
    fn rpm_databases_that_are_not_what_they_say_are_errors() {
        let err = parse(DbKind::RpmBdb, b"\0\0").unwrap_err();
        assert!(format!("{err:#}").contains("BerkeleyDB"), "{err:#}");
        let err = parse(DbKind::RpmNdb, b"\0\0").unwrap_err();
        assert!(format!("{err:#}").contains("NDB"), "{err:#}");
    }
}
