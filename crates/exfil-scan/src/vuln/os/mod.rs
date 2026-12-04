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
    /// `var/lib/rpm/Packages` (BerkeleyDB; not supported).
    RpmBdb,
    /// `Packages.db` (NDB; not supported).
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
        DbKind::RpmBdb => anyhow::bail!("unsupported rpm database (BerkeleyDB Packages)"),
        DbKind::RpmNdb => anyhow::bail!("unsupported rpm database (NDB Packages.db)"),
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

    #[test]
    fn berkeley_rpm_databases_are_reported_unsupported() {
        let err = parse(DbKind::RpmBdb, b"\0\0").unwrap_err();
        assert!(format!("{err:#}").contains("unsupported rpm database"));
    }
}
