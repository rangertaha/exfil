//! Package URLs, so SBOMs and findings name a package the same way.
//! Spec: <https://github.com/package-url/purl-spec>.

use exfil_core::PackageRef;

use crate::vuln::os::DbKind;
use crate::vuln::Ecosystem;

/// A package in `eco` as a finding names it.
pub fn package(eco: Ecosystem, name: &str, version: &str) -> PackageRef {
    PackageRef {
        name: name.to_string(),
        version: version.to_string(),
        purl: library(eco, name, version),
    }
}

/// A registry package's purl, version included.
pub fn library(eco: Ecosystem, name: &str, version: &str) -> String {
    let base = match eco {
        Ecosystem::Npm => format!("pkg:npm/{}", npm_name(name)),
        // PyPI names compare case- and separator-insensitively; purl wants
        // them lowercase with dashes.
        Ecosystem::PyPI => format!(
            "pkg:pypi/{}",
            encode(&name.to_lowercase().replace('_', "-"))
        ),
        Ecosystem::CratesIo => format!("pkg:cargo/{}", encode(name)),
        Ecosystem::Go => format!("pkg:golang/{}", segments(name)),
        Ecosystem::RubyGems => format!("pkg:gem/{}", encode(name)),
        Ecosystem::Packagist => format!("pkg:composer/{}", segments(&name.to_lowercase())),
        Ecosystem::NuGet => format!("pkg:nuget/{}", encode(name)),
        Ecosystem::Pub => format!("pkg:pub/{}", encode(name)),
        Ecosystem::Hex => format!("pkg:hex/{}", encode(name)),
        Ecosystem::Maven => match name.split_once(':') {
            Some((g, a)) => format!("pkg:maven/{}/{}", encode(g), encode(a)),
            None => format!("pkg:maven/{}", encode(name)),
        },
        _ => match os_type(eco) {
            Some(ty) => return os_package(ty, distro(eco).unwrap_or(ty), name, version),
            None => format!("pkg:generic/{}", encode(name)),
        },
    };
    format!("{base}{}", at(version))
}

/// `@version`, or nothing when the version isn't known.
fn at(version: &str) -> String {
    if version.is_empty() {
        String::new()
    } else {
        format!("@{}", pct_version(version))
    }
}

/// The purl type for a package database.
pub fn db_type(kind: DbKind) -> &'static str {
    match kind {
        DbKind::Dpkg | DbKind::DpkgStatusD => "deb",
        DbKind::Apk => "apk",
        DbKind::RpmSqlite | DbKind::RpmBdb | DbKind::RpmNdb => "rpm",
    }
}

/// The namespace a type uses when the distribution isn't known.
pub fn default_distro(ty: &str) -> &'static str {
    match ty {
        "deb" => "debian",
        "apk" => "alpine",
        _ => "redhat",
    }
}

/// A distribution's purl namespace.
pub fn distro(eco: Ecosystem) -> Option<&'static str> {
    Some(match eco {
        Ecosystem::Debian => "debian",
        Ecosystem::Ubuntu => "ubuntu",
        Ecosystem::Alpine => "alpine",
        Ecosystem::RockyLinux => "rocky",
        Ecosystem::AlmaLinux => "almalinux",
        Ecosystem::RedHat => "redhat",
        _ => return None,
    })
}

fn os_type(eco: Ecosystem) -> Option<&'static str> {
    Some(match eco {
        Ecosystem::Debian | Ecosystem::Ubuntu => "deb",
        Ecosystem::Alpine => "apk",
        Ecosystem::RockyLinux | Ecosystem::AlmaLinux | Ecosystem::RedHat => "rpm",
        _ => return None,
    })
}

/// An installed OS package's purl: `ty` is `deb`, `apk` or `rpm`, and
/// `distro` the namespace, like `debian`.
pub fn os_package(ty: &str, distro: &str, name: &str, version: &str) -> String {
    // The purl spec puts an RPM epoch in an `epoch` qualifier, not the
    // version (`pkg:rpm/fedora/curl@7.50.3-1.fc25?epoch=1`).
    match version.split_once(':') {
        Some((epoch, rest)) if ty == "rpm" && epoch.bytes().all(|b| b.is_ascii_digit()) => {
            format!(
                "pkg:rpm/{distro}/{}@{}?epoch={epoch}",
                encode(name),
                pct_version(rest)
            )
        }
        _ => format!("pkg:{ty}/{distro}/{}{}", encode(name), at(version)),
    }
}

/// `@scope/name` keeps its scope as the namespace, with the `@` encoded.
fn npm_name(name: &str) -> String {
    match name.strip_prefix('@').and_then(|n| n.split_once('/')) {
        Some((scope, rest)) => format!("%40{}/{}", encode(scope), encode(rest)),
        None => encode(name),
    }
}

/// Encode each `/`-separated segment on its own.
fn segments(name: &str) -> String {
    name.split('/').map(encode).collect::<Vec<_>>().join("/")
}

/// [`encode`] for a purl version, where the spec leaves `:` as it is (a dpkg
/// epoch, `1:7.88.1-10`).
fn pct_version(s: &str) -> String {
    encode(s).replace("%3A", ":")
}

/// Percent-encode everything but the characters purl leaves alone.
pub fn encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn os_packages_from_an_ecosystem_match_the_database_form() {
        assert_eq!(
            library(Ecosystem::Debian, "curl", "1:7.88.1-10+deb12u5"),
            os_package("deb", "debian", "curl", "1:7.88.1-10+deb12u5")
        );
        assert_eq!(
            library(Ecosystem::RockyLinux, "openssl", "1:3.0.7-27.el9"),
            "pkg:rpm/rocky/openssl@3.0.7-27.el9?epoch=1"
        );
        assert_eq!(
            library(Ecosystem::Alpine, "musl", "1.2.4-r2"),
            "pkg:apk/alpine/musl@1.2.4-r2"
        );
    }

    #[test]
    fn versions_keep_epoch_colons() {
        assert_eq!(
            os_package("deb", "debian", "curl", "1:7.88.1-10+deb12u5"),
            "pkg:deb/debian/curl@1:7.88.1-10%2Bdeb12u5"
        );
        assert_eq!(
            os_package("rpm", "redhat", "openssl", "1:3.0.7-27.el9"),
            "pkg:rpm/redhat/openssl@3.0.7-27.el9?epoch=1"
        );
    }

    #[test]
    fn names_follow_each_ecosystems_rules() {
        let p = |eco, name| library(eco, name, "1.0");
        assert_eq!(
            p(Ecosystem::PyPI, "Django_Rest"),
            "pkg:pypi/django-rest@1.0"
        );
        assert_eq!(
            p(Ecosystem::Maven, "org.apache:log4j-core"),
            "pkg:maven/org.apache/log4j-core@1.0"
        );
        assert_eq!(
            p(Ecosystem::Go, "github.com/a/b"),
            "pkg:golang/github.com/a/b@1.0"
        );
        assert_eq!(
            p(Ecosystem::Packagist, "Monolog/Monolog"),
            "pkg:composer/monolog/monolog@1.0"
        );
        assert_eq!(library(Ecosystem::Npm, "left-pad", ""), "pkg:npm/left-pad");
    }
}
