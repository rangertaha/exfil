//! Software bills of materials: the packages in a tree, as CycloneDX or SPDX.
//!
//! The packages come from the same lockfile and OS package database parsers
//! the vulnerability scanner uses, so the SBOM lists exactly what exfil
//! checks. Nothing is downloaded.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, Result};
use exfil_scan::vuln::os::{self, DbKind};
use exfil_scan::vuln::{lockfile, Ecosystem};

/// The SBOM formats [`render`] writes.
pub const FORMATS: [&str; 2] = ["cyclonedx", "spdx"];

/// Files bigger than this aren't parsed.
const MAX_MANIFEST_BYTES: u64 = 64 * 1024 * 1024;

/// One package found in the tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Component {
    /// Package URL, the id both formats key on.
    pub purl: String,
    /// The name as its manifest spells it.
    pub name: String,
    /// The Maven group id, when there is one.
    pub group: Option<String>,
    /// The resolved version.
    pub version: String,
    /// The manifest it came from, relative to the root.
    pub path: String,
}

/// Every package in the lockfiles and OS package databases under `root`,
/// one per package URL, sorted by it.
pub fn collect(root: &Path) -> Result<Vec<Component>> {
    let mut found: BTreeMap<String, Component> = BTreeMap::new();
    let distro = distro_of(root);
    let walk = ignore::WalkBuilder::new(root)
        .standard_filters(false)
        .filter_entry(|e| !matches!(e.file_name().to_str(), Some(".git" | ".exfil")))
        .build();
    for entry in walk {
        let Ok(entry) = entry else { continue };
        if !entry.file_type().is_some_and(|t| t.is_file()) {
            continue;
        }
        let path = entry.path();
        let rel = relative(path, root);
        let eco = lockfile::detect(path);
        let db = os::db_kind(&rel);
        if eco.is_none() && db.is_none() {
            continue;
        }
        if entry.metadata().map(|m| m.len()).unwrap_or(0) > MAX_MANIFEST_BYTES {
            eprintln!("skipped {rel}: too large to parse");
            continue;
        }
        let Ok(bytes) = std::fs::read(path) else {
            eprintln!("skipped {rel}: unreadable");
            continue;
        };
        let mut add = |c: Component| {
            found.entry(c.purl.clone()).or_insert(c);
        };
        if let Some(eco) = eco {
            let text = String::from_utf8_lossy(&bytes);
            match lockfile::parse(eco, path, &text) {
                Ok(parsed) => {
                    for p in parsed.packages {
                        add(library(eco, &p.name, &p.version, &rel));
                    }
                }
                Err(e) => eprintln!("skipped {rel}: {e:#}"),
            }
        } else if let Some(kind) = db {
            match os::parse(kind, &bytes) {
                Ok(pkgs) => {
                    for p in pkgs {
                        add(os_package(kind, &distro, &p.name, &p.version, &rel));
                    }
                }
                Err(e) => eprintln!("skipped {rel}: {e:#}"),
            }
        }
    }
    Ok(found.into_values().collect())
}

/// Render `components` found under a tree named `name` as `format`.
pub fn render(format: &str, name: &str, components: &[Component]) -> Result<String> {
    let doc = match format {
        "cyclonedx" => cyclonedx(name, components),
        "spdx" => spdx(name, components),
        other => anyhow::bail!("unknown SBOM format {other:?} (try {})", FORMATS.join(", ")),
    };
    Ok(serde_json::to_string_pretty(&doc).context("render SBOM")? + "\n")
}

/// CycloneDX 1.6 JSON.
fn cyclonedx(name: &str, components: &[Component]) -> serde_json::Value {
    let (now, id) = stamp(name, components);
    serde_json::json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": format!("urn:uuid:{id}"),
        "version": 1,
        "metadata": {
            "timestamp": now,
            "tools": { "components": [ {
                "type": "application",
                "name": "exfil",
                "version": env!("CARGO_PKG_VERSION"),
            } ] },
            "component": { "type": "application", "bom-ref": "root", "name": name },
        },
        "components": components.iter().map(|c| {
            let mut v = serde_json::json!({
                "type": "library",
                "bom-ref": c.purl,
                "name": c.name,
                "version": c.version,
                "purl": c.purl,
                "properties": [ { "name": "exfil:manifest", "value": c.path } ],
            });
            if let Some(g) = &c.group {
                v["group"] = serde_json::json!(g);
            }
            v
        }).collect::<Vec<_>>(),
    })
}

/// SPDX 2.3 JSON.
fn spdx(name: &str, components: &[Component]) -> serde_json::Value {
    let (now, id) = stamp(name, components);
    let packages: Vec<serde_json::Value> = components
        .iter()
        .enumerate()
        .map(|(i, c)| {
            let full = match &c.group {
                Some(g) => format!("{g}:{}", c.name),
                None => c.name.clone(),
            };
            serde_json::json!({
                "SPDXID": format!("SPDXRef-Package-{i}"),
                "name": full,
                "versionInfo": c.version,
                "downloadLocation": "NOASSERTION",
                "filesAnalyzed": false,
                "licenseConcluded": "NOASSERTION",
                "licenseDeclared": "NOASSERTION",
                "copyrightText": "NOASSERTION",
                "sourceInfo": format!("from {}", c.path),
                "externalRefs": [ {
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": c.purl,
                } ],
            })
        })
        .collect();
    let relationships: Vec<serde_json::Value> = (0..components.len())
        .map(|i| {
            serde_json::json!({
                "spdxElementId": "SPDXRef-DOCUMENT",
                "relationshipType": "DESCRIBES",
                "relatedSpdxElement": format!("SPDXRef-Package-{i}"),
            })
        })
        .collect();
    serde_json::json!({
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": name,
        "documentNamespace": format!("https://spdx.org/spdxdocs/exfil/{}-{id}", pct(name)),
        "creationInfo": {
            "created": now,
            "creators": [ format!("Tool: exfil-{}", env!("CARGO_PKG_VERSION")) ],
        },
        "packages": packages,
        "relationships": relationships,
    })
}

/// The creation time and a UUID for the document. Both formats want a unique
/// id per document, so it hashes the time with the contents.
fn stamp(name: &str, components: &[Component]) -> (String, String) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let mut h = blake3::Hasher::new();
    h.update(&now.as_nanos().to_le_bytes());
    h.update(name.as_bytes());
    for c in components {
        h.update(c.purl.as_bytes());
    }
    let mut b = [0u8; 16];
    b.copy_from_slice(&h.finalize().as_bytes()[..16]);
    // Mark it a version 4, variant 1 UUID.
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let hex = hex::encode(b);
    let id = format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    );
    (exfil_source::published::rfc3339(now.as_secs()), id)
}

/// A registry package as a component.
fn library(eco: Ecosystem, name: &str, version: &str, path: &str) -> Component {
    let (group, short) = match eco {
        Ecosystem::Maven => match name.split_once(':') {
            Some((g, a)) => (Some(g.to_string()), a.to_string()),
            None => (None, name.to_string()),
        },
        _ => (None, name.to_string()),
    };
    let purl = match eco {
        Ecosystem::Npm => format!("pkg:npm/{}", npm_name(name)),
        // PyPI names compare case- and separator-insensitively; purl wants
        // them lowercase with dashes.
        Ecosystem::PyPI => format!("pkg:pypi/{}", pct(&name.to_lowercase().replace('_', "-"))),
        Ecosystem::CratesIo => format!("pkg:cargo/{}", pct(name)),
        Ecosystem::Go => format!("pkg:golang/{}", segments(name)),
        Ecosystem::RubyGems => format!("pkg:gem/{}", pct(name)),
        Ecosystem::Packagist => format!("pkg:composer/{}", segments(&name.to_lowercase())),
        Ecosystem::NuGet => format!("pkg:nuget/{}", pct(name)),
        Ecosystem::Pub => format!("pkg:pub/{}", pct(name)),
        Ecosystem::Hex => format!("pkg:hex/{}", pct(name)),
        Ecosystem::Maven => match &group {
            Some(g) => format!("pkg:maven/{}/{}", pct(g), pct(&short)),
            None => format!("pkg:maven/{}", pct(name)),
        },
        // OS packages come through os_package.
        _ => format!("pkg:generic/{}", pct(name)),
    };
    Component {
        purl: format!("{purl}@{}", pct_version(version)),
        name: short,
        group,
        version: version.to_string(),
        path: path.to_string(),
    }
}

/// An installed OS package as a component.
fn os_package(
    kind: DbKind,
    distro: &Option<String>,
    name: &str,
    version: &str,
    path: &str,
) -> Component {
    let (ty, default) = match kind {
        DbKind::Dpkg | DbKind::DpkgStatusD => ("deb", "debian"),
        DbKind::Apk => ("apk", "alpine"),
        DbKind::RpmSqlite | DbKind::RpmBdb | DbKind::RpmNdb => ("rpm", "redhat"),
    };
    let ns = distro.as_deref().unwrap_or(default);
    // The purl spec puts an RPM epoch in an `epoch` qualifier, not the
    // version (`pkg:rpm/fedora/curl@7.50.3-1.fc25?epoch=1`).
    let purl = match version.split_once(':') {
        Some((epoch, rest)) if ty == "rpm" && epoch.bytes().all(|b| b.is_ascii_digit()) => {
            format!(
                "pkg:rpm/{ns}/{}@{}?epoch={epoch}",
                pct(name),
                pct_version(rest)
            )
        }
        _ => format!("pkg:{ty}/{ns}/{}@{}", pct(name), pct_version(version)),
    };
    Component {
        purl,
        name: name.to_string(),
        group: None,
        version: version.to_string(),
        path: path.to_string(),
    }
}

/// The purl namespace for the tree's distribution, from its `os-release`.
fn distro_of(root: &Path) -> Option<String> {
    let text = ["etc/os-release", "usr/lib/os-release"]
        .iter()
        .find_map(|p| std::fs::read_to_string(root.join(p)).ok())?;
    let release = os::release::detect(&text).ok()?;
    Some(
        match release.eco {
            Ecosystem::Debian => "debian",
            Ecosystem::Ubuntu => "ubuntu",
            Ecosystem::Alpine => "alpine",
            Ecosystem::RockyLinux => "rocky",
            Ecosystem::AlmaLinux => "almalinux",
            Ecosystem::RedHat => "redhat",
            _ => return None,
        }
        .to_string(),
    )
}

/// `@scope/name` keeps its scope as the namespace, with the `@` encoded.
fn npm_name(name: &str) -> String {
    match name.strip_prefix('@').and_then(|n| n.split_once('/')) {
        Some((scope, rest)) => format!("%40{}/{}", pct(scope), pct(rest)),
        None => pct(name),
    }
}

/// Encode each `/`-separated segment on its own.
fn segments(name: &str) -> String {
    name.split('/').map(pct).collect::<Vec<_>>().join("/")
}

/// Percent-encode everything but the characters purl leaves alone.
/// [`pct`] for a purl version, where the spec leaves `:` as it is (a dpkg
/// epoch, `1:7.88.1-10`).
fn pct_version(s: &str) -> String {
    pct(s).replace("%3A", ":")
}

fn pct(s: &str) -> String {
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

fn relative(path: &Path, root: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .components()
        .map(|c| c.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree() -> tempfile::TempDir {
        let t = tempfile::tempdir().unwrap();
        std::fs::write(
            t.path().join("package-lock.json"),
            r#"{"name":"app","lockfileVersion":3,"packages":{
                "":{"name":"app"},
                "node_modules/lodash":{"version":"4.17.15"},
                "node_modules/@babel/core":{"version":"7.0.0"}}}"#,
        )
        .unwrap();
        std::fs::create_dir_all(t.path().join("var/lib/dpkg")).unwrap();
        std::fs::write(
            t.path().join("var/lib/dpkg/status"),
            "Package: curl\nStatus: install ok installed\nVersion: 7.88.1-10\n\n",
        )
        .unwrap();
        std::fs::create_dir_all(t.path().join("etc")).unwrap();
        std::fs::write(
            t.path().join("etc/os-release"),
            "ID=debian\nVERSION_ID=\"12\"\n",
        )
        .unwrap();
        t
    }

    #[test]
    fn collects_lockfile_and_os_packages_as_purls() {
        let t = tree();
        let purls: Vec<String> = collect(t.path())
            .unwrap()
            .into_iter()
            .map(|c| c.purl)
            .collect();
        assert_eq!(
            purls,
            [
                "pkg:deb/debian/curl@7.88.1-10",
                "pkg:npm/%40babel/core@7.0.0",
                "pkg:npm/lodash@4.17.15",
            ]
        );
    }

    #[test]
    fn cyclonedx_and_spdx_list_every_component() {
        let t = tree();
        let c = collect(t.path()).unwrap();
        let cdx: serde_json::Value =
            serde_json::from_str(&render("cyclonedx", "app", &c).unwrap()).unwrap();
        assert_eq!(cdx["bomFormat"], "CycloneDX");
        assert_eq!(cdx["components"].as_array().unwrap().len(), 3);
        assert_eq!(cdx["components"][2]["purl"], "pkg:npm/lodash@4.17.15");
        assert!(cdx["serialNumber"]
            .as_str()
            .unwrap()
            .starts_with("urn:uuid:"));

        let spdx: serde_json::Value =
            serde_json::from_str(&render("spdx", "app", &c).unwrap()).unwrap();
        assert_eq!(spdx["spdxVersion"], "SPDX-2.3");
        assert_eq!(spdx["packages"].as_array().unwrap().len(), 3);
        assert_eq!(spdx["relationships"].as_array().unwrap().len(), 3);
        assert_eq!(
            spdx["packages"][0]["externalRefs"][0]["referenceLocator"],
            "pkg:deb/debian/curl@7.88.1-10"
        );
        assert!(render("xml", "app", &c).is_err());
    }

    #[test]
    fn purl_versions_keep_epoch_colons() {
        let c = os_package(DbKind::Dpkg, &None, "curl", "1:7.88.1-10+deb12u5", "x");
        assert_eq!(c.purl, "pkg:deb/debian/curl@1:7.88.1-10%2Bdeb12u5");
        let r = os_package(DbKind::RpmSqlite, &None, "openssl", "1:3.0.7-27.el9", "x");
        assert_eq!(r.purl, "pkg:rpm/redhat/openssl@3.0.7-27.el9?epoch=1");
        assert_eq!(r.version, "1:3.0.7-27.el9");
    }

    #[test]
    fn purls_follow_each_ecosystems_rules() {
        let p = |eco, name| library(eco, name, "1.0", "x").purl;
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
    }
}
