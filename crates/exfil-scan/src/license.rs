//! Package licenses, read from where a project or system records them, and
//! checked against an allow/deny policy (`[plugins.license]`).
//!
//! Sources: `package-lock.json` and `npm-shrinkwrap.json`, `composer.lock`,
//! Alpine's `lib/apk/db/installed`, `rpmdb.sqlite`, and Debian's
//! machine-readable `usr/share/doc/<pkg>/copyright`.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use anyhow::Result;
use exfil_core::{Match, PackageRef, Severity, Snippet};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::vuln::os::{self, DbKind};
use crate::vuln::{lockfile, Ecosystem};
use crate::{inventory, purl, Scanner};

/// A license the policy denies.
pub const RULE_DENIED: &str = "license-denied";
/// A license outside the policy's allow list.
pub const RULE_NOT_ALLOWED: &str = "license-not-allowed";

/// One package and the license its source records for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Licensed {
    /// The package name.
    pub name: String,
    /// Its version; empty when the source doesn't say.
    pub version: String,
    /// The license as recorded, ideally an SPDX expression.
    pub license: String,
    /// 1-based line, or 0 for a binary database.
    pub line: u32,
    /// Its package URL.
    pub purl: String,
}

/// Whether `path` is a file [`read`] understands. One that came with an
/// installed package isn't the project's.
pub fn applies(path: &str) -> bool {
    if lockfile::installed(path) {
        return false;
    }
    let path = path.replace('\\', "/");
    let name = path.rsplit('/').next().unwrap_or(&path);
    matches!(
        name,
        "package-lock.json" | "npm-shrinkwrap.json" | "composer.lock"
    ) || matches!(os::db_kind(&path), Some(DbKind::Apk | DbKind::RpmSqlite))
        || copyright_package(&path).is_some()
}

/// The packages and licenses in `content`, read as the file at `path`.
pub fn read(path: &str, content: &[u8]) -> Vec<Licensed> {
    if lockfile::installed(path) {
        return Vec::new();
    }
    let path = path.replace('\\', "/");
    let name = path.rsplit('/').next().unwrap_or(&path);
    let text = || String::from_utf8_lossy(content);
    match name {
        "package-lock.json" | "npm-shrinkwrap.json" => return npm_lock(&text()),
        "composer.lock" => return composer_lock(&text()),
        _ => {}
    }
    if let Some(pkg) = copyright_package(&path) {
        return dep5(&text())
            .map(|license| Licensed {
                name: pkg.to_string(),
                version: String::new(),
                license,
                line: 1,
                purl: purl::os_package("deb", "debian", pkg, ""),
            })
            .into_iter()
            .collect();
    }
    match os::db_kind(&path) {
        Some(kind @ (DbKind::Apk | DbKind::RpmSqlite)) => os::parse(kind, content)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|p| {
                let ty = purl::db_type(kind);
                Some(Licensed {
                    license: p.license?,
                    purl: purl::os_package(ty, purl::default_distro(ty), &p.name, &p.version),
                    name: p.name,
                    version: p.version,
                    line: p.line,
                })
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// `pkg` for `…/usr/share/doc/<pkg>/copyright`.
fn copyright_package(path: &str) -> Option<&str> {
    let rest = path.strip_suffix("/copyright")?;
    let (dir, pkg) = rest.rsplit_once('/')?;
    (dir.ends_with("usr/share/doc") && !pkg.is_empty()).then_some(pkg)
}

/// npm lockfiles v2 and v3 record each package's `license`.
fn npm_lock(text: &str) -> Vec<Licensed> {
    let Ok(doc) = serde_json::from_str::<Value>(text) else {
        return Vec::new();
    };
    let Some(packages) = doc.get("packages").and_then(Value::as_object) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (key, pkg) in packages {
        // `node_modules/a/node_modules/@s/b` → `@s/b`; "" is the project.
        let Some(name) = key.rsplit_once("node_modules/").map(|(_, n)| n) else {
            continue;
        };
        let license = match pkg.get("license") {
            Some(Value::String(s)) => s.clone(),
            // The old `{"type": "MIT"}` form.
            Some(Value::Object(o)) => match o.get("type").and_then(Value::as_str) {
                Some(t) => t.to_string(),
                None => continue,
            },
            _ => continue,
        };
        let version = pkg
            .get("version")
            .and_then(Value::as_str)
            .unwrap_or_default();
        out.push(Licensed {
            name: name.to_string(),
            version: version.to_string(),
            license,
            line: line_of(text, &format!("\"{key}\"")),
            purl: purl::library(Ecosystem::Npm, name, version),
        });
    }
    out
}

/// `composer.lock` lists licenses per package; several mean you may pick.
fn composer_lock(text: &str) -> Vec<Licensed> {
    let Ok(doc) = serde_json::from_str::<Value>(text) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for section in ["packages", "packages-dev"] {
        for pkg in doc
            .get(section)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let ids: Vec<&str> = pkg
                .get("license")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            let Some(name) = pkg.get("name").and_then(Value::as_str) else {
                continue;
            };
            if ids.is_empty() {
                continue;
            }
            let version = pkg
                .get("version")
                .and_then(Value::as_str)
                .unwrap_or_default();
            out.push(Licensed {
                purl: purl::library(Ecosystem::Packagist, name, version),
                name: name.to_string(),
                version: version.to_string(),
                license: if ids.len() == 1 {
                    ids[0].to_string()
                } else {
                    format!("({})", ids.join(" OR "))
                },
                line: line_of(text, &format!("\"name\": \"{name}\"")),
            });
        }
    }
    out
}

/// The licenses a machine-readable Debian `copyright` file gives its files,
/// joined with `AND`. `None` for the free-form kind, which has no fields.
pub fn dep5(text: &str) -> Option<String> {
    if !text.trim_start().starts_with("Format:") {
        return None;
    }
    let mut found: Vec<String> = Vec::new();
    for stanza in text.split("\n\n") {
        // Stanzas without `Files:` hold a license's text, not a use of it.
        if !stanza.lines().any(|l| l.starts_with("Files:")) {
            continue;
        }
        for line in stanza.lines() {
            if let Some(v) = line.strip_prefix("License:") {
                let v = v.trim();
                if !v.is_empty() && !found.iter().any(|f| f == v) {
                    found.push(v.to_string());
                }
            }
        }
    }
    match found.len() {
        0 => None,
        1 => found.pop(),
        _ => Some(
            found
                .iter()
                .map(|f| {
                    if f.contains(' ') {
                        format!("({f})")
                    } else {
                        f.clone()
                    }
                })
                .collect::<Vec<_>>()
                .join(" AND "),
        ),
    }
}

/// 1-based line of the first `needle`, or 1.
fn line_of(text: &str, needle: &str) -> u32 {
    text.lines()
        .position(|l| l.contains(needle))
        .map_or(1, |i| i as u32 + 1)
}

/// Which licenses are acceptable. Patterns match license ids case-blind,
/// with `*` for any run of characters (`GPL-*`, `AGPL*`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Policy {
    /// When not empty, every package needs a license matching one of these.
    pub allow: Vec<String>,
    /// A package whose license can't avoid one of these is reported.
    pub deny: Vec<String>,
}

impl Policy {
    /// Whether the policy checks anything.
    pub fn is_empty(&self) -> bool {
        self.allow.is_empty() && self.deny.is_empty()
    }

    /// The rule `expr` breaks and why, or `None` when it's fine.
    ///
    /// `A OR B` passes when either choice would; `A AND B` needs both.
    pub fn check(&self, expr: &str) -> Option<(&'static str, String)> {
        let choices = alternatives(expr);
        if choices.is_empty() {
            return None;
        }
        let hits = |patterns: &[String], id: &str| patterns.iter().any(|p| glob(p, id));
        if !self.deny.is_empty()
            && choices
                .iter()
                .all(|ids| ids.iter().any(|id| hits(&self.deny, id)))
        {
            let bad: Vec<&str> = choices
                .iter()
                .flatten()
                .filter(|id| hits(&self.deny, id))
                .map(String::as_str)
                .collect();
            return Some((RULE_DENIED, format!("denied: {}", bad.join(", "))));
        }
        if !self.allow.is_empty()
            && !choices
                .iter()
                .any(|ids| ids.iter().all(|id| hits(&self.allow, id)))
        {
            return Some((RULE_NOT_ALLOWED, "not on the allow list".to_string()));
        }
        None
    }
}

/// The ways to satisfy `expr`: each a set of license ids that all apply.
/// Parentheses are flattened, which is exact for the `A OR B` and `A AND B`
/// forms packages use. RPM's older `or`/`and` spellings are read too.
fn alternatives(expr: &str) -> Vec<Vec<String>> {
    let flat = expr.replace(['(', ')'], " ");
    let words: Vec<&str> = flat.split_whitespace().collect();
    let mut out = vec![Vec::new()];
    let mut skip_next = false;
    for w in words {
        if skip_next {
            skip_next = false;
            continue;
        }
        match w.to_ascii_uppercase().as_str() {
            "OR" | "/" => out.push(Vec::new()),
            "AND" | "," => {}
            // `GPL-2.0-only WITH Classpath-exception-2.0`: the exception
            // only adds permissions.
            "WITH" => skip_next = true,
            _ => {
                if let Some(last) = out.last_mut() {
                    last.push(w.trim_end_matches(',').to_string());
                }
            }
        }
    }
    out.retain(|ids| !ids.is_empty());
    out
}

/// Case-blind match of `id` against `pattern`, where `*` matches any run.
fn glob(pattern: &str, id: &str) -> bool {
    let p = pattern.to_ascii_lowercase();
    let id = id.to_ascii_lowercase();
    let parts: Vec<&str> = p.split('*').collect();
    if parts.len() == 1 {
        return p == id;
    }
    let mut rest = id.as_str();
    for (i, part) in parts.iter().enumerate() {
        if i == 0 {
            match rest.strip_prefix(part) {
                Some(r) => rest = r,
                None => return false,
            }
        } else if i == parts.len() - 1 {
            return rest.ends_with(part);
        } else {
            match rest.find(part) {
                Some(at) => rest = &rest[at + part.len()..],
                None => return false,
            }
        }
    }
    true
}

/// Licenses looked up for packages whose lockfile doesn't record one, by
/// purl. `exfil dataset update licenses://deps.dev` fills it, and scans and
/// the SBOM read it offline.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct Cache {
    /// purl to its license, or None when the source had none for it, so it
    /// isn't asked again.
    by_purl: BTreeMap<String, Option<String>>,
}

impl Cache {
    /// Where the cache lives in the catalog directory.
    pub const FILE: &'static str = "licenses/deps.dev.json";

    /// The cache in `catalog_dir`, or an empty one when there's none yet.
    pub fn load(catalog_dir: &Path) -> Self {
        std::fs::read(catalog_dir.join(Self::FILE))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    /// Write the cache to `catalog_dir`, replacing the old one whole.
    pub fn save(&self, catalog_dir: &Path) -> Result<()> {
        let path = catalog_dir.join(Self::FILE);
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec(self)?)?;
        std::fs::rename(&tmp, &path)?;
        Ok(())
    }

    /// The license looked up for `purl`.
    pub fn get(&self, purl: &str) -> Option<&str> {
        self.by_purl.get(purl)?.as_deref()
    }

    /// Whether `purl` was looked up already, found or not.
    pub fn has(&self, purl: &str) -> bool {
        self.by_purl.contains_key(purl)
    }

    /// Record what the lookup for `purl` found.
    pub fn insert(&mut self, purl: String, license: Option<String>) {
        self.by_purl.insert(purl, license);
    }

    /// How many packages have a license.
    pub fn found(&self) -> usize {
        self.by_purl.values().filter(|l| l.is_some()).count()
    }
}

/// Reports packages whose license the policy rejects.
pub struct LicenseScanner {
    policy: Policy,
    cache: Arc<Cache>,
}

impl LicenseScanner {
    /// A scanner enforcing `policy`, using `cache` for packages whose
    /// lockfile records no license.
    pub fn new(policy: Policy, cache: Arc<Cache>) -> Self {
        Self { policy, cache }
    }

    /// The licensed packages in a file: from the lockfile or package
    /// database itself, else from the cache, else from a Debian `copyright`
    /// file.
    fn licensed(&self, path: &str, content: &[u8]) -> Vec<Licensed> {
        if !applies(path) && !inventory::applies(path) {
            return Vec::new();
        }
        let listed = inventory::read(path, content, None, &Default::default())
            .unwrap_or_default()
            .listed;
        let seen: std::collections::HashSet<(String, String)> = listed
            .iter()
            .map(|l| (l.package.name.clone(), l.package.version.clone()))
            .collect();
        let mut out: Vec<Licensed> = listed
            .into_iter()
            .filter_map(|l| {
                let license = l
                    .license
                    .or_else(|| self.cache.get(&l.package.purl).map(str::to_string))?;
                Some(Licensed {
                    name: l.package.name,
                    version: l.package.version,
                    license,
                    line: l.line,
                    purl: l.package.purl,
                })
            })
            .collect();
        // What the file records for entries the vulnerability parsers leave
        // out, such as git dependencies and `dev-main` branches, still counts.
        out.extend(
            read(path, content)
                .into_iter()
                .filter(|r| !seen.contains(&(r.name.clone(), r.version.clone()))),
        );
        out
    }
}

impl Scanner for LicenseScanner {
    fn name(&self) -> &str {
        "license"
    }

    fn applies(&self, path: &Path) -> bool {
        let path = path.to_string_lossy();
        applies(&path) || inventory::applies(&path)
    }

    /// rpmdb.sqlite is binary.
    fn binary_safe(&self) -> bool {
        true
    }

    fn scan(&self, path: &Path, content: &[u8]) -> Result<Vec<Match>> {
        let shown = path.to_string_lossy().into_owned();
        Ok(self
            .licensed(&shown, content)
            .into_iter()
            .filter_map(|p| {
                let (rule, why) = self.policy.check(&p.license)?;
                let who = if p.version.is_empty() {
                    p.name.clone()
                } else {
                    format!("{}@{}", p.name, p.version)
                };
                Some(Match {
                    rule: rule.into(),
                    path: shown.clone(),
                    line: p.line,
                    col: 1,
                    snippet: Snippet::describe(format!("{who}: {} ({why})", p.license)),
                    severity: Some(if rule == RULE_DENIED {
                        Severity::High
                    } else {
                        Severity::Medium
                    }),
                    package: Some(PackageRef {
                        name: p.name.clone(),
                        version: p.version.clone(),
                        purl: p.purl.clone(),
                    }),
                    ..Default::default()
                })
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(allow: &[&str], deny: &[&str]) -> Policy {
        Policy {
            allow: allow.iter().map(|s| s.to_string()).collect(),
            deny: deny.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn a_choice_avoids_a_denied_license() {
        let p = policy(&[], &["GPL-*", "AGPL-3.0*"]);
        assert_eq!(p.check("MIT"), None);
        assert_eq!(p.check("(MIT OR GPL-3.0-only)"), None);
        let (rule, why) = p
            .check("GPL-2.0-only WITH Classpath-exception-2.0")
            .unwrap();
        assert_eq!(rule, RULE_DENIED);
        assert!(why.contains("GPL-2.0-only"), "{why}");
        assert_eq!(p.check("MIT AND AGPL-3.0-or-later").unwrap().0, RULE_DENIED);
        assert_eq!(p.check("lgpl-2.1-only"), None, "LGPL isn't GPL-*");
    }

    #[test]
    fn an_allow_list_needs_one_choice_fully_allowed() {
        let p = policy(&["MIT", "Apache-2.0", "BSD-*"], &[]);
        assert_eq!(p.check("Apache-2.0 OR MIT"), None);
        assert_eq!(p.check("BSD-3-Clause AND MIT"), None);
        assert_eq!(p.check("MIT AND MPL-2.0").unwrap().0, RULE_NOT_ALLOWED);
        assert_eq!(p.check("GPLv2+ or MIT"), None, "rpm spelling");
        assert_eq!(p.check(""), None, "nothing recorded, nothing to say");
    }

    #[test]
    fn globs_match_case_blind() {
        assert!(glob("gpl-*", "GPL-3.0-only"));
        assert!(glob("*-only", "GPL-3.0-only"));
        assert!(glob("A*G*L", "AGPL"));
        assert!(!glob("GPL-*", "LGPL-2.1"));
        assert!(glob("MIT", "mit"));
    }

    #[test]
    fn npm_and_composer_locks_give_licenses() {
        let lock = r#"{
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "app", "license": "UNLICENSED"},
    "node_modules/lodash": {"version": "4.17.21", "license": "MIT"},
    "node_modules/a/node_modules/@s/b": {"version": "1.0.0", "license": {"type": "ISC"}},
    "node_modules/nolicense": {"version": "1.0.0"}
  }
}"#;
        let got = read("app/package-lock.json", lock.as_bytes());
        let mut pairs: Vec<_> = got
            .iter()
            .map(|p| (p.name.as_str(), p.license.as_str(), p.line))
            .collect();
        pairs.sort();
        assert_eq!(pairs, [("@s/b", "ISC", 6), ("lodash", "MIT", 5)]);

        let composer = r#"{"packages": [{"name": "a/b", "version": "1.0", "license": ["MIT", "GPL-2.0-only"]}]}"#;
        let got = read("composer.lock", composer.as_bytes());
        assert_eq!(got[0].license, "(MIT OR GPL-2.0-only)");
    }

    #[test]
    fn debian_copyright_files_list_their_licenses() {
        let text = "Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\n\
            Upstream-Name: curl\n\n\
            Files: *\nCopyright: 1996 Daniel\nLicense: curl\n\n\
            Files: lib/md5.c\nLicense: public-domain\n\n\
            License: curl\n All rights reserved.\n";
        assert_eq!(dep5(text).as_deref(), Some("curl AND public-domain"));
        assert_eq!(dep5("This is free software."), None);
        let got = read("rootfs/usr/share/doc/curl/copyright", text.as_bytes());
        assert_eq!(got[0].name, "curl");
        assert!(applies("x/usr/share/doc/curl/copyright"));
        assert!(!applies("x/doc/curl/copyright"));
    }

    #[test]
    fn apk_records_licenses() {
        let db = "P:busybox\nV:1.36.1-r15\nL:GPL-2.0-only\n\nP:musl\nV:1.2.4-r2\nL:MIT\n";
        let s = LicenseScanner::new(policy(&[], &["GPL-*"]), Default::default());
        let m = s
            .scan(Path::new("lib/apk/db/installed"), db.as_bytes())
            .unwrap();
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].rule, RULE_DENIED);
        assert_eq!(m[0].line, 1);
        assert!(m[0]
            .snippet
            .as_str()
            .starts_with("busybox@1.36.1-r15: GPL-2.0-only"));
    }

    #[test]
    fn a_branch_dependency_s_recorded_license_is_still_checked() {
        let lock =
            r#"{"packages":[{"name":"a/b","version":"dev-main","license":["GPL-2.0-only"]}]}"#;
        let s = LicenseScanner::new(policy(&[], &["GPL-*"]), Default::default());
        let m = s.scan(Path::new("composer.lock"), lock.as_bytes()).unwrap();
        assert_eq!(m.len(), 1, "{m:?}");
        assert_eq!(m[0].rule, RULE_DENIED);
    }

    #[test]
    fn a_lockfile_that_came_with_an_installed_package_is_not_checked() {
        let lock = r#"{"lockfileVersion":3,"packages":{"node_modules/x":{"version":"1.0.0","license":"GPL-3.0-only"}}}"#;
        let s = LicenseScanner::new(policy(&[], &["GPL-*"]), Default::default());
        let path = Path::new("app/node_modules/psl/package-lock.json");
        assert!(!s.applies(path));
        assert!(s.scan(path, lock.as_bytes()).unwrap().is_empty());
    }
}
