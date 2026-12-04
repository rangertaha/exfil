//! npm lockfiles: `package-lock.json` / `npm-shrinkwrap.json` (v1–v3),
//! `yarn.lock` (classic and berry), `pnpm-lock.yaml` (v5–v9).
//!
//! yarn and pnpm lockfiles are read line by line rather than through a YAML
//! parser: their entries are one key line followed by indented fields, and
//! reading them as text keeps each entry's line number for free.

use anyhow::{Context, Result};

use super::{line_of, Parsed};
use crate::vuln::Ecosystem;

const ECO: Ecosystem = Ecosystem::Npm;

/// `package-lock.json` / `npm-shrinkwrap.json`.
pub(super) fn package_lock(content: &str) -> Result<Parsed> {
    let json: serde_json::Value =
        serde_json::from_str(content).context("package-lock is not valid JSON")?;
    let mut out = Parsed::default();
    if let Some(packages) = json.get("packages").and_then(|p| p.as_object()) {
        // v2/v3: one entry per install location, keyed by its path.
        for (key, entry) in packages {
            let Some(idx) = key.rfind("node_modules/") else {
                continue; // the root project or a workspace member's source
            };
            let name = entry
                .get("name")
                .and_then(|n| n.as_str())
                .unwrap_or(&key[idx + "node_modules/".len()..]);
            let line = line_of(content, &format!("\"{key}\":"));
            if entry.get("link").and_then(|l| l.as_bool()) == Some(true) {
                out.skipped += 1;
                continue;
            }
            let version = entry.get("version").and_then(|v| v.as_str()).unwrap_or("");
            out.push(ECO, name, version, line);
        }
    } else if let Some(deps) = json.get("dependencies") {
        // v1: a nested tree of `dependencies`.
        walk_v1(content, deps, &mut out);
    }
    Ok(out)
}

fn walk_v1(content: &str, deps: &serde_json::Value, out: &mut Parsed) {
    let Some(map) = deps.as_object() else { return };
    for (name, entry) in map {
        let version = entry.get("version").and_then(|v| v.as_str()).unwrap_or("");
        out.push(
            ECO,
            name,
            version,
            line_of(content, &format!("\"{name}\": {{")),
        );
        if let Some(nested) = entry.get("dependencies") {
            walk_v1(content, nested, out);
        }
    }
}

/// `yarn.lock`, classic (v1) or berry (v2+).
pub(super) fn yarn_lock(content: &str) -> Parsed {
    let mut out = Parsed::default();
    let mut entry: Option<(u32, String)> = None;
    let mut version = String::new();
    let mut resolution: Option<String> = None;

    let mut finish = |entry: &mut Option<(u32, String)>,
                      version: &mut String,
                      resolution: &mut Option<String>,
                      out: &mut Parsed| {
        if let Some((line, header)) = entry.take() {
            if header != "__metadata" {
                match resolution.take() {
                    // berry: `name@npm:1.2.3` names the real package.
                    Some(res) => match res.rsplit_once("@npm:") {
                        Some((name, v)) => out.push(ECO, name, v, line),
                        None => out.skipped += 1,
                    },
                    None => {
                        let first = header.split(", ").next().unwrap_or_default();
                        let first = first.trim_matches('"');
                        out.push(ECO, package_name(first), version, line);
                    }
                }
            }
        }
        version.clear();
        *resolution = None;
    };

    for (i, raw) in content.lines().enumerate() {
        if raw.trim().is_empty() || raw.starts_with('#') {
            continue;
        }
        if !raw.starts_with(char::is_whitespace) {
            finish(&mut entry, &mut version, &mut resolution, &mut out);
            if let Some(header) = raw.strip_suffix(':') {
                entry = Some((i as u32 + 1, header.trim().to_string()));
            }
            continue;
        }
        let field = raw.trim();
        if let Some(v) = field
            .strip_prefix("version ")
            .or_else(|| field.strip_prefix("version: "))
        {
            version = v.trim().trim_matches('"').to_string();
        } else if let Some(r) = field.strip_prefix("resolution: ") {
            resolution = Some(r.trim().trim_matches('"').to_string());
        }
    }
    finish(&mut entry, &mut version, &mut resolution, &mut out);
    out
}

/// The package name in a `name@range` specifier (`@scope/name@^1` →
/// `@scope/name`).
fn package_name(spec: &str) -> &str {
    match spec[1.min(spec.len())..].find('@') {
        Some(i) => &spec[..i + 1],
        None => spec,
    }
}

/// `pnpm-lock.yaml`.
pub(super) fn pnpm_lock(content: &str) -> Parsed {
    let mut out = Parsed::default();
    // v5 keys are `/name/version_peers`; v6+ keys are `/name@version(peers)`.
    let slash_keys = content
        .lines()
        .find_map(|l| l.strip_prefix("lockfileVersion:"))
        .map(|v| v.trim().trim_matches('\'').starts_with('5'))
        .unwrap_or(false);
    let mut in_packages = false;
    for (i, raw) in content.lines().enumerate() {
        if raw.trim().is_empty() {
            continue;
        }
        if !raw.starts_with(' ') {
            in_packages = raw.trim_end() == "packages:";
            continue;
        }
        // Package keys sit at exactly two spaces of indentation.
        if !in_packages || raw.starts_with("   ") {
            continue;
        }
        let Some(key) = raw.trim().strip_suffix(':') else {
            continue;
        };
        let key = key.trim_matches('\'').trim_matches('"');
        let key = key.strip_prefix('/').unwrap_or(key);
        let key = key.split('(').next().unwrap_or(key);
        let line = i as u32 + 1;
        if slash_keys {
            let key = match key.rfind('/') {
                Some(slash) => match key[slash..].find('_') {
                    Some(u) => &key[..slash + u],
                    None => key,
                },
                None => key,
            };
            match key.rsplit_once('/') {
                Some((name, version)) => out.push(ECO, name, version, line),
                None => out.skipped += 1,
            }
        } else {
            let name = package_name(key);
            match key.get(name.len() + 1..) {
                Some(version) => out.push(ECO, name, version, line),
                None => out.skipped += 1,
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pairs(p: &Parsed) -> Vec<(String, String, u32)> {
        let mut v: Vec<_> = p
            .packages
            .iter()
            .map(|p| (p.name.clone(), p.version.clone(), p.line))
            .collect();
        v.sort();
        v
    }

    #[test]
    fn package_lock_v3_reads_every_install_location() {
        let lock = r#"{
  "name": "app",
  "lockfileVersion": 3,
  "packages": {
    "": {
      "name": "app",
      "version": "1.0.0"
    },
    "node_modules/lodash": {
      "version": "4.17.15"
    },
    "node_modules/a/node_modules/lodash": {
      "version": "3.10.1"
    },
    "node_modules/@babel/core": {
      "version": "7.0.0"
    },
    "node_modules/mylib": {
      "resolved": "../mylib",
      "link": true
    }
  }
}"#;
        let p = package_lock(lock).unwrap();
        assert_eq!(
            pairs(&p),
            vec![
                ("@babel/core".into(), "7.0.0".into(), 15),
                ("lodash".into(), "3.10.1".into(), 12),
                ("lodash".into(), "4.17.15".into(), 9),
            ]
        );
        assert_eq!(p.skipped, 1);
    }

    #[test]
    fn package_lock_v1_walks_the_nested_tree() {
        let lock = r#"{
  "name": "app",
  "lockfileVersion": 1,
  "dependencies": {
    "lodash": {
      "version": "4.17.15"
    },
    "a": {
      "version": "1.0.0",
      "dependencies": {
        "lodash": {
          "version": "3.10.1"
        }
      }
    },
    "local": {
      "version": "file:../local"
    }
  }
}"#;
        let p = package_lock(lock).unwrap();
        let names: Vec<_> = pairs(&p)
            .into_iter()
            .map(|(n, v, _)| format!("{n}@{v}"))
            .collect();
        assert_eq!(names, vec!["a@1.0.0", "lodash@3.10.1", "lodash@4.17.15"]);
        assert_eq!(p.skipped, 1);
    }

    #[test]
    fn package_lock_that_is_not_json_is_an_error() {
        assert!(package_lock("{ nope").is_err());
    }

    #[test]
    fn yarn_classic_entries() {
        let lock = r#"# THIS IS AN AUTOGENERATED FILE.
# yarn lockfile v1


"@babel/core@^7.0.0":
  version "7.0.0"
  resolved "https://registry.yarnpkg.com/@babel/core/-/core-7.0.0.tgz"

lodash@^4.17.0, lodash@~4.17.1:
  version "4.17.15"
  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.15.tgz"

"local@file:../local":
  version "0.0.0-use.local"
"#;
        let p = yarn_lock(lock);
        assert_eq!(
            pairs(&p),
            vec![
                ("@babel/core".into(), "7.0.0".into(), 5),
                ("local".into(), "0.0.0-use.local".into(), 13),
                ("lodash".into(), "4.17.15".into(), 9),
            ]
        );
    }

    #[test]
    fn yarn_berry_uses_the_resolution() {
        let lock = r#"# This file is generated by running "yarn install" inside your project.

__metadata:
  version: 6
  cacheKey: 8

"app@workspace:.":
  version: 0.0.0-use.local
  resolution: "app@workspace:."

"lodash@npm:^4.17.0":
  version: 4.17.15
  resolution: "lodash@npm:4.17.15"

"@babel/core@npm:^7.0.0":
  version: 7.0.0
  resolution: "@babel/core@npm:7.0.0"
"#;
        let p = yarn_lock(lock);
        assert_eq!(
            pairs(&p),
            vec![
                ("@babel/core".into(), "7.0.0".into(), 15),
                ("lodash".into(), "4.17.15".into(), 11),
            ]
        );
        assert_eq!(p.skipped, 1);
    }

    #[test]
    fn pnpm_v6_keys() {
        let lock = r#"lockfileVersion: '6.0'

dependencies:
  lodash:
    specifier: ^4.17.0
    version: 4.17.15

packages:

  /lodash@4.17.15:
    resolution: {integrity: sha512-x}
    dev: false

  /@babel/core@7.0.0(react@18.2.0):
    resolution: {integrity: sha512-y}
"#;
        let p = pnpm_lock(lock);
        assert_eq!(
            pairs(&p),
            vec![
                ("@babel/core".into(), "7.0.0".into(), 14),
                ("lodash".into(), "4.17.15".into(), 10),
            ]
        );
    }

    #[test]
    fn pnpm_v5_keys_use_slashes() {
        let lock = "lockfileVersion: 5.4\n\npackages:\n\n  /lodash/4.17.15:\n    resolution: {integrity: x}\n\n  /@babel/core/7.0.0_react@18.2.0:\n    dev: true\n";
        let p = pnpm_lock(lock);
        assert_eq!(
            pairs(&p),
            vec![
                ("@babel/core".into(), "7.0.0".into(), 8),
                ("lodash".into(), "4.17.15".into(), 5),
            ]
        );
    }

    #[test]
    fn pnpm_v9_keys_and_snapshots_are_not_double_counted() {
        let lock = r#"lockfileVersion: '9.0'

packages:

  lodash@4.17.15:
    resolution: {integrity: sha512-x}

  '@babel/core@7.0.0':
    resolution: {integrity: sha512-y}

snapshots:

  lodash@4.17.15: {}

  '@babel/core@7.0.0(react@18.2.0)':
    dependencies: {}
"#;
        let p = pnpm_lock(lock);
        assert_eq!(
            pairs(&p),
            vec![
                ("@babel/core".into(), "7.0.0".into(), 8),
                ("lodash".into(), "4.17.15".into(), 5),
            ]
        );
    }
}
