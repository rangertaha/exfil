//! npm lockfiles: `package-lock.json` / `npm-shrinkwrap.json` (v1–v3),
//! `yarn.lock` (classic and berry), `pnpm-lock.yaml` (v5–v9).
//!
//! yarn and pnpm lockfiles are read line by line rather than through a YAML
//! parser: their entries are one key line followed by indented fields, and
//! reading them as text keeps each entry's line number for free.

use anyhow::{Context, Result};

use super::{is_non_registry, key_path, object_key_lines, Parsed};
use crate::vuln::Ecosystem;

const ECO: Ecosystem = Ecosystem::Npm;

/// `package-lock.json` / `npm-shrinkwrap.json`.
pub(super) fn package_lock(content: &str) -> Result<Parsed> {
    let json: serde_json::Value =
        serde_json::from_str(content).context("package-lock is not valid JSON")?;
    let mut out = Parsed::default();
    let lines = object_key_lines(content);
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
            let line = lines
                .get(&key_path(&["packages", key]))
                .copied()
                .unwrap_or(1);
            // A link, or anything not resolved from a registry URL (a local
            // directory, a git checkout), is not the published package.
            let resolved = entry.get("resolved").and_then(|r| r.as_str()).unwrap_or("");
            if entry.get("link").and_then(|l| l.as_bool()) == Some(true)
                || (!resolved.is_empty()
                    && is_non_registry(resolved)
                    && !resolved.starts_with("http"))
            {
                out.skipped += 1;
                continue;
            }
            let version = entry.get("version").and_then(|v| v.as_str()).unwrap_or("");
            out.push(ECO, name, version, line);
        }
    } else if let Some(deps) = json.get("dependencies") {
        // v1: a nested tree of `dependencies`.
        walk_v1(&lines, deps, &mut vec!["dependencies"], &mut out);
    }
    Ok(out)
}

/// One level of a v1 `dependencies` tree, at `path` (the keys leading to it,
/// for each entry's own line).
fn walk_v1<'a>(
    lines: &std::collections::HashMap<String, u32>,
    deps: &'a serde_json::Value,
    path: &mut Vec<&'a str>,
    out: &mut Parsed,
) {
    let Some(map) = deps.as_object() else { return };
    for (name, entry) in map {
        let version = entry.get("version").and_then(|v| v.as_str()).unwrap_or("");
        path.push(name);
        let line = lines.get(&key_path(path)).copied().unwrap_or(1);
        // An alias (`"string-width-cjs": {"version": "npm:string-width@4.2.3"}`)
        // installs the real package under another name; that's the one to check.
        match version.strip_prefix("npm:") {
            Some(spec) => {
                let real = package_name(spec);
                let at = spec.get(real.len() + 1..).unwrap_or("");
                out.push(ECO, real, at, line);
            }
            None => out.push(ECO, name, version, line),
        }
        if let Some(nested) = entry.get("dependencies") {
            path.push("dependencies");
            walk_v1(lines, nested, path, out);
            path.pop();
        }
        path.pop();
    }
}

/// `yarn.lock`, classic (v1) or berry (v2+).
pub(super) fn yarn_lock(content: &str) -> Parsed {
    let mut out = Parsed::default();
    let mut entry: Option<(u32, String)> = None;
    let mut version = String::new();
    let mut resolution: Option<String> = None;

    let finish = |entry: &mut Option<(u32, String)>,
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
                        let name = package_name(first);
                        let range = first.get(name.len() + 1..).unwrap_or("");
                        if let Some(target) = range.strip_prefix("npm:") {
                            // An alias (`alias@npm:real@^1`) installs `real`.
                            out.push(ECO, package_name(target), version, line);
                        } else if is_non_registry(range) {
                            out.skipped += 1;
                        } else {
                            out.push(ECO, name, version, line);
                        }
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
    // The first character is skipped, by character, so a scope's leading `@`
    // is not taken for the separator.
    match spec.char_indices().skip(1).find(|&(_, c)| c == '@') {
        Some((i, _)) => &spec[..i],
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

    #[test]
    fn a_v1_alias_is_checked_as_the_real_package() {
        let p = package_lock(
            r#"{"lockfileVersion":1,"dependencies":{
              "string-width-cjs":{"version":"npm:string-width@4.2.3"},
              "@my/alias":{"version":"npm:@scope/real@1.0.0"}}}"#,
        )
        .unwrap();
        let mut got: Vec<(String, String)> = p
            .packages
            .iter()
            .map(|p| (p.name.clone(), p.version.clone()))
            .collect();
        got.sort();
        assert_eq!(
            got,
            [
                ("@scope/real".to_string(), "1.0.0".to_string()),
                ("string-width".to_string(), "4.2.3".to_string())
            ]
        );
    }

    #[test]
    fn local_and_git_packages_are_skipped_not_matched() {
        let lock = r#"{
  "lockfileVersion": 3,
  "packages": {
    "node_modules/ws-lib": { "version": "0.0.0-development", "resolved": "file:../ws" },
    "node_modules/forked": { "version": "1.0.0", "resolved": "git+ssh://git@github.com/x/forked.git#abc" },
    "node_modules/lodash": { "version": "4.17.15", "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz" }
  }
}"#;
        let p = package_lock(lock).unwrap();
        assert_eq!(pairs(&p).len(), 1, "{:?}", pairs(&p));
        assert_eq!(p.packages[0].name, "lodash");
        assert_eq!(p.skipped, 2);

        let yarn = "\"mylib@file:../mylib\":\n  version \"1.0.0\"\n\n\"other@link:../o\":\n  version \"0.0.0\"\n\nlodash@^4.17.0:\n  version \"4.17.15\"\n";
        let p = yarn_lock(yarn);
        assert_eq!(pairs(&p), vec![("lodash".into(), "4.17.15".into(), 7)]);
        assert_eq!(p.skipped, 2);
    }

    #[test]
    fn yarn_aliases_report_the_real_package() {
        let yarn = "\"string-width-cjs@npm:string-width@^4.2.0\", \"string-width@^4.1.0\":\n  version \"4.2.3\"\n";
        let p = yarn_lock(yarn);
        assert_eq!(pairs(&p), vec![("string-width".into(), "4.2.3".into(), 1)]);
    }

    #[test]
    fn unparseable_registry_versions_are_listed() {
        let lock =
            r#"{"lockfileVersion":3,"packages":{"node_modules/x":{"version":"not-a-version"}}}"#;
        let p = package_lock(lock).unwrap();
        assert!(p.packages.is_empty());
        assert_eq!(p.unparsed, vec!["x@not-a-version".to_string()]);
    }

    #[test]
    fn a_large_package_lock_parses_in_linear_time() {
        let mut lock = String::from("{\"lockfileVersion\":3,\"packages\":{\n");
        let n = 20_000;
        for i in 0..n {
            let comma = if i + 1 < n { "," } else { "" };
            lock.push_str(&format!(
                "    \"node_modules/pkg{i}\": {{\n      \"version\": \"1.0.{i}\"\n    }}{comma}\n"
            ));
        }
        lock.push_str("}}\n");
        let start = std::time::Instant::now();
        let p = package_lock(&lock).unwrap();
        assert_eq!(p.packages.len(), n);
        assert_eq!(
            p.packages
                .iter()
                .find(|p| p.name == "pkg19999")
                .unwrap()
                .line,
            2 + 19_999 * 3
        );
        assert!(
            start.elapsed().as_secs_f64() < 3.0,
            "took {:?}",
            start.elapsed()
        );
    }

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
        // A nested copy is reported at its own line, not the top-level one.
        let lines: Vec<_> = pairs(&p)
            .into_iter()
            .map(|(n, v, l)| format!("{n}@{v}:{l}"))
            .collect();
        assert!(lines.contains(&"lodash@3.10.1:11".to_string()), "{lines:?}");
        assert!(lines.contains(&"lodash@4.17.15:5".to_string()), "{lines:?}");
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
                ("lodash".into(), "4.17.15".into(), 9),
            ]
        );
        assert_eq!(
            p.skipped, 1,
            "the file: package is local, not a registry release"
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

    /// A name starting with a multi-byte character must parse, not panic: the
    /// scope check looked past a fixed first byte.
    #[test]
    fn a_non_ascii_first_character_does_not_panic() {
        assert_eq!(package_name("é@1.0.0"), "é");
        assert_eq!(package_name("@é/x@1"), "@é/x");
        let p = pnpm_lock(
            "lockfileVersion: '6.0'\n\npackages:\n\n  /é@1.0.0:\n    resolution: {integrity: x}\n",
        );
        assert_eq!(pairs(&p), vec![("é".into(), "1.0.0".into(), 5)]);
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
