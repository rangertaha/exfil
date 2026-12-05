//! Python: `poetry.lock`, `uv.lock`, `Pipfile.lock`, `requirements*.txt`.

use anyhow::{Context, Result};

use super::{key_path, object_key_lines, Lines, Parsed};
use crate::vuln::Ecosystem;

const ECO: Ecosystem = Ecosystem::PyPI;

/// `poetry.lock` and `uv.lock`: `[[package]]` tables with `name`/`version`.
pub(super) fn toml_lock(content: &str) -> Result<Parsed> {
    let doc: toml::Value = toml::from_str(content).context("lockfile is not valid TOML")?;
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
        // uv: the project itself and workspace members are editable or
        // virtual sources, not PyPI releases.
        let local = pkg
            .get("source")
            .and_then(|s| s.as_table())
            .is_some_and(|s| {
                // poetry: `[package.source] type = "git" | "directory" | ...`
                matches!(
                    s.get("type").and_then(|t| t.as_str()),
                    Some("git" | "directory" | "file" | "url")
                ) || s.contains_key("editable")
                    || s.contains_key("virtual")
                    || s.contains_key("path")
                    || s.contains_key("directory")
                    || s.contains_key("git")
            });
        if local {
            out.skipped += 1;
        } else {
            out.push(ECO, name, version, cursor);
        }
    }
    Ok(out)
}

/// `Pipfile.lock`: `default` and `develop` maps of `"==x.y"` pins.
pub(super) fn pipfile_lock(content: &str) -> Result<Parsed> {
    let json: serde_json::Value =
        serde_json::from_str(content).context("Pipfile.lock is not valid JSON")?;
    let mut out = Parsed::default();
    let lines = object_key_lines(content);
    for section in ["default", "develop"] {
        let Some(map) = json.get(section).and_then(|s| s.as_object()) else {
            continue;
        };
        for (name, entry) in map {
            let version = entry.get("version").and_then(|v| v.as_str()).unwrap_or("");
            let line = lines.get(&key_path(&[section, name])).copied().unwrap_or(1);
            out.push(ECO, name, version.strip_prefix("==").unwrap_or(""), line);
        }
    }
    Ok(out)
}

/// `requirements*.txt`: only exact `==` pins name a version. Ranges, includes
/// (`-r`), options and VCS/editable lines say nothing about what is installed
/// and are left out entirely rather than counted.
pub(super) fn requirements(content: &str) -> Parsed {
    let mut out = Parsed::default();
    for (i, raw) in content.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or("");
        let line = line.split(';').next().unwrap_or("").trim();
        // Options, includes and `--hash` continuation lines.
        if line.is_empty() || line.starts_with('-') {
            continue;
        }
        let Some((name, rest)) = line.split_once("==") else {
            continue;
        };
        if rest.starts_with('=') {
            continue; // `===` arbitrary equality: not a comparable version
        }
        // The version ends at whitespace or a line continuation, before any
        // `--hash=` options on the same line.
        let version = rest
            .trim_start()
            .split(|c: char| c.is_whitespace() || c == '\\')
            .next()
            .unwrap_or("");
        let name = name.split('[').next().unwrap_or("").trim();
        out.push(ECO, name, version, i as u32 + 1);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::super::testutil::entries;
    use super::*;

    /// pip accepts spaces around `==`.
    #[test]
    fn requirements_pins_may_space_their_operator() {
        let p = requirements("requests == 2.19.0\nDjango[argon2] ==1.11.0\n");
        assert_eq!(entries(&p), vec!["Django@1.11.0:2", "requests@2.19.0:1"]);
    }

    #[test]
    fn requirements_with_hashes_continuations_and_tabs() {
        let txt = "requests==2.31.0 \\\n    --hash=sha256:abc \\\n    --hash=sha256:def\nurllib3==1.26.5 --hash=sha256:x\nflask==2.0.0\t# pinned\n";
        let p = requirements(txt);
        assert_eq!(
            entries(&p),
            vec!["flask@2.0.0:5", "requests@2.31.0:1", "urllib3@1.26.5:4"]
        );
        assert!(p.unparsed.is_empty(), "{:?}", p.unparsed);
    }

    #[test]
    fn poetry_git_and_directory_sources_are_skipped() {
        let lock = "[[package]]\nname = \"mine\"\nversion = \"1.0.0\"\n\n[package.source]\ntype = \"git\"\nurl = \"https://github.com/x/mine\"\n\n[[package]]\nname = \"local\"\nversion = \"0.1.0\"\n\n[package.source]\ntype = \"directory\"\nurl = \"../local\"\n\n[[package]]\nname = \"requests\"\nversion = \"2.31.0\"\n";
        let p = toml_lock(lock).unwrap();
        assert_eq!(entries(&p), vec!["requests@2.31.0:18"]);
        assert_eq!(p.skipped, 2);
    }

    #[test]
    fn poetry_lock_packages() {
        let lock = "[[package]]\nname = \"requests\"\nversion = \"2.31.0\"\ndescription = \"x\"\n\n[[package]]\nname = \"Django\"\nversion = \"4.2\"\n\n[metadata]\nlock-version = \"2.0\"\n";
        let p = toml_lock(lock).unwrap();
        assert_eq!(entries(&p), vec!["Django@4.2:7", "requests@2.31.0:2"]);
    }

    /// A uv.lock dependency is an inline table, `{ name = "urllib3" }`: the
    /// package's line is its own `name = ` line, not a mention in another's
    /// dependency list.
    #[test]
    fn uv_lock_lines_skip_inline_dependency_tables() {
        let lock = "version = 1\n\n[[package]]\nname = \"requests\"\nversion = \"2.0\"\nsource = { registry = \"https://pypi.org/simple\" }\ndependencies = [\n    { name = \"urllib3\" },\n]\n\n[[package]]\nname = \"urllib3\"\nversion = \"1.26.5\"\nsource = { registry = \"https://pypi.org/simple\" }\n";
        let p = toml_lock(lock).unwrap();
        assert_eq!(entries(&p), vec!["requests@2.0:4", "urllib3@1.26.5:12"]);
    }

    #[test]
    fn uv_lock_skips_the_project_itself() {
        let lock = "version = 1\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = { editable = \".\" }\n\n[[package]]\nname = \"tool\"\nversion = \"1.0\"\nsource = { virtual = \"tools\" }\n\n[[package]]\nname = \"urllib3\"\nversion = \"1.26.5\"\nsource = { registry = \"https://pypi.org/simple\" }\n";
        let p = toml_lock(lock).unwrap();
        assert_eq!(entries(&p), vec!["urllib3@1.26.5:14"]);
        assert_eq!(p.skipped, 2);
    }

    #[test]
    fn pipfile_lock_lines_are_per_section() {
        let lock = "{\n  \"default\": {\n    \"six\": {\n      \"version\": \"==1.0\"\n    }\n  },\n  \"develop\": {\n    \"six\": {\n      \"version\": \"==2.0\"\n    }\n  }\n}";
        let p = pipfile_lock(lock).unwrap();
        assert_eq!(entries(&p), vec!["six@1.0:3", "six@2.0:8"]);
    }

    #[test]
    fn pipfile_lock_reads_both_sections() {
        let lock = r#"{
    "_meta": {"hash": {"sha256": "x"}},
    "default": {
        "requests": {
            "version": "==2.31.0"
        }
    },
    "develop": {
        "pytest": {
            "version": "==7.0.0"
        },
        "localpkg": {
            "path": "."
        }
    }
}"#;
        let p = pipfile_lock(lock).unwrap();
        assert_eq!(entries(&p), vec!["pytest@7.0.0:9", "requests@2.31.0:4"]);
        assert_eq!(p.skipped, 1);
    }

    #[test]
    fn requirements_reads_exact_pins_only() {
        let txt = "# deps\nrequests==2.31.0\nflask>=2\n-e git+https://github.com/x/y#egg=y\nDjango[argon2]==4.2  # web\nurllib3==1.26.5 ; python_version < \"3.8\"\n-r other.txt\n";
        let p = requirements(txt);
        assert_eq!(
            entries(&p),
            vec!["Django@4.2:5", "requests@2.31.0:2", "urllib3@1.26.5:6"]
        );
    }
}
