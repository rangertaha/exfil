//! Lockfiles → the exact `(name, version)` pairs a project resolves to.
//!
//! A manifest says what a project *accepts* (`^4.17.0`); only a lockfile says
//! what it *ships* (`4.17.15`), and only the latter can be matched against an
//! advisory's ranges. Each parser here is a pure function over the file's
//! text, keeps the 1-based line of every entry for the finding's location, and
//! counts — rather than guesses at — entries whose version is not a registry
//! version (`file:`, `link:`, git, workspace members).

use std::path::Path;

use anyhow::Result;

use super::{Ecosystem, Package};

mod cargo;
mod composer;
mod golang;
mod npm;
mod pypi;
mod ruby;
#[cfg(test)]
mod testutil;

/// What a lockfile resolved to.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Parsed {
    /// Registry packages at exact versions.
    pub packages: Vec<Package>,
    /// Entries skipped because they are not registry versions.
    pub skipped: usize,
    /// Registry entries whose version could not be read (`name@version`):
    /// these were meant to be checked and were not.
    pub unparsed: Vec<String>,
}

impl Parsed {
    /// Record `name@version` at `line`, or count it as skipped when the
    /// version is not one `eco` can order.
    fn push(&mut self, eco: Ecosystem, name: &str, version: &str, line: u32) {
        if name.is_empty() || version.is_empty() || is_non_registry(version) {
            self.skipped += 1;
        } else if super::version::parses(eco, version) {
            self.packages.push(Package {
                name: name.to_string(),
                version: version.to_string(),
                line,
            });
        } else {
            self.unparsed.push(format!("{name}@{version}"));
        }
    }
}

/// Whether a version or source specifier points somewhere other than the
/// package registry — a local directory, a link, a VCS checkout, a tarball
/// URL, a workspace member, an alias. Such entries are not the published
/// package of that name, so no advisory about it applies.
pub(crate) fn is_non_registry(spec: &str) -> bool {
    const PREFIXES: [&str; 11] = [
        "file:",
        "link:",
        "portal:",
        "workspace:",
        "git",
        "github:",
        "gitlab:",
        "bitbucket:",
        "http:",
        "https:",
        "npm:",
    ];
    let spec = spec.trim();
    PREFIXES.iter().any(|p| spec.starts_with(p)) || spec.starts_with('.') || spec.starts_with('/')
}

/// For each JSON object key whose value is an object (`"key": {`), the
/// 1-based line of the key, keyed by the path of keys leading to it joined
/// with `\n` (`dependencies\na\ndependencies\nlodash`), so the same name
/// nested in two places, or listed in two sections, keeps two lines.
///
/// One linear pass that follows strings, escapes and nesting, so it holds for
/// a minified file as well as a pretty-printed one. The content must already
/// have parsed as JSON; this only locates what the parser found.
fn object_key_lines(content: &str) -> std::collections::HashMap<String, u32> {
    let bytes = content.as_bytes();
    let mut map = std::collections::HashMap::new();
    // One frame per open object or array: the key it is the value of, if any.
    let mut open: Vec<Option<&str>> = Vec::new();
    // The key just read, waiting for its value, and the line it was on.
    let mut pending: Option<(&str, u32)> = None;
    let mut line = 1u32;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\n' => line += 1,
            b'"' => {
                let start = i + 1;
                let mut j = start;
                while j < bytes.len() && bytes[j] != b'"' {
                    j += if bytes[j] == b'\\' { 2 } else { 1 };
                }
                let text = &content[start..j.min(bytes.len())];
                let mut k = j + 1;
                while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                    k += 1;
                }
                if bytes.get(k) == Some(&b':') {
                    pending = Some((text, line));
                }
                i = j;
            }
            b'{' => {
                let key = pending.take();
                open.push(key.map(|(k, _)| k));
                if let Some((_, at)) = key {
                    let named: Vec<&str> = open.iter().flatten().copied().collect();
                    map.entry(key_path(&named)).or_insert(at);
                }
            }
            b'[' => open.push(pending.take().map(|(k, _)| k)),
            b'}' | b']' => {
                open.pop();
            }
            b',' => pending = None,
            _ => {}
        }
        i += 1;
    }
    map
}

/// The [`object_key_lines`] key for a path of object keys.
fn key_path(keys: &[&str]) -> String {
    keys.join("\n")
}

/// The file name a (possibly virtual) path ends in: `a.tar.gz!pkg/yarn.lock`
/// → `yarn.lock`.
pub(crate) fn file_name(path: &Path) -> &str {
    let s = path.to_str().unwrap_or_default();
    s.rsplit(['/', '\\', '!']).next().unwrap_or(s)
}

/// Which ecosystem's lockfile `path` is, by its file name.
pub fn detect(path: &Path) -> Option<Ecosystem> {
    match file_name(path) {
        "package-lock.json" | "npm-shrinkwrap.json" | "yarn.lock" | "pnpm-lock.yaml" => {
            Some(Ecosystem::Npm)
        }
        "poetry.lock" | "Pipfile.lock" | "uv.lock" => Some(Ecosystem::PyPI),
        n if n.starts_with("requirements") && n.ends_with(".txt") => Some(Ecosystem::PyPI),
        "Cargo.lock" => Some(Ecosystem::CratesIo),
        "go.mod" => Some(Ecosystem::Go),
        "Gemfile.lock" => Some(Ecosystem::RubyGems),
        "composer.lock" => Some(Ecosystem::Packagist),
        _ => None,
    }
}

/// Parse the lockfile at `path` (already detected as `eco`).
pub fn parse(eco: Ecosystem, path: &Path, content: &str) -> Result<Parsed> {
    let _ = eco;
    match file_name(path) {
        "package-lock.json" | "npm-shrinkwrap.json" => npm::package_lock(content),
        "yarn.lock" => Ok(npm::yarn_lock(content)),
        "pnpm-lock.yaml" => Ok(npm::pnpm_lock(content)),
        "poetry.lock" | "uv.lock" => pypi::toml_lock(content),
        "Pipfile.lock" => pypi::pipfile_lock(content),
        n if n.starts_with("requirements") && n.ends_with(".txt") => {
            Ok(pypi::requirements(content))
        }
        "Cargo.lock" => cargo::cargo_lock(content),
        "go.mod" => Ok(golang::go_mod(content)),
        "Gemfile.lock" => Ok(ruby::gemfile_lock(content)),
        "composer.lock" => composer::composer_lock(content),
        other => anyhow::bail!("not a supported lockfile: {other}"),
    }
}

/// 1-based line of the first line after line `after` containing `needle`;
/// falls back to the first anywhere, then to 1. Walking a lockfile's entries
/// in order with the previous entry's line as `after` gives a repeated name
/// (the same crate at two versions) each its own line.
fn line_after(content: &str, needle: &str, after: u32) -> u32 {
    content
        .lines()
        .enumerate()
        .skip(after as usize)
        // At the start of the line: an entry's own `name = "x"` key, not a
        // mention inside another entry's inline dependency table.
        .find(|(_, l)| l.trim_start().starts_with(needle))
        .map_or_else(|| line_of(content, needle), |(i, _)| i as u32 + 1)
}

/// 1-based line of the first line containing `needle`, or 1.
fn line_of(content: &str, needle: &str) -> u32 {
    content
        .lines()
        .position(|l| l.contains(needle))
        .map_or(1, |i| i as u32 + 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_by_file_name_including_virtual_paths() {
        assert_eq!(
            detect(Path::new("a/package-lock.json")),
            Some(Ecosystem::Npm)
        );
        assert_eq!(
            detect(Path::new("dist.tar.gz!app/package-lock.json")),
            Some(Ecosystem::Npm)
        );
        assert_eq!(detect(Path::new("x/pnpm-lock.yaml")), Some(Ecosystem::Npm));
        assert_eq!(detect(Path::new("package.json")), None);
        assert_eq!(
            detect(Path::new("requirements-dev.txt")),
            Some(Ecosystem::PyPI)
        );
        assert_eq!(detect(Path::new("Cargo.lock")), Some(Ecosystem::CratesIo));
        assert_eq!(detect(Path::new("Cargo.toml")), None);
        assert_eq!(detect(Path::new("go.mod")), Some(Ecosystem::Go));
        assert_eq!(detect(Path::new("go.sum")), None);
        assert_eq!(detect(Path::new("Gemfile.lock")), Some(Ecosystem::RubyGems));
        assert_eq!(
            detect(Path::new("composer.lock")),
            Some(Ecosystem::Packagist)
        );
        assert_eq!(detect(Path::new("my-yarn.lock.bak")), None);
    }
}
