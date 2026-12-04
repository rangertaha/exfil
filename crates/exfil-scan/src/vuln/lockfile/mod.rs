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

mod npm;

/// What a lockfile resolved to.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Parsed {
    /// Registry packages at exact versions.
    pub packages: Vec<Package>,
    /// Entries skipped because they are not registry versions.
    pub skipped: usize,
}

impl Parsed {
    /// Record `name@version` at `line`, or count it as skipped when the
    /// version is not one `eco` can order.
    fn push(&mut self, eco: Ecosystem, name: &str, version: &str, line: u32) {
        if !name.is_empty() && super::version::parses(eco, version) {
            self.packages.push(Package {
                name: name.to_string(),
                version: version.to_string(),
                line,
            });
        } else {
            self.skipped += 1;
        }
    }
}

/// The file name a (possibly virtual) path ends in: `a.tar.gz!pkg/yarn.lock`
/// → `yarn.lock`.
fn file_name(path: &Path) -> &str {
    let s = path.to_str().unwrap_or_default();
    s.rsplit(['/', '\\', '!']).next().unwrap_or(s)
}

/// Which ecosystem's lockfile `path` is, by its file name.
pub fn detect(path: &Path) -> Option<Ecosystem> {
    match file_name(path) {
        "package-lock.json" | "npm-shrinkwrap.json" | "yarn.lock" | "pnpm-lock.yaml" => {
            Some(Ecosystem::Npm)
        }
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
        other => anyhow::bail!("not a supported lockfile: {other}"),
    }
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
        assert_eq!(detect(Path::new("my-yarn.lock.bak")), None);
    }
}
