//! Lockfiles → the exact `(name, version)` pairs a project resolves to.
//!
//! A manifest says what a project accepts (`^4.17.0`); only a lockfile says
//! what it ships (`4.17.15`), which is what advisory ranges match. Each parser
//! is a pure function over the file's text, keeps the 1-based line of every
//! entry, and counts entries whose version is not a registry version
//! (`file:`, `link:`, git, workspace members) instead of guessing.

use std::path::Path;

use anyhow::Result;

use super::{Ecosystem, Package};

mod cargo;
mod composer;
mod dart;
mod golang;
mod hex;
mod maven;
mod npm;
mod nuget;
mod pypi;
mod ruby;
#[cfg(test)]
mod testutil;
mod xml;

/// What a lockfile resolved to.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Parsed {
    /// Registry packages at exact versions.
    pub packages: Vec<Package>,
    /// Entries skipped because they are not registry versions.
    pub skipped: usize,
    /// Registry entries whose version the file doesn't pin, or that can't
    /// be read: meant to be checked, and not checked yet.
    pub unparsed: Vec<Unresolved>,
}

/// A dependency a file names without a version exfil can check, such as a
/// NuGet floating version (`1.0.*`) or a Maven range.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Unresolved {
    /// The package name.
    pub name: String,
    /// What the file says for its version.
    pub spec: String,
    /// 1-based line, or 0 when the file doesn't say.
    pub line: u32,
}

impl Unresolved {
    pub(crate) fn new(name: &str, spec: &str, line: u32) -> Self {
        Self {
            name: name.to_string(),
            spec: spec.to_string(),
            line,
        }
    }
}

impl std::fmt::Display for Unresolved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}@{}", self.name, self.spec)
    }
}

impl Unresolved {
    /// Whether `s` is this as `name@spec`.
    fn is(&self, s: &str) -> bool {
        s.strip_prefix(self.name.as_str())
            .and_then(|rest| rest.strip_prefix('@'))
            == Some(self.spec.as_str())
    }
}

impl PartialEq<String> for Unresolved {
    fn eq(&self, other: &String) -> bool {
        self.is(other)
    }
}

impl PartialEq<&str> for Unresolved {
    fn eq(&self, other: &&str) -> bool {
        self.is(other)
    }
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
            self.unparsed.push(Unresolved::new(name, version, line));
        }
    }
}

/// Whether a version or source specifier points somewhere other than the
/// package registry: a local directory, a link, a VCS checkout, a tarball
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

/// One lockfile format: how it is named, the ecosystem it belongs to, how
/// it is parsed, and the command that upgrades a package in it. Every format
/// is one row of [`LOCKFILES`], so a new one cannot be detected without also
/// being parsed and given its own fix command.
pub(crate) struct Kind {
    /// Whether a file name is this format.
    pub matches: fn(&str) -> bool,
    /// The ecosystem its packages come from.
    pub eco: Ecosystem,
    /// Parse its text.
    pub parse: fn(&str) -> Result<Parsed>,
    /// The command that upgrades `name` to `version`.
    pub fix: fn(&str, &str) -> String,
}

fn is_requirements(n: &str) -> bool {
    n.starts_with("requirements") && n.ends_with(".txt")
}

/// Every lockfile format the scanner reads.
pub(crate) static LOCKFILES: &[Kind] = &[
    Kind {
        matches: |n| n == "package-lock.json" || n == "npm-shrinkwrap.json",
        eco: Ecosystem::Npm,
        parse: npm::package_lock,
        fix: |n, v| format!("npm install {n}@{v}"),
    },
    Kind {
        matches: |n| n == "yarn.lock",
        eco: Ecosystem::Npm,
        parse: |c| Ok(npm::yarn_lock(c)),
        fix: |n, v| format!("yarn add {n}@{v}"),
    },
    Kind {
        matches: |n| n == "pnpm-lock.yaml",
        eco: Ecosystem::Npm,
        parse: |c| Ok(npm::pnpm_lock(c)),
        fix: |n, v| format!("pnpm add {n}@{v}"),
    },
    Kind {
        matches: |n| n == "poetry.lock",
        eco: Ecosystem::PyPI,
        parse: pypi::toml_lock,
        fix: |n, v| format!("poetry add {n}@{v}"),
    },
    Kind {
        matches: |n| n == "uv.lock",
        eco: Ecosystem::PyPI,
        parse: pypi::toml_lock,
        fix: |n, v| format!("uv add {n}=={v}"),
    },
    Kind {
        matches: |n| n == "Pipfile.lock",
        eco: Ecosystem::PyPI,
        parse: pypi::pipfile_lock,
        fix: |n, v| format!("pipenv install {n}=={v}"),
    },
    Kind {
        matches: is_requirements,
        eco: Ecosystem::PyPI,
        parse: |c| Ok(pypi::requirements(c)),
        fix: |n, v| format!("pip install {n}=={v}"),
    },
    Kind {
        matches: |n| n == "Cargo.lock",
        eco: Ecosystem::CratesIo,
        parse: cargo::cargo_lock,
        fix: |n, v| format!("cargo update -p {n} --precise {v}"),
    },
    Kind {
        matches: |n| n == "go.mod",
        eco: Ecosystem::Go,
        parse: |c| Ok(golang::go_mod(c)),
        // OSV writes Go versions without the `v` the go tool requires.
        fix: |n, v| format!("go get {n}@v{}", v.trim_start_matches('v')),
    },
    Kind {
        matches: |n| n == "Gemfile.lock",
        eco: Ecosystem::RubyGems,
        parse: |c| Ok(ruby::gemfile_lock(c)),
        fix: |n, _| format!("bundle update {n}"),
    },
    Kind {
        matches: |n| n == "composer.lock",
        eco: Ecosystem::Packagist,
        parse: composer::composer_lock,
        fix: |n, v| format!("composer require {n}:{v}"),
    },
    Kind {
        matches: |n| n == "pubspec.lock",
        eco: Ecosystem::Pub,
        parse: dart::pubspec_lock,
        fix: |n, v| format!("dart pub upgrade {n} (to {v} or later)"),
    },
    Kind {
        matches: |n| n == "mix.lock",
        eco: Ecosystem::Hex,
        parse: |c| Ok(hex::mix_lock(c)),
        fix: |n, v| format!("mix deps.update {n} (to {v} or later)"),
    },
    Kind {
        matches: |n| n == "packages.lock.json",
        eco: Ecosystem::NuGet,
        parse: nuget::packages_lock,
        fix: |n, v| format!("dotnet add package {n} --version {v}"),
    },
    Kind {
        matches: |n| n == "packages.config",
        eco: Ecosystem::NuGet,
        parse: |c| Ok(nuget::packages_config(c)),
        fix: |n, v| format!("dotnet add package {n} --version {v}"),
    },
    Kind {
        // C#, VB and F# projects all use <PackageReference> the same way.
        matches: |n| n.ends_with(".csproj") || n.ends_with(".vbproj") || n.ends_with(".fsproj"),
        eco: Ecosystem::NuGet,
        parse: |c| Ok(nuget::csproj(c)),
        fix: |n, v| format!("dotnet add package {n} --version {v}"),
    },
    Kind {
        matches: |n| n.eq_ignore_ascii_case("Directory.Packages.props"),
        eco: Ecosystem::NuGet,
        parse: |c| Ok(nuget::package_versions(c)),
        fix: |n, v| format!("dotnet add package {n} --version {v}"),
    },
    Kind {
        matches: |n| n == "gradle.lockfile",
        eco: Ecosystem::Maven,
        parse: |c| Ok(maven::gradle_lockfile(c)),
        fix: |n, v| format!("set {n} to {v}, then ./gradlew dependencies --write-locks"),
    },
    Kind {
        matches: |n| n == "pom.xml",
        eco: Ecosystem::Maven,
        parse: |c| Ok(maven::pom_xml(c)),
        fix: |n, v| format!("mvn versions:use-dep-version -Dincludes={n} -DdepVersion={v}"),
    },
    Kind {
        matches: |n| n.ends_with(".versions.toml"),
        eco: Ecosystem::Maven,
        parse: maven::version_catalog,
        fix: |n, v| format!("set {n} to {v} in the version catalog"),
    },
    Kind {
        matches: |n| n == "build.gradle" || n == "build.gradle.kts",
        eco: Ecosystem::Maven,
        parse: |c| Ok(maven::build_gradle(c)),
        fix: |n, v| format!("set {n} to {v} in the build script"),
    },
];

/// Directories that hold installed packages. A lockfile or manifest inside
/// one came with a package (`node_modules/psl/yarn.lock`) and describes how
/// its authors built it, not what's installed, so it isn't read as one.
const INSTALLED: &[&str] = &[
    "node_modules",
    "bower_components",
    "jspm_packages",
    "site-packages",
    "dist-packages",
];

/// The same for package managers whose directory name alone is too common:
/// Go's module cache, Cargo's registry and git checkouts, and installed gems.
const INSTALLED_PAIRS: &[[&str; 2]] = &[
    ["pkg", "mod"],
    ["registry", "src"],
    ["git", "checkouts"],
    ["bundle", "gems"],
];

/// Whether `path` is inside an installed package. Archive and image entries
/// (`image.tar!usr/lib/node_modules/…`) count too.
pub fn installed(path: &str) -> bool {
    let parts: Vec<&str> = path.split(['/', '\\', '!']).collect();
    parts.iter().any(|part| INSTALLED.contains(part))
        || parts.windows(2).any(|w| {
            INSTALLED_PAIRS.iter().any(|p| w == p)
                // Gems install under the Ruby version: `…/ruby/3.2.0/gems/…`.
                || (w[1] == "gems"
                    && w[0].starts_with(|c: char| c.is_ascii_digit())
                    && w[0].chars().all(|c| c.is_ascii_digit() || c == '.'))
        })
}

/// The lockfile format `path` is, by its file name.
pub(crate) fn kind_for(path: &Path) -> Option<&'static Kind> {
    if installed(&path.to_string_lossy()) {
        return None;
    }
    let name = file_name(path);
    LOCKFILES.iter().find(|k| (k.matches)(name))
}

/// Which ecosystem's lockfile `path` is, by its file name.
pub fn detect(path: &Path) -> Option<Ecosystem> {
    kind_for(path).map(|k| k.eco)
}

/// [`parse`], then resolve what the file leaves to the registry from the
/// versions `versions` has for it: NuGet floating versions and ranges. What
/// the cache can't settle stays in [`Parsed::unparsed`].
pub fn parse_resolved(
    eco: Ecosystem,
    path: &Path,
    content: &str,
    versions: &crate::versions::Cache,
) -> Result<Parsed> {
    let mut parsed = parse(eco, path, content)?;
    if eco != Ecosystem::NuGet {
        return Ok(parsed);
    }
    let mut still = Vec::new();
    for u in std::mem::take(&mut parsed.unparsed) {
        match versions
            .get(eco, &u.name)
            .and_then(|listed| nuget::pick(&u.spec, listed))
        {
            Some(version) => parsed.packages.push(Package {
                name: u.name,
                version,
                line: u.line,
            }),
            None => still.push(u),
        }
    }
    parsed.unparsed = still;
    Ok(parsed)
}

/// Parse the lockfile at `path` (already detected as `eco`).
pub fn parse(eco: Ecosystem, path: &Path, content: &str) -> Result<Parsed> {
    let _ = eco;
    match kind_for(path) {
        Some(k) => (k.parse)(content),
        None => anyhow::bail!("not a supported lockfile: {}", file_name(path)),
    }
}

/// A lockfile's lines, split once, for locating entries in order.
pub(super) struct Lines<'a> {
    content: &'a str,
    lines: Vec<&'a str>,
}

impl<'a> Lines<'a> {
    pub(super) fn new(content: &'a str) -> Self {
        Self {
            content,
            lines: content.lines().collect(),
        }
    }

    /// 1-based line of the first line after line `after` that starts (past
    /// indentation) with `needle`; falls back to the first line anywhere
    /// containing it, then to 1. Passing the previous entry's line as `after`
    /// gives a repeated name (same crate, two versions) its own line and keeps
    /// the whole walk to one pass over the file.
    pub(super) fn after(&self, needle: &str, after: u32) -> u32 {
        self.lines
            .iter()
            .enumerate()
            .skip(after as usize)
            // At the start of the line: an entry's own `name = "x"` key, not
            // a mention inside another entry's inline dependency table.
            .find(|(_, l)| l.trim_start().starts_with(needle))
            .map_or_else(|| line_of(self.content, needle), |(i, _)| i as u32 + 1)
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
        assert_eq!(detect(Path::new("app/pubspec.lock")), Some(Ecosystem::Pub));
        assert_eq!(detect(Path::new("mix.lock")), Some(Ecosystem::Hex));
        // NuGet: lockfile, legacy config, and C#/VB/F# project files.
        assert_eq!(
            detect(Path::new("src/App/packages.lock.json")),
            Some(Ecosystem::NuGet)
        );
        assert_eq!(detect(Path::new("packages.config")), Some(Ecosystem::NuGet));
        assert_eq!(
            detect(Path::new("src/App/App.csproj")),
            Some(Ecosystem::NuGet)
        );
        assert_eq!(detect(Path::new("App.vbproj")), Some(Ecosystem::NuGet));
        assert_eq!(detect(Path::new("App.fsproj")), Some(Ecosystem::NuGet));
        assert_eq!(
            detect(Path::new("Directory.Packages.props")),
            Some(Ecosystem::NuGet)
        );
        assert_eq!(detect(Path::new("Directory.Build.props")), None);
        // Java: Gradle lockfile, Maven pom, Gradle build scripts.
        assert_eq!(detect(Path::new("gradle.lockfile")), Some(Ecosystem::Maven));
        assert_eq!(detect(Path::new("app/pom.xml")), Some(Ecosystem::Maven));
        assert_eq!(detect(Path::new("build.gradle")), Some(Ecosystem::Maven));
        assert_eq!(
            detect(Path::new("build.gradle.kts")),
            Some(Ecosystem::Maven)
        );
        assert_eq!(detect(Path::new("my-yarn.lock.bak")), None);
    }

    /// Locating each entry's line walks forward from the last one, so a
    /// lockfile with tens of thousands of packages parses in linear time.
    #[test]
    fn a_large_cargo_lock_parses_quickly() {
        let mut lock = String::from("version = 3\n");
        for i in 0..20_000 {
            lock.push_str(&format!(
                "\n[[package]]\nname = \"crate{i}\"\nversion = \"1.0.{i}\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n"
            ));
        }
        let t = std::time::Instant::now();
        let p = parse(Ecosystem::CratesIo, Path::new("Cargo.lock"), &lock).unwrap();
        assert_eq!(p.packages.len(), 20_000);
        assert_eq!(p.packages[19_999].line, 5 * 19_999 + 4);
        assert!(t.elapsed().as_secs() < 3, "took {:?}", t.elapsed());
    }

    /// Each format's fix command uses its own tool.
    #[test]
    fn every_lockfile_has_its_own_fix_command() {
        for (file, want) in [
            ("package-lock.json", "npm install a@1"),
            ("npm-shrinkwrap.json", "npm install a@1"),
            ("yarn.lock", "yarn add a@1"),
            ("pnpm-lock.yaml", "pnpm add a@1"),
            ("poetry.lock", "poetry add a@1"),
            ("uv.lock", "uv add a==1"),
            ("Pipfile.lock", "pipenv install a==1"),
            ("requirements-dev.txt", "pip install a==1"),
            ("Cargo.lock", "cargo update -p a --precise 1"),
            ("go.mod", "go get a@v1"),
            ("Gemfile.lock", "bundle update a"),
            ("composer.lock", "composer require a:1"),
        ] {
            let k = kind_for(Path::new(file)).expect(file);
            assert_eq!((k.fix)("a", "1"), want, "{file}");
        }
    }

    /// Go versions carry a `v`; OSV writes Go fixes without one, and
    /// `go get x@0.17.0` is refused as an invalid version.
    #[test]
    fn go_fix_commands_keep_a_single_v() {
        let k = kind_for(Path::new("go.mod")).unwrap();
        assert_eq!(
            (k.fix)("golang.org/x/net", "0.17.0"),
            "go get golang.org/x/net@v0.17.0"
        );
        assert_eq!(
            (k.fix)("golang.org/x/net", "v0.17.0"),
            "go get golang.org/x/net@v0.17.0"
        );
    }
    #[test]
    fn lockfiles_that_came_with_an_installed_package_are_not_read() {
        for path in [
            "usr/local/lib/node_modules/npm/docs/package-lock.json",
            "app/node_modules/psl/yarn.lock",
            "image.tar!usr/lib/python3/dist-packages/x/requirements.txt",
            "C:\\app\\node_modules\\a\\package-lock.json",
            "root/go/pkg/mod/github.com/x/y@v1.2.3/go.mod",
            "usr/local/cargo/registry/src/index.crates.io-1/ripgrep-14.1.0/Cargo.lock",
            "usr/local/bundle/gems/foo-1.0/Gemfile.lock",
            "app/vendor/bundle/ruby/3.2.0/gems/foo-1.0/Gemfile.lock",
        ] {
            assert_eq!(detect(Path::new(path)), None, "{path}");
        }
        assert_eq!(
            detect(Path::new("app/package-lock.json")),
            Some(Ecosystem::Npm)
        );
        // A project's own directories with those names are still read.
        assert_eq!(
            detect(Path::new("gems/mine/Gemfile.lock")),
            Some(Ecosystem::RubyGems)
        );
        assert_eq!(detect(Path::new("mod/go.mod")), Some(Ecosystem::Go));
    }
}
