//! Java dependency files, matched against the OSV `Maven` ecosystem (keyed by
//! `groupId:artifactId`):
//!
//! - `gradle.lockfile`: Gradle's lock file, the only reliable source of
//!   exact resolved versions (`group:artifact:version=configs`).
//! - `pom.xml`: Maven's manifest. `${property}` versions are resolved from
//!   `<properties>` and `project.version`, and a dependency without a version
//!   takes it from the same file's `<dependencyManagement>`. What still isn't
//!   resolved (a property or managed version from a parent POM) is listed as
//!   unparsed.
//! - `build.gradle` / `build.gradle.kts`: a build script, not a lockfile.
//!   `"group:artifact:version"` strings and the `group: …, name: …,
//!   version: …` map form are read best-effort, with `$var` and `${var}`
//!   filled in from simple assignments in the same file.
//! - `*.versions.toml`: a Gradle version catalog, whose `[libraries]` are what
//!   the `libs.*` aliases in build scripts point at.
//!
//! Maven's `ComparableVersion` orders almost any string, so unlike the other
//! ecosystems [`Parsed::push`] would accept a `${property}` or a range as a
//! version. Each parser here sends those to `unparsed` first.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::LazyLock;

use anyhow::{Context, Result};
use regex::Regex;

use super::xml;
use super::{Parsed, Unresolved};
use crate::vuln::Ecosystem;

const ECO: Ecosystem = Ecosystem::Maven;

/// Record `group:artifact@version`, routing a non-literal version (a property
/// placeholder or a version range, not a single resolved version) to
/// `unparsed` rather than letting it pass as a package version.
fn push_maven(out: &mut Parsed, name: &str, version: &str, line: u32) {
    // Gradle's `@jar` artifact type and `!!` strict marker aren't part of
    // the version.
    let version = version.trim();
    let version = version.split_once('@').map_or(version, |(v, _)| v);
    let version = version.strip_suffix("!!").unwrap_or(version).trim();
    if version.is_empty() {
        return;
    }
    if name.contains('$')
        || version.contains('$')
        || version.starts_with(['[', '('])
        || dynamic(version)
    {
        out.unparsed.push(Unresolved::new(name, version, line));
    } else {
        out.push(ECO, name, version, line);
    }
}

/// A version the build tool resolves at build time: Maven's `LATEST` and
/// `RELEASE`, Gradle's `+`, `1.+` and `latest.release`.
fn dynamic(version: &str) -> bool {
    version.contains('+')
        || version.eq_ignore_ascii_case("latest")
        || version.eq_ignore_ascii_case("release")
        || version.starts_with("latest.")
}

/// `gradle.lockfile`: `group:artifact:version=configurations` per line.
pub(super) fn gradle_lockfile(content: &str) -> Parsed {
    let mut out = Parsed::default();
    for (i, raw) in content.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("empty=") {
            continue;
        }
        let coord = line.split('=').next().unwrap_or(line);
        let parts: Vec<&str> = coord.split(':').collect();
        if let [group, artifact, version] = parts[..] {
            if !group.is_empty() && !artifact.is_empty() {
                push_maven(
                    &mut out,
                    &format!("{group}:{artifact}"),
                    version,
                    i as u32 + 1,
                );
            }
        }
    }
    out
}

/// One `<dependency>` block in a pom.
#[derive(Default)]
struct PomDep {
    group: Option<String>,
    artifact: Option<String>,
    version: Option<(String, u32)>,
    classifier: Option<String>,
    managed: bool,
    line: u32,
}

/// `pom.xml`: each `<dependency>`, with properties and managed versions
/// resolved from the same file.
pub(super) fn pom_xml(content: &str) -> Parsed {
    let leaves = xml::leaves(content);
    let mut props: HashMap<String, String> = HashMap::new();
    let mut deps: BTreeMap<usize, PomDep> = BTreeMap::new();
    for leaf in &leaves {
        let top = |tail: &[&str]| {
            leaf.path.len() == tail.len() + 1
                && leaf.path[0] == "project"
                && leaf.path[1..].iter().zip(tail).all(|(a, b)| a == b)
        };
        if leaf.ancestor(1) == Some("properties") && leaf.path.len() == 3 {
            props.insert(leaf.path[2].clone(), leaf.text.clone());
        }
        for (tail, key) in [
            (&["version"][..], "project.version"),
            (&["groupId"], "project.groupId"),
            (&["artifactId"], "project.artifactId"),
            (&["parent", "version"], "project.parent.version"),
            (&["parent", "groupId"], "project.parent.groupId"),
        ] {
            if top(tail) {
                props.insert(key.to_string(), leaf.text.clone());
            }
        }
        if leaf.ancestor(1) != Some("dependency") {
            continue;
        }
        let Some(id) = leaf.ancestor_id(1) else {
            continue;
        };
        let dep = deps.entry(id).or_insert_with(|| PomDep {
            managed: leaf.under("dependencyManagement"),
            line: leaf.line,
            ..PomDep::default()
        });
        let text = leaf.text.clone();
        match leaf.path.last().map(String::as_str) {
            Some("groupId") => dep.group = Some(text),
            Some("artifactId") => dep.artifact = Some(text),
            Some("version") => dep.version = Some((text, leaf.line)),
            Some("classifier") => dep.classifier = Some(text),
            _ => {}
        }
    }
    // A module inherits its parent's group and version when it doesn't set
    // its own.
    for (own, parent) in [
        ("project.version", "project.parent.version"),
        ("project.groupId", "project.parent.groupId"),
    ] {
        if !props.contains_key(own) {
            if let Some(v) = props.get(parent).cloned() {
                props.insert(own.into(), v);
            }
        }
    }
    if let Some(v) = props.get("project.version").cloned() {
        // `${version}` and `${pom.version}` are old spellings Maven still reads.
        props.entry("version".into()).or_insert(v.clone());
        props.entry("pom.version".into()).or_insert(v);
    }

    let resolve = |s: &str| interpolate(s, &props);
    let mut managed: HashMap<(String, String), String> = HashMap::new();
    for d in deps.values().filter(|d| d.managed) {
        if let (Some(g), Some(a), Some((v, _))) = (&d.group, &d.artifact, &d.version) {
            managed.insert((resolve(g), resolve(a)), resolve(v));
        }
    }

    let mut out = Parsed::default();
    let mut seen = HashSet::new();
    for d in deps.values() {
        let (Some(g), Some(a)) = (&d.group, &d.artifact) else {
            continue;
        };
        let (g, a) = (resolve(g), resolve(a));
        let name = format!("{g}:{a}");
        let (version, line) = match &d.version {
            Some((v, l)) => (resolve(v), *l),
            None => match managed.get(&(g.clone(), a.clone())) {
                Some(v) => (v.clone(), d.line),
                None => {
                    // Managed by a parent POM this file doesn't include.
                    out.unparsed
                        .push(Unresolved::new(&name, "(managed)", d.line));
                    continue;
                }
            },
        };
        // A managed entry and the dependency that uses it are one package,
        // but the same artifact with two classifiers is two.
        if seen.insert((name.clone(), d.classifier.clone(), version.clone())) {
            push_maven(&mut out, &name, &version, line);
        }
    }
    out
}

/// Replace each `${key}` in `s` from `props`, following properties that
/// point at other properties. An unknown key is left as it is.
fn interpolate(s: &str, props: &HashMap<String, String>) -> String {
    let mut out = s.to_string();
    // A few rounds cover chained properties without looping on a cycle.
    for _ in 0..8 {
        let Some(start) = out.find("${") else { break };
        let Some(len) = out[start..].find('}') else {
            break;
        };
        let key = &out[start + 2..start + len];
        let Some(value) = props.get(key) else {
            // Leave it, and anything after it, for unparsed.
            break;
        };
        out = format!("{}{value}{}", &out[..start], &out[start + len + 1..]);
    }
    out
}

/// `build.gradle` / `build.gradle.kts`: `"group:artifact:version"` strings
/// and the `group: …, name: …, version: …` map form, read best-effort.
pub(super) fn build_gradle(content: &str) -> Parsed {
    let vars = gradle_vars(content);
    let fill = |s: &str| gradle_interpolate(s, &vars);
    let mut out = Parsed::default();
    for (i, line) in content.lines().enumerate() {
        let ln = i as u32 + 1;
        if let Some((g, a, v)) = map_form(line) {
            push_maven(&mut out, &format!("{g}:{a}"), &fill(v), ln);
            continue;
        }
        for tok in quoted_tokens(line) {
            let parts: Vec<&str> = tok.split(':').collect();
            // `g:a:v`, or `g:a:v:classifier`.
            if let [group, artifact, version, ..] = parts[..] {
                if parts.len() <= 4
                    && !group.is_empty()
                    && !artifact.is_empty()
                    && !group.contains(' ')
                {
                    push_maven(&mut out, &format!("{group}:{artifact}"), &fill(version), ln);
                }
            }
        }
    }
    out
}

/// `group: 'g', name: 'a', version: 'v'` (Groovy) or `group = "g", name =
/// "a", version = "v"` (Kotlin) on one line.
fn map_form(line: &str) -> Option<(&str, &str, &str)> {
    static FIELD: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"\b(group|name|version)\s*[:=]\s*["']([^"']*)["']"#).unwrap()
    });
    let (mut g, mut a, mut v) = (None, None, None);
    for c in FIELD.captures_iter(line) {
        let value = c.get(2)?.as_str();
        match &c[1] {
            "group" => g = Some(value),
            "name" => a = Some(value),
            _ => v = Some(value),
        }
    }
    Some((g?, a?, v?))
}

/// Simple string assignments in a build script: `def v = '1'`, `val v =
/// "1"`, `ext.v = '1'`, `v = '1'` inside `ext { }`, `extra["v"] = "1"` and
/// `set("v", "1")`.
fn gradle_vars(content: &str) -> HashMap<String, String> {
    static ASSIGN: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r#"^\s*(?:def\s+|val\s+|var\s+|String\s+)?(?:project\.)?(?:ext\.|extra\.)?([A-Za-z_][\w.]*)\s*=\s*["']([^"'$]+)["']"#,
        )
        .unwrap()
    });
    static EXTRA: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?:extra\[\s*|set\(\s*)["']([\w.]+)["']\s*(?:\]\s*=|,)\s*["']([^"'$]+)["']"#)
            .unwrap()
    });
    let mut vars = HashMap::new();
    for line in content.lines() {
        for re in [&*ASSIGN, &*EXTRA] {
            if let Some(c) = re.captures(line) {
                vars.insert(c[1].to_string(), c[2].to_string());
            }
        }
    }
    vars
}

/// Fill `$name` and `${name}` (also `${project.name}`, `${rootProject.ext.name}`
/// and the like) from `vars`. Unknown names stay, so the result goes to
/// unparsed.
fn gradle_interpolate(s: &str, vars: &HashMap<String, String>) -> String {
    static VAR: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\$\{([\w.]+)\}|\$([A-Za-z_]\w*)").unwrap());
    VAR.replace_all(s, |c: &regex::Captures| {
        let full = c.get(1).or_else(|| c.get(2)).map_or("", |m| m.as_str());
        let short = full
            .trim_start_matches("rootProject.")
            .trim_start_matches("project.")
            .trim_start_matches("ext.")
            .trim_start_matches("extra.");
        vars.get(full)
            .or_else(|| vars.get(short))
            .cloned()
            .unwrap_or_else(|| c[0].to_string())
    })
    .into_owned()
}

/// `libs.versions.toml`: a Gradle version catalog's `[libraries]`, with
/// `version.ref` filled in from `[versions]`.
pub(super) fn version_catalog(content: &str) -> Result<Parsed> {
    let doc: toml::Table = content
        .parse()
        .context("version catalog is not valid TOML")?;
    let version_of = |v: &toml::Value| -> Option<String> {
        match v {
            toml::Value::String(s) => Some(s.clone()),
            // A rich version: the exact pin wins over the minimum.
            toml::Value::Table(t) => ["strictly", "require", "prefer"]
                .iter()
                .find_map(|k| t.get(*k).and_then(|v| v.as_str()).map(String::from)),
            _ => None,
        }
    };
    let versions: HashMap<String, String> = doc
        .get("versions")
        .and_then(|v| v.as_table())
        .map(|t| {
            t.iter()
                .filter_map(|(k, v)| Some((k.clone(), version_of(v)?)))
                .collect()
        })
        .unwrap_or_default();
    let mut out = Parsed::default();
    let Some(libs) = doc.get("libraries").and_then(|l| l.as_table()) else {
        return Ok(out);
    };
    for (alias, lib) in libs {
        let line = catalog_line(content, alias);
        let (module, version) = match lib {
            toml::Value::String(s) => match s.rsplit_once(':') {
                Some((m, v)) if m.contains(':') => (m.to_string(), Some(v.to_string())),
                _ => (s.clone(), None),
            },
            toml::Value::Table(t) => {
                let module = match (t.get("module"), t.get("group"), t.get("name")) {
                    (Some(m), _, _) => m.as_str().unwrap_or_default().to_string(),
                    (None, Some(g), Some(n)) => format!(
                        "{}:{}",
                        g.as_str().unwrap_or_default(),
                        n.as_str().unwrap_or_default()
                    ),
                    _ => continue,
                };
                let version = match t.get("version") {
                    Some(toml::Value::Table(v)) if v.contains_key("ref") => v
                        .get("ref")
                        .and_then(|r| r.as_str())
                        .and_then(|r| versions.get(r).cloned()),
                    Some(v) => version_of(v),
                    None => None,
                };
                (module, version)
            }
            _ => continue,
        };
        match version {
            Some(v) => push_maven(&mut out, &module, &v, line),
            // Versioned by a platform or BOM elsewhere.
            None => out
                .unparsed
                .push(Unresolved::new(&module, "(managed)", line)),
        }
    }
    Ok(out)
}

/// 1-based line where `alias` is declared under `[libraries]` in a catalog,
/// or 1. A `[versions]` entry often shares the alias's name.
fn catalog_line(content: &str, alias: &str) -> u32 {
    let mut in_libraries = false;
    for (i, l) in content.lines().enumerate() {
        let l = l.trim_start();
        if l.starts_with('[') {
            in_libraries = l.trim_end() == "[libraries]";
            continue;
        }
        if in_libraries
            && l.strip_prefix(alias)
                .or_else(|| l.strip_prefix(&format!("\"{alias}\"")))
                .is_some_and(|r| r.trim_start().starts_with('='))
        {
            return i as u32 + 1;
        }
    }
    1
}

/// Every single- or double-quoted token on a line.
fn quoted_tokens(line: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let b = line.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c == b'"' || c == b'\'' {
            if let Some(end) = line[i + 1..].find(c as char) {
                out.push(&line[i + 1..i + 1 + end]);
                i = i + 1 + end + 1;
                continue;
            }
        }
        i += 1;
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
    fn dynamic_versions_go_to_unparsed() {
        let p = build_gradle(
            "implementation 'com.google.guava:guava:+'\n\
             implementation 'a:b:1.+'\n\
             implementation 'a:c:latest.release'\n",
        );
        assert!(p.packages.is_empty(), "{:?}", p.packages);
        assert_eq!(p.unparsed.len(), 3);
        let pom = "<project><dependencies><dependency><groupId>g</groupId>\
            <artifactId>a</artifactId><version>RELEASE</version></dependency>\
            </dependencies></project>";
        assert!(pom_xml(pom).packages.is_empty());
    }

    #[test]
    fn gradle_suffixes_and_classifiers_are_read() {
        let p = build_gradle(
            "implementation 'org.apache.logging.log4j:log4j-core:2.14.1@jar'\n\
             implementation 'g:strict:1.2.3!!'\n\
             implementation 'g:natives:4.5.6:linux-x86_64'\n",
        );
        assert_eq!(
            pairs(&p),
            vec![
                ("g:natives".into(), "4.5.6".into(), 3),
                ("g:strict".into(), "1.2.3".into(), 2),
                (
                    "org.apache.logging.log4j:log4j-core".into(),
                    "2.14.1".into(),
                    1
                ),
            ]
        );
    }

    #[test]
    fn gradle_lockfile_reads_resolved_coordinates() {
        let lock = "# Gradle lockfile\n\
            com.fasterxml.jackson.core:jackson-databind:2.9.9=compileClasspath,runtimeClasspath\n\
            org.apache.logging.log4j:log4j-core:2.14.1=compileClasspath\n\
            empty=annotationProcessor\n";
        let p = gradle_lockfile(lock);
        assert_eq!(
            pairs(&p),
            vec![
                (
                    "com.fasterxml.jackson.core:jackson-databind".into(),
                    "2.9.9".into(),
                    2
                ),
                (
                    "org.apache.logging.log4j:log4j-core".into(),
                    "2.14.1".into(),
                    3
                ),
            ]
        );
    }

    #[test]
    fn pom_reads_literal_versions_and_lists_the_rest() {
        let pom = r#"<project>
  <dependencies>
    <dependency>
      <groupId>org.apache.logging.log4j</groupId>
      <artifactId>log4j-core</artifactId>
      <version>2.14.1</version>
    </dependency>
    <dependency>
      <groupId>com.fasterxml.jackson.core</groupId>
      <artifactId>jackson-databind</artifactId>
      <version>${jackson.version}</version>
    </dependency>
    <dependency>
      <groupId>org.springframework</groupId>
      <artifactId>spring-core</artifactId>
    </dependency>
  </dependencies>
</project>
"#;
        let p = pom_xml(pom);
        assert_eq!(
            pairs(&p),
            vec![(
                "org.apache.logging.log4j:log4j-core".into(),
                "2.14.1".into(),
                6
            )]
        );
        let mut unparsed = p.unparsed.clone();
        unparsed.sort();
        assert_eq!(
            unparsed,
            vec![
                "com.fasterxml.jackson.core:jackson-databind@${jackson.version}",
                "org.springframework:spring-core@(managed)",
            ]
        );
    }

    #[test]
    fn pom_resolves_properties_and_managed_versions() {
        let pom = r#"<project>
  <parent><groupId>com.acme</groupId><version>3.1.0</version></parent>
  <properties>
    <jackson.version>2.9.9</jackson.version>
    <jackson.alias>${jackson.version}</jackson.alias>
  </properties>
  <dependencyManagement>
    <dependencies>
      <dependency>
        <groupId>org.apache.logging.log4j</groupId>
        <artifactId>log4j-core</artifactId>
        <version>2.14.1</version>
      </dependency>
    </dependencies>
  </dependencyManagement>
  <dependencies>
    <dependency>
      <groupId>com.fasterxml.jackson.core</groupId>
      <artifactId>jackson-databind</artifactId>
      <version>${jackson.alias}</version>
    </dependency>
    <dependency>
      <groupId>org.apache.logging.log4j</groupId>
      <artifactId>log4j-core</artifactId>
    </dependency>
    <dependency>
      <groupId>${project.groupId}</groupId>
      <artifactId>sibling</artifactId>
      <version>${project.version}</version>
    </dependency>
    <dependency>
      <groupId>io.netty</groupId>
      <artifactId>netty-tcnative</artifactId>
      <version>2.0.1</version>
      <classifier>linux-x86_64</classifier>
    </dependency>
    <dependency>
      <groupId>io.netty</groupId>
      <artifactId>netty-tcnative</artifactId>
      <version>2.0.1</version>
      <classifier>osx-x86_64</classifier>
    </dependency>
  </dependencies>
</project>
"#;
        let p = pom_xml(pom);
        assert_eq!(
            pairs(&p),
            vec![
                // groupId and version both come from the parent.
                ("com.acme:sibling".into(), "3.1.0".into(), 29),
                (
                    "com.fasterxml.jackson.core:jackson-databind".into(),
                    "2.9.9".into(),
                    20
                ),
                ("io.netty:netty-tcnative".into(), "2.0.1".into(), 34),
                ("io.netty:netty-tcnative".into(), "2.0.1".into(), 40),
                // Declared in <dependencyManagement> and used below: once.
                (
                    "org.apache.logging.log4j:log4j-core".into(),
                    "2.14.1".into(),
                    12
                ),
            ]
        );
        assert!(p.unparsed.is_empty(), "{:?}", p.unparsed);
    }

    #[test]
    fn build_gradle_fills_variables_and_reads_map_form() {
        let gradle = r#"ext.log4jVersion = '2.14.1'
def jackson = "2.9.9"
val kotlinVer = "1.9.0"
dependencies {
    implementation "org.apache.logging.log4j:log4j-core:$log4jVersion"
    implementation "com.fasterxml.jackson.core:jackson-databind:${jackson}"
    implementation group: 'commons-io', name: 'commons-io', version: '2.6'
    implementation(group = "org.jetbrains.kotlin", name = "kotlin-stdlib", version = kotlinVer)
    implementation "com.example:lib:$unknown"
}
"#;
        let p = build_gradle(gradle);
        assert_eq!(
            pairs(&p),
            vec![
                (
                    "com.fasterxml.jackson.core:jackson-databind".into(),
                    "2.9.9".into(),
                    6
                ),
                ("commons-io:commons-io".into(), "2.6".into(), 7),
                (
                    "org.apache.logging.log4j:log4j-core".into(),
                    "2.14.1".into(),
                    5
                ),
            ]
        );
        assert_eq!(p.unparsed, vec!["com.example:lib@$unknown"]);
    }

    #[test]
    fn catalog_lines_come_from_the_libraries_table() {
        let toml = "[versions]\nguava = \"31.0-jre\"\n\n[libraries]\n\
            guava = { module = \"com.google.guava:guava\", version.ref = \"guava\" }\n";
        let p = version_catalog(toml).unwrap();
        assert_eq!(p.packages[0].line, 5);
    }

    #[test]
    fn version_catalogs_resolve_refs_and_rich_versions() {
        let toml = r#"[versions]
jackson = "2.9.9"
log4j = { strictly = "2.14.1" }

[libraries]
jackson-databind = { module = "com.fasterxml.jackson.core:jackson-databind", version.ref = "jackson" }
log4j-core = { group = "org.apache.logging.log4j", name = "log4j-core", version.ref = "log4j" }
commons-io = "commons-io:commons-io:2.6"
guava = { module = "com.google.guava:guava", version = "31.0-jre" }
spring-core = { module = "org.springframework:spring-core" }

[plugins]
kotlin = { id = "org.jetbrains.kotlin.jvm", version = "1.9.0" }
"#;
        let p = version_catalog(toml).unwrap();
        assert_eq!(
            pairs(&p),
            vec![
                (
                    "com.fasterxml.jackson.core:jackson-databind".into(),
                    "2.9.9".into(),
                    6
                ),
                ("com.google.guava:guava".into(), "31.0-jre".into(), 9),
                ("commons-io:commons-io".into(), "2.6".into(), 8),
                (
                    "org.apache.logging.log4j:log4j-core".into(),
                    "2.14.1".into(),
                    7
                ),
            ]
        );
        assert_eq!(
            p.unparsed,
            vec!["org.springframework:spring-core@(managed)"]
        );
        assert!(version_catalog("not = [toml").is_err());
    }

    #[test]
    fn pom_ignores_exclusions_inside_a_dependency() {
        // The <exclusion> groupId/artifactId must not overwrite the real
        // dependency's coordinate.
        let pom = r#"<project>
  <dependencies>
    <dependency>
      <groupId>com.example</groupId>
      <artifactId>widget</artifactId>
      <version>1.2.3</version>
      <exclusions>
        <exclusion>
          <groupId>commons-logging</groupId>
          <artifactId>commons-logging</artifactId>
        </exclusion>
      </exclusions>
    </dependency>
  </dependencies>
</project>
"#;
        let p = pom_xml(pom);
        assert_eq!(
            pairs(&p),
            vec![("com.example:widget".into(), "1.2.3".into(), 6)]
        );
        assert!(p.unparsed.is_empty(), "{:?}", p.unparsed);
    }

    #[test]
    fn build_gradle_reads_string_coordinates_only() {
        let gradle = r#"dependencies {
    implementation 'com.fasterxml.jackson.core:jackson-databind:2.9.9'
    implementation "org.apache.logging.log4j:log4j-core:$log4jVersion"
    testImplementation("org.junit.jupiter:junit-jupiter:5.8.1")
}
"#;
        let p = build_gradle(gradle);
        assert_eq!(
            pairs(&p),
            vec![
                (
                    "com.fasterxml.jackson.core:jackson-databind".into(),
                    "2.9.9".into(),
                    2
                ),
                ("org.junit.jupiter:junit-jupiter".into(), "5.8.1".into(), 4),
            ]
        );
        // The interpolated version is recorded, not silently dropped.
        assert_eq!(
            p.unparsed,
            vec!["org.apache.logging.log4j:log4j-core@$log4jVersion"]
        );
    }
}
