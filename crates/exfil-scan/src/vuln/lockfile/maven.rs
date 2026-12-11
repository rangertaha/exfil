//! Java dependency files, matched against the OSV `Maven` ecosystem (keyed by
//! `groupId:artifactId`):
//!
//! - `gradle.lockfile` — Gradle's dependency-lock file, the one reliable
//!   source of exact resolved versions (`group:artifact:version=configs`).
//! - `pom.xml` — Maven's manifest: `<dependency>` `groupId`/`artifactId`/
//!   `version`. Only a literal version is matched; a `${property}` placeholder
//!   or a version managed by a parent/`<dependencyManagement>` is recorded as
//!   unparsed, since this file alone does not resolve it.
//! - `build.gradle` / `build.gradle.kts` — a build script, not a lockfile:
//!   literal `"group:artifact:version"` coordinates are read best-effort;
//!   interpolated versions (`$ver`, `${ver}`) cannot be resolved here.
//!
//! Maven's `ComparableVersion` orders almost any string, so — unlike the other
//! ecosystems — [`Parsed::push`] would accept a `${property}` or a range as a
//! "version". Each parser here filters those to `unparsed` before pushing.

use super::Parsed;
use crate::vuln::Ecosystem;

const ECO: Ecosystem = Ecosystem::Maven;

/// Record `group:artifact@version`, routing a non-literal version (a property
/// placeholder or a version range, not a single resolved version) to
/// `unparsed` rather than letting it pass as a package version.
fn push_maven(out: &mut Parsed, name: &str, version: &str, line: u32) {
    let version = version.trim();
    if version.is_empty() {
        return;
    }
    if version.contains('$') || version.starts_with(['[', '(']) {
        out.unparsed.push(format!("{name}@{version}"));
    } else {
        out.push(ECO, name, version, line);
    }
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

/// `pom.xml`: each `<dependency>` block's `groupId`/`artifactId`/`version`.
pub(super) fn pom_xml(content: &str) -> Parsed {
    let mut out = Parsed::default();
    let mut in_dep = false;
    // <exclusions> hold their own groupId/artifactId that name a package to
    // *remove*, not this dependency — skip them, or they overwrite the real
    // coordinate.
    let mut in_exclusions = false;
    let mut group: Option<String> = None;
    let mut artifact: Option<String> = None;
    let mut version: Option<String> = None;
    let mut vline = 0u32;
    for (i, raw) in content.lines().enumerate() {
        let line = raw.trim();
        let ln = i as u32 + 1;
        if line.contains("<dependency>") {
            in_dep = true;
            in_exclusions = false;
            (group, artifact, version, vline) = (None, None, None, 0);
            continue;
        }
        if line.contains("</dependency>") {
            if let (Some(g), Some(a)) = (&group, &artifact) {
                let name = format!("{g}:{a}");
                match &version {
                    Some(v) => push_maven(&mut out, &name, v, if vline > 0 { vline } else { ln }),
                    // No version here: it comes from a parent or
                    // <dependencyManagement>, which this file does not resolve.
                    None => out.unparsed.push(format!("{name}@(managed)")),
                }
            }
            in_dep = false;
            continue;
        }
        if line.contains("<exclusions>") {
            in_exclusions = true;
        }
        if line.contains("</exclusions>") {
            in_exclusions = false;
            continue;
        }
        if !in_dep || in_exclusions {
            continue;
        }
        if let Some(g) = elem(line, "groupId") {
            group = Some(g.to_string());
        } else if let Some(a) = elem(line, "artifactId") {
            artifact = Some(a.to_string());
        } else if let Some(v) = elem(line, "version") {
            version = Some(v.to_string());
            vline = ln;
        }
    }
    out
}

/// `build.gradle` / `build.gradle.kts`: literal `"group:artifact:version"`
/// coordinates in quotes, read best-effort.
pub(super) fn build_gradle(content: &str) -> Parsed {
    let mut out = Parsed::default();
    for (i, line) in content.lines().enumerate() {
        for tok in quoted_tokens(line) {
            let parts: Vec<&str> = tok.split(':').collect();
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
    }
    out
}

/// The text of a `<tag>…</tag>` element on `line` (an exact tag, no
/// attributes), e.g. `<version>2.9.9</version>` → `2.9.9`.
fn elem<'a>(line: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let s = line.find(&open)? + open.len();
    let e = line[s..].find(&close)? + s;
    Some(line[s..e].trim())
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
