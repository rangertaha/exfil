//! .NET / NuGet dependency files:
//!
//! - `packages.lock.json`: NuGet's real lockfile, with an exact `resolved`
//!   version per package under each target framework.
//! - `packages.config`: the legacy format, `<package id="X" version="Y"/>`,
//!   exact versions.
//! - `*.csproj`: `<PackageReference Include="X" Version="Y"/>` (or the
//!   version as a child `<Version>` element). NuGet restores a range to the
//!   lowest version it allows, so `[1.0,2.0)`, `[1.0,)` and `[1.0]` are
//!   matched as `1.0`. An exclusive lower bound (`(1.0,2.0)`) or a floating
//!   version (`1.0.*`) depends on what the feed has: those are resolved with
//!   [`pick`] from the versions `versions://nuget` looked up, and listed as
//!   unparsed until then. A
//!   PackageReference with no version gets it from Central Package
//!   Management (below) and is not recorded here.
//! - `Directory.Packages.props`: Central Package Management's central version
//!   list, `<PackageVersion Include="X" Version="Y"/>`, where a CPM project's
//!   version-less `<PackageReference>` gets its version.
//!
//! Unlike `Cargo.lock`, none of these records which feed a package was
//! restored from, so a package restored from a private feed (Azure Artifacts,
//! a NuGet.config `<add>` source) cannot be told apart from the same name on
//! nuget.org; it is matched against public advisories all the same.

use anyhow::{Context, Result};

use super::xml::{attr, element};
use super::{key_path, object_key_lines, Parsed};
use crate::vuln::Ecosystem;

const ECO: Ecosystem = Ecosystem::NuGet;

/// `packages.lock.json`: `{"version":1,"dependencies":{"<tfm>":{"<pkg>":{
/// "type":"Direct|Transitive|Project","resolved":"1.2.3",...}}}}`.
pub(super) fn packages_lock(content: &str) -> Result<Parsed> {
    let json: serde_json::Value =
        serde_json::from_str(content).context("packages.lock.json is not valid JSON")?;
    let mut out = Parsed::default();
    let lines = object_key_lines(content);
    let Some(deps) = json.get("dependencies").and_then(|d| d.as_object()) else {
        return Ok(out);
    };
    for (tfm, pkgs) in deps {
        let Some(pkgs) = pkgs.as_object() else {
            continue;
        };
        for (name, entry) in pkgs {
            // A project reference resolves to a sibling project, not a
            // published package, and carries no `resolved` version.
            if entry.get("type").and_then(|t| t.as_str()) == Some("Project") {
                out.skipped += 1;
                continue;
            }
            let resolved = entry.get("resolved").and_then(|r| r.as_str()).unwrap_or("");
            let line = lines
                .get(&key_path(&["dependencies", tfm, name]))
                .copied()
                .unwrap_or(1);
            out.push(ECO, name, resolved, line);
        }
    }
    Ok(out)
}

/// `packages.config`: one `<package id="X" version="Y" .../>` per line.
pub(super) fn packages_config(content: &str) -> Parsed {
    let mut out = Parsed::default();
    for (i, line) in content.lines().enumerate() {
        if !line.contains("<package") {
            continue;
        }
        if let (Some(id), Some(version)) = (attr(line, "id"), attr(line, "version")) {
            out.push(ECO, id, version, i as u32 + 1);
        }
    }
    out
}

/// `*.csproj`: `<PackageReference Include="X"/>` entries (the name may instead
/// be an `Update`).
pub(super) fn csproj(content: &str) -> Parsed {
    references(content, "packagereference", &["Include", "Update"])
}

/// `Directory.Packages.props`: Central Package Management's central version
/// list, `<PackageVersion Include="X" Version="Y"/>`, plus
/// `<GlobalPackageReference Include="X" Version="Y"/>` (a version pinned for
/// every project, e.g. a build-time analyzer).
pub(super) fn package_versions(content: &str) -> Parsed {
    let mut out = references(content, "packageversion", &["Include"]);
    let global = references(content, "globalpackagereference", &["Include"]);
    out.packages.extend(global.packages);
    out.skipped += global.skipped;
    out.unparsed.extend(global.unparsed);
    out
}

/// MSBuild `<Tag Include="X" .../>` dependency items whose version is a
/// `Version` attribute or, spread over lines, a child `<Version>` element.
/// `tag` is the lowercased element name; `name_attrs` the attributes that may
/// carry the package name, tried in order.
fn references(content: &str, tag: &str, name_attrs: &[&str]) -> Parsed {
    let mut out = Parsed::default();
    let close = format!("</{tag}>");
    // An Include awaiting its version from a following `<Version>` element.
    let mut pending: Option<(String, u32)> = None;
    for (i, line) in content.lines().enumerate() {
        let ln = i as u32 + 1;
        let lower = line.to_ascii_lowercase();
        let name = lower
            .contains(tag)
            .then(|| name_attrs.iter().find_map(|a| attr(line, a)))
            .flatten();
        if let Some(name) = name {
            match attr(line, "Version") {
                Some(version) => out.push(ECO, name, restored(version), ln),
                // A child `<Version>` can only follow if the tag stays open.
                // A self-closed or closed one with no version (a CPM reference)
                // is dropped, so it can't grab an unrelated later `<Version>`.
                None if !line.contains("/>") && !lower.contains(&close) => {
                    pending = Some((name.to_string(), ln))
                }
                None => {}
            }
            continue;
        }
        if let Some((name, at)) = pending.clone() {
            if let Some(version) = element(line, "Version") {
                out.push(ECO, &name, restored(version), at);
                pending = None;
            } else if lower.contains(&close) {
                pending = None; // closed without an exact version
            }
        }
    }
    out
}

/// The version NuGet restores for a reference: the lower bound of a range
/// that includes it. Anything else comes back as given.
fn restored(version: &str) -> &str {
    let v = version.trim();
    let Some(inner) = v.strip_prefix('[') else {
        return v;
    };
    let lower = inner
        .split([',', ']', ')'])
        .next()
        .unwrap_or_default()
        .trim();
    if lower.is_empty() {
        v
    } else {
        lower
    }
}

/// The version NuGet picks for `spec` from `available`, the versions the
/// feed lists: the highest match for a floating version (`1.0.*`, `*`), the
/// lowest the range allows for a range (`(1.0,2.0)`), as a restore does.
/// Pre-releases count only when the spec names one. None when nothing fits
/// or the spec isn't one of those.
pub(crate) fn pick(spec: &str, available: &[String]) -> Option<String> {
    use std::cmp::Ordering;
    let spec = spec.trim();
    let cmp =
        |a: &str, b: &str| crate::vuln::version::compare(ECO, a, b).unwrap_or(Ordering::Equal);
    let parses = |v: &&String| crate::vuln::version::parses(ECO, v);
    let pre = |v: &str| v.contains('-');
    if let Some(prefix) = spec.strip_suffix('*') {
        if prefix.contains(['[', '(', '*']) {
            return None;
        }
        return available
            .iter()
            .filter(parses)
            .filter(|v| v.starts_with(prefix) && (prefix.contains('-') || !pre(v)))
            .max_by(|a, b| cmp(a, b))
            .cloned();
    }
    let open = spec.chars().next()?;
    let close = spec.chars().last()?;
    if !matches!(open, '[' | '(') || !matches!(close, ']' | ')') || spec.len() < 3 {
        return None;
    }
    let (lo, hi) = spec[1..spec.len() - 1].split_once(',')?;
    let (lo, hi) = (lo.trim(), hi.trim());
    let allow_pre = pre(lo) || pre(hi);
    available
        .iter()
        .filter(parses)
        .filter(|v| allow_pre || !pre(v))
        .filter(|v| {
            let above = lo.is_empty()
                || match cmp(v, lo) {
                    Ordering::Greater => true,
                    Ordering::Equal => open == '[',
                    Ordering::Less => false,
                };
            let below = hi.is_empty()
                || match cmp(v, hi) {
                    Ordering::Less => true,
                    Ordering::Equal => close == ']',
                    Ordering::Greater => false,
                };
            above && below
        })
        .min_by(|a, b| cmp(a, b))
        .cloned()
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
    fn floating_versions_and_ranges_resolve_the_way_restore_does() {
        let feed: Vec<String> = ["1.0.0", "1.0.5", "1.1.0", "2.0.0-beta1", "2.0.0", "2.1.0"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(pick("1.0.*", &feed).as_deref(), Some("1.0.5"));
        assert_eq!(pick("1.*", &feed).as_deref(), Some("1.1.0"));
        assert_eq!(pick("*", &feed).as_deref(), Some("2.1.0"));
        assert_eq!(pick("2.0.0-*", &feed).as_deref(), Some("2.0.0-beta1"));
        // Lowest the range allows, exclusive bounds left out.
        assert_eq!(pick("(1.0.0,2.0.0)", &feed).as_deref(), Some("1.0.5"));
        assert_eq!(pick("(,2.0.0]", &feed).as_deref(), Some("1.0.0"));
        assert_eq!(pick("(2.0.0,)", &feed).as_deref(), Some("2.1.0"));
        assert_eq!(pick("(3.0.0,)", &feed), None);
        assert_eq!(pick("1.0.0", &feed), None, "not floating, not a range");
    }

    #[test]
    fn packages_config_reads_id_and_version() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<packages>
  <package id="AutoMapper" version="10.0.0" targetFramework="net472" />
  <package id="Newtonsoft.Json" version="12.0.3" targetFramework="net472" />
</packages>
"#;
        let p = packages_config(xml);
        assert_eq!(
            pairs(&p),
            vec![
                ("AutoMapper".into(), "10.0.0".into(), 3),
                ("Newtonsoft.Json".into(), "12.0.3".into(), 4),
            ]
        );
    }

    #[test]
    fn csproj_version_attribute_and_child_element() {
        let xml = r#"<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="AutoMapper" Version="10.0.0" />
    <PackageReference Include="Newtonsoft.Json">
      <Version>12.0.3</Version>
    </PackageReference>
    <PackageReference Update="System.Text.Json" Version="6.0.0" />
  </ItemGroup>
</Project>
"#;
        let p = csproj(xml);
        assert_eq!(
            pairs(&p),
            vec![
                ("AutoMapper".into(), "10.0.0".into(), 3),
                ("Newtonsoft.Json".into(), "12.0.3".into(), 4),
                ("System.Text.Json".into(), "6.0.0".into(), 7),
            ]
        );
    }

    #[test]
    fn csproj_version_is_case_insensitive_and_single_quoted() {
        let xml =
            "<Project>\n  <packagereference include='Serilog' version='2.10.0' />\n</Project>\n";
        let p = csproj(xml);
        assert_eq!(pairs(&p), vec![("Serilog".into(), "2.10.0".into(), 2)]);
    }

    #[test]
    fn csproj_ranges_resolve_to_their_lower_bound() {
        let xml = r#"<Project>
  <ItemGroup>
    <PackageReference Include="Floating" Version="1.0.*" />
    <PackageReference Include="Ranged" Version="[1.0,2.0)" />
    <PackageReference Include="AtLeast" Version="[3.1, )" />
    <PackageReference Include="Pinned" Version="[4.0.2]" />
    <PackageReference Include="Above" Version="(1.0,2.0)" />
    <PackageReference Include="AtMost" Version="(,2.0]" />
    <PackageReference Include="Unversioned" />
  </ItemGroup>
</Project>
"#;
        let p = csproj(xml);
        assert_eq!(
            pairs(&p),
            vec![
                ("AtLeast".into(), "3.1".into(), 5),
                ("Pinned".into(), "4.0.2".into(), 6),
                ("Ranged".into(), "1.0".into(), 4),
            ]
        );
        let mut unparsed = p.unparsed.clone();
        unparsed.sort();
        assert_eq!(
            unparsed,
            vec!["Above@(1.0,2.0)", "AtMost@(,2.0]", "Floating@1.0.*"]
        );
    }

    #[test]
    fn packages_lock_reads_resolved_and_skips_projects() {
        let json = r#"{
  "version": 1,
  "dependencies": {
    ".NETFramework,Version=v4.7.2": {
      "AutoMapper": { "type": "Direct", "requested": "[10.0.0, )", "resolved": "10.0.0", "contentHash": "x" },
      "Newtonsoft.Json": { "type": "Transitive", "resolved": "12.0.3", "contentHash": "y" },
      "RezAPI.Core": { "type": "Project" }
    }
  }
}"#;
        let p = packages_lock(json).unwrap();
        assert_eq!(
            pairs(&p),
            vec![
                ("AutoMapper".into(), "10.0.0".into(), 5),
                ("Newtonsoft.Json".into(), "12.0.3".into(), 6),
            ]
        );
        assert_eq!(p.skipped, 1, "the Project reference is not a package");
    }

    #[test]
    fn csproj_self_closed_versionless_ref_does_not_capture_a_later_version() {
        // Central Package Management: the PackageReference has no version
        // (it lives in Directory.Packages.props). The project's own <Version>
        // below must not be attributed to it.
        let xml = r#"<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="Serilog" />
  </ItemGroup>
  <PropertyGroup>
    <Version>2.5.0</Version>
  </PropertyGroup>
</Project>
"#;
        let p = csproj(xml);
        assert!(p.packages.is_empty(), "{:?}", p.packages);
        assert!(p.unparsed.is_empty());
    }

    #[test]
    fn package_versions_reads_central_package_management() {
        // The version-less PackageReference lives in a csproj; the real
        // versions are centralized here in Directory.Packages.props.
        let xml = r#"<Project>
  <ItemGroup>
    <PackageVersion Include="AutoMapper" Version="10.0.0" />
    <PackageVersion Include="Newtonsoft.Json">
      <Version>12.0.3</Version>
    </PackageVersion>
    <GlobalPackageReference Include="Roslynator.Analyzers" Version="4.1.0" />
  </ItemGroup>
</Project>
"#;
        let p = package_versions(xml);
        assert_eq!(
            pairs(&p),
            vec![
                ("AutoMapper".into(), "10.0.0".into(), 3),
                ("Newtonsoft.Json".into(), "12.0.3".into(), 4),
                ("Roslynator.Analyzers".into(), "4.1.0".into(), 7),
            ]
        );
    }

    #[test]
    fn csproj_same_line_open_close_without_version_does_not_capture_a_later_version() {
        // An element opened and closed on one line with no version attribute
        // is complete here; it must not stay pending and grab a later
        // <Version> (the project's own version, below).
        let xml = r#"<Project>
  <ItemGroup>
    <PackageReference Include="Serilog"></PackageReference>
  </ItemGroup>
  <PropertyGroup>
    <Version>9.9.9</Version>
  </PropertyGroup>
</Project>
"#;
        let p = csproj(xml);
        assert!(p.packages.is_empty(), "{:?}", p.packages);
    }

    #[test]
    fn packages_lock_that_is_not_json_is_an_error() {
        assert!(packages_lock("{ nope").is_err());
    }
}
