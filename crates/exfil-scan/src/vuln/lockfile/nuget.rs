//! .NET / NuGet dependency files:
//!
//! - `packages.lock.json` — NuGet's true lockfile, with an exact `resolved`
//!   version per package under each target framework. Read when present.
//! - `packages.config` — the legacy format, `<package id="X" version="Y"/>`;
//!   its versions are exact.
//! - `*.csproj` — `<PackageReference Include="X" Version="Y"/>` (or the
//!   version as a child `<Version>` element). A csproj version can be a range
//!   (`[1.0,2.0)`) or a floating version (`1.0.*`); only an exact version is
//!   matched, the rest are listed as unparsed by [`Parsed::push`]. A
//!   PackageReference with no version at all pins its version through Central
//!   Package Management instead (see below), so it is not recorded here.
//! - `Directory.Packages.props` — Central Package Management's central version
//!   list, `<PackageVersion Include="X" Version="Y"/>`, where a CPM project's
//!   version-less `<PackageReference>` gets its version.
//!
//! Unlike `Cargo.lock`, none of these records which feed a package was
//! restored from, so a package restored from a private feed (Azure Artifacts,
//! a NuGet.config `<add>` source) cannot be told apart from the same name on
//! nuget.org; it is matched against public advisories all the same.

use anyhow::{Context, Result};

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
/// list — `<PackageVersion Include="X" Version="Y"/>`, plus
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
                Some(version) => out.push(ECO, name, version, ln),
                // A version may follow as a child `<Version>`, but only if the
                // tag is left open past this line: a self-closed `<… />` or one
                // already closed here (`</tag>`) has no later child, so a
                // version-less one (a Central Package Management reference,
                // whose version is in Directory.Packages.props) is dropped, not
                // left pending to capture an unrelated later `<Version>`.
                None if !line.contains("/>") && !lower.contains(&close) => {
                    pending = Some((name.to_string(), ln))
                }
                None => {}
            }
            continue;
        }
        if let Some((name, at)) = pending.clone() {
            if let Some(version) = element(line, "Version") {
                out.push(ECO, &name, version, at);
                pending = None;
            } else if lower.contains(&close) {
                pending = None; // closed without an exact version
            }
        }
    }
    out
}

/// The value of attribute `key` on `line` (key matched case-insensitively,
/// at a name boundary), for single- or double-quoted values. Only the first
/// match on the line is returned.
fn attr<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let lower = line.to_ascii_lowercase();
    let key = key.to_ascii_lowercase();
    let mut from = 0;
    while let Some(rel) = lower[from..].find(&key) {
        let at = from + rel;
        let boundary = line[..at]
            .chars()
            .next_back()
            .map_or(true, |c| c.is_whitespace() || c == '<');
        let after = line[at + key.len()..].trim_start();
        if boundary {
            if let Some(rest) = after.strip_prefix('=') {
                let rest = rest.trim_start();
                let quote = rest.chars().next()?;
                if quote == '"' || quote == '\'' {
                    let end = rest[1..].find(quote)?;
                    return Some(&rest[1..1 + end]);
                }
            }
        }
        from = at + key.len();
    }
    None
}

/// The text of a `<tag>…</tag>` element on `line` (tag case-insensitive).
fn element<'a>(line: &'a str, tag: &str) -> Option<&'a str> {
    let lower = line.to_ascii_lowercase();
    let tag = tag.to_ascii_lowercase();
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let s = lower.find(&open)? + open.len();
    let e = lower[s..].find(&close)? + s;
    Some(line[s..e].trim())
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
    fn csproj_ranges_and_floating_versions_are_listed_not_matched() {
        let xml = r#"<Project>
  <ItemGroup>
    <PackageReference Include="Floating" Version="1.0.*" />
    <PackageReference Include="Ranged" Version="[1.0,2.0)" />
    <PackageReference Include="Unversioned" />
  </ItemGroup>
</Project>
"#;
        let p = csproj(xml);
        assert!(p.packages.is_empty());
        let mut unparsed = p.unparsed.clone();
        unparsed.sort();
        assert_eq!(unparsed, vec!["Floating@1.0.*", "Ranged@[1.0,2.0)"]);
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
        // Central Package Management: the PackageReference carries no version
        // (it lives in Directory.Packages.props). A later <Version> element —
        // here the project's own version — must not be attributed to it.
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
