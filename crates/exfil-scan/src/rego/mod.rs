//! Misconfiguration checks written in Rego, the policy language of Open
//! Policy Agent, evaluated with regorus (pure Rust, no OPA binary).
//!
//! The inputs have the shapes Trivy gives its own checks, so the checks Trivy
//! ships (trivy-checks, Apache-2.0) and checks people wrote for Trivy run
//! here unchanged: a Dockerfile is `{"Stages": [{"Commands": [..]}]}`, and
//! each Kubernetes document is its own input. A check names its input type
//! and its ID and severity in a `# METADATA` comment, as Trivy's do, and
//! reports through `deny` (or `warn`, `violation`), usually with
//! `result.new(msg, cause)`.
//!
//! A small set of checks is built in; more come from `.rego` files listed
//! under `[plugins.rego] policies`.

pub mod dockerfile;
pub mod kubernetes;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::{Context, Result};
use exfil_core::{Match, Severity, Snippet};
use serde_json::{json, Value as Json};

use crate::Scanner;

/// One Rego module: where it came from, for errors, and its source.
#[derive(Debug, Clone)]
pub struct Policy {
    /// The file it was read from (or another name), shown in errors.
    pub path: String,
    /// The Rego source.
    pub source: String,
}

/// The checks exfil ships, and the library they share.
const BUILTIN: [(&str, &str); 10] = [
    (
        "builtin/lib_k8s.rego",
        include_str!("policies/lib_k8s.rego"),
    ),
    ("builtin/ds001.rego", include_str!("policies/ds001.rego")),
    ("builtin/ds002.rego", include_str!("policies/ds002.rego")),
    ("builtin/ds004.rego", include_str!("policies/ds004.rego")),
    ("builtin/ds005.rego", include_str!("policies/ds005.rego")),
    ("builtin/ksv001.rego", include_str!("policies/ksv001.rego")),
    ("builtin/ksv005.rego", include_str!("policies/ksv005.rego")),
    ("builtin/ksv009.rego", include_str!("policies/ksv009.rego")),
    ("builtin/ksv017.rego", include_str!("policies/ksv017.rego")),
    ("builtin/ksv023.rego", include_str!("policies/ksv023.rego")),
];

/// The configuration a check reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Input {
    Dockerfile,
    Kubernetes,
}

/// A package that reports findings, and what it needs to run.
#[derive(Debug, Clone)]
struct Check {
    /// The finding's rule: `misconfig:<ID>`.
    rule: String,
    /// Its ID and the other IDs it goes by (Trivy renamed `KSV017` to
    /// `KSV-0017`).
    ids: BTreeSet<String>,
    title: String,
    input: Input,
    severity: Severity,
    /// The rules to evaluate: `data.<package>.deny` and the like.
    queries: Vec<String>,
}

/// What one package's modules say about it.
#[derive(Default)]
struct Package {
    meta: Option<Json>,
    rules: BTreeSet<String>,
    builtin: bool,
}

/// Evaluates Rego checks against Dockerfiles and Kubernetes manifests.
pub struct RegoScanner {
    engine: regorus::Engine,
    checks: Vec<Check>,
}

impl RegoScanner {
    /// The built-in checks plus `extra` (users' or Trivy's own). A module that
    /// does not parse fails with its path.
    pub fn new(extra: &[Policy]) -> Result<Self> {
        let (scanner, skipped) = Self::build(extra, true)?;
        debug_assert!(skipped.is_empty());
        Ok(scanner)
    }

    /// [`new`](Self::new), but a module that does not parse is skipped, and
    /// its path returned, rather than failing the set: a directory of
    /// someone else's checks may hold one this engine cannot read.
    pub fn new_lenient(extra: &[Policy]) -> Result<(Self, Vec<String>)> {
        Self::build(extra, false)
    }

    fn build(extra: &[Policy], strict: bool) -> Result<(Self, Vec<String>)> {
        let mut engine = regorus::Engine::new();
        // v0 reads both old checks (`deny[msg] {`) and current ones, which
        // say `import rego.v1`.
        engine.set_rego_v0(true);
        // Trivy's checks keep tables (deprecated API versions) on one line.
        engine.set_policy_length_config(regorus::utils::limits::PolicyLengthConfig {
            max_col: std::num::NonZeroU32::new(1 << 20).expect("non-zero"),
            ..Default::default()
        });
        engine.add_extension("result.new".into(), 2, Box::new(result_new))?;
        engine.add_extension("metadata.obj_by_path".into(), 2, Box::new(obj_by_path))?;
        let mut packages: BTreeMap<String, Package> = BTreeMap::new();
        let mut skipped = Vec::new();
        let builtin = BUILTIN.iter().map(|(path, source)| (true, *path, *source));
        let extra = extra
            .iter()
            .map(|p| (false, p.path.as_str(), p.source.as_str()));
        for (is_builtin, path, source) in builtin.chain(extra) {
            let name = match engine.add_policy(path.to_string(), source.to_string()) {
                Ok(name) => name,
                Err(e) if strict || is_builtin => {
                    return Err(e).with_context(|| format!("load Rego policy {path}"));
                }
                Err(_) => {
                    skipped.push(path.to_string());
                    continue;
                }
            };
            let name = name.strip_prefix("data.").unwrap_or(&name).to_string();
            let package = packages.entry(name).or_default();
            package.builtin |= is_builtin;
            package.rules.extend(report_rules(source));
            if package.meta.is_none() {
                package.meta = metadata(source);
            }
        }
        // A user's check with a built-in check's ID (or one of its aliases)
        // replaces it, so loading Trivy's own checks does not report
        // everything twice.
        let theirs: BTreeSet<String> = packages
            .iter()
            .filter(|(_, p)| !p.builtin)
            .filter_map(|(name, p)| check(name, p))
            .flat_map(|c| c.ids)
            .collect();
        let checks = packages
            .iter()
            .filter_map(|(name, p)| {
                let c = check(name, p)?;
                (!p.builtin || c.ids.is_disjoint(&theirs)).then_some(c)
            })
            .collect();
        // Analyze the modules once here, so each file's copy of the engine
        // starts prepared instead of analyzing every module again. A module
        // that parsed but does not resolve (a missing import) fails here.
        engine
            .eval_query("true".into(), false)
            .context("prepare the Rego policies")?;
        Ok((Self { engine, checks }, skipped))
    }

    /// The findings `checks` report for one input, the document starting at
    /// `doc_line` of the file at `path`.
    fn evaluate(
        &self,
        engine: &mut regorus::Engine,
        input: Json,
        kind: Input,
        doc_line: u32,
        path: &str,
        out: &mut Vec<Match>,
    ) {
        engine.set_input(regorus::Value::from(input));
        for check in self.checks.iter().filter(|c| c.input == kind) {
            for query in &check.queries {
                // A check that fails on this input (a builtin this engine
                // lacks, a type error) reports nothing rather than stopping
                // the others.
                let Ok(value) = engine.eval_rule(query.clone()) else {
                    continue;
                };
                let Ok(results) = serde_json::to_value(&value) else {
                    continue;
                };
                let results = match results {
                    Json::Array(items) => items,
                    Json::Null => continue,
                    one => vec![one],
                };
                for r in results {
                    let (msg, line) = finding(&r);
                    let msg = if msg.is_empty() {
                        check.title.clone()
                    } else {
                        msg
                    };
                    let m = Match {
                        rule: check.rule.clone(),
                        path: path.to_string(),
                        line: line.unwrap_or(doc_line).max(1),
                        col: 1,
                        snippet: Snippet::describe(msg),
                        severity: Some(check.severity),
                        cwe: Some("CWE-16".into()),
                        cve: None,
                        known_exploited: None,
                        epss: None,
                    };
                    if !out
                        .iter()
                        .any(|o| o.rule == m.rule && o.line == m.line && o.snippet == m.snippet)
                    {
                        out.push(m);
                    }
                }
            }
        }
    }
}

/// What a file holds for the checks: a Dockerfile or YAML manifests.
fn input_kind(path: &Path) -> Option<Input> {
    let name = path.to_string_lossy();
    let name = name
        .rsplit(['/', '\\', '!'])
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let ext = name.rsplit_once('.').map(|(_, e)| e);
    if matches!(ext, Some("yaml" | "yml")) {
        return Some(Input::Kubernetes);
    }
    let docker = name == "dockerfile"
        || name == "containerfile"
        || matches!(ext, Some("dockerfile" | "containerfile"))
        || ((name.starts_with("dockerfile.") || name.starts_with("containerfile."))
            && !matches!(
                ext,
                Some("md" | "txt" | "rst" | "dockerignore" | "orig" | "bak")
            ));
    docker.then_some(Input::Dockerfile)
}

/// The check a package makes, if it reports findings and says (in its
/// metadata, or failing that its name) which input it reads.
fn check(name: &str, p: &Package) -> Option<Check> {
    if p.rules.is_empty() {
        return None;
    }
    let custom = p.meta.as_ref().and_then(|m| m.get("custom"));
    let selected = custom
        .and_then(|c| c.pointer("/input/selector"))
        .and_then(Json::as_array)
        .map(|sel| {
            sel.iter()
                .filter_map(|s| s.get("type").and_then(Json::as_str))
                .collect::<Vec<_>>()
        });
    let input = match selected {
        Some(types) => types.iter().find_map(|t| input_named(t))?,
        None => name.split('.').find_map(input_named)?,
    };
    let text = |k: &str| custom.and_then(|c| c.get(k)).and_then(Json::as_str);
    let id = text("id")
        .or_else(|| text("avd_id"))
        .unwrap_or_else(|| name.rsplit('.').next().unwrap_or(name));
    let severity = match text("severity").map(str::to_ascii_uppercase).as_deref() {
        Some("CRITICAL") => Severity::Critical,
        Some("HIGH") => Severity::High,
        Some("LOW") => Severity::Low,
        Some("INFO" | "UNKNOWN") => Severity::Info,
        _ => Severity::Medium,
    };
    let title = p
        .meta
        .as_ref()
        .and_then(|m| m.get("title"))
        .and_then(Json::as_str)
        .unwrap_or(id)
        .to_string();
    let mut ids: BTreeSet<String> = custom
        .and_then(|c| c.get("aliases"))
        .and_then(Json::as_array)
        .into_iter()
        .flatten()
        .filter_map(Json::as_str)
        .map(String::from)
        .collect();
    ids.insert(id.to_string());
    Some(Check {
        rule: format!("misconfig:{id}"),
        ids,
        title,
        input,
        severity,
        queries: p.rules.iter().map(|r| format!("data.{name}.{r}")).collect(),
    })
}

/// The input a selector type or package segment names.
fn input_named(s: &str) -> Option<Input> {
    match s.to_ascii_lowercase().as_str() {
        "dockerfile" | "docker" => Some(Input::Dockerfile),
        "kubernetes" | "k8s" | "kube" => Some(Input::Kubernetes),
        _ => None,
    }
}

/// The rules a module defines that report findings: Trivy runs the ones
/// named `deny`, `warn` or `violation`, or starting with one of those.
fn report_rules(source: &str) -> Vec<String> {
    source
        .lines()
        .filter_map(|line| {
            let end = line
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(line.len());
            let ident = &line[..end];
            ["deny", "warn", "violation"]
                .iter()
                .any(|p| ident.starts_with(p))
                .then(|| ident.to_string())
        })
        .collect()
}

/// The `# METADATA` block that describes the package, parsed: the first one
/// before the `package` line.
fn metadata(source: &str) -> Option<Json> {
    let mut lines = source.lines().map(str::trim);
    let mut yaml = String::new();
    let mut inside = false;
    for line in lines.by_ref() {
        if line.starts_with("package ") {
            break;
        }
        if line == "# METADATA" {
            inside = true;
            yaml.clear();
            continue;
        }
        if inside {
            match line.strip_prefix('#') {
                Some(rest) => {
                    yaml.push_str(rest.strip_prefix(' ').unwrap_or(rest));
                    yaml.push('\n');
                }
                None => inside = false,
            }
        }
    }
    if yaml.is_empty() {
        return None;
    }
    yaml_serde::from_str(&yaml).ok()
}

/// A check's result as a message and, when it names one, its line.
/// Results are `result.new` objects, plain strings, or objects with `msg`.
fn finding(r: &Json) -> (String, Option<u32>) {
    match r {
        Json::String(s) => (s.clone(), None),
        Json::Object(o) => {
            let msg = o
                .get("msg")
                .and_then(Json::as_str)
                .map(String::from)
                .unwrap_or_else(|| r.to_string());
            let line = ["startline", "StartLine"]
                .iter()
                .find_map(|k| o.get(*k).and_then(Json::as_u64))
                .filter(|l| *l > 0)
                .and_then(|l| u32::try_from(l).ok());
            (msg, line)
        }
        other => (other.to_string(), None),
    }
}

/// Trivy's `result.new(msg, cause)`: the message, with the lines of the
/// thing it is about when that thing has them (a Dockerfile command does).
fn result_new(args: Vec<regorus::Value>) -> Result<regorus::Value> {
    let mut args = args.into_iter();
    let msg = serde_json::to_value(args.next().unwrap_or(regorus::Value::Null))?;
    let cause = args
        .next()
        .and_then(|v| serde_json::to_value(v).ok())
        .unwrap_or(Json::Null);
    let line = |keys: [&str; 3]| {
        keys.iter()
            .find_map(|k| cause.pointer(k).and_then(Json::as_u64))
            .unwrap_or(0)
    };
    let start = line(["/StartLine", "/startline", "/__defsec_metadata/startline"]);
    let end = line(["/EndLine", "/endline", "/__defsec_metadata/endline"]);
    Ok(regorus::Value::from(json!({
        "msg": msg.as_str().map(String::from).unwrap_or_else(|| msg.to_string()),
        "startline": start,
        "endline": end.max(start),
    })))
}

/// Trivy's `metadata.obj_by_path(obj, path)`: the part of `obj` at `path`
/// when that is an object (Trivy reads its lines from it), else `obj`.
fn obj_by_path(args: Vec<regorus::Value>) -> Result<regorus::Value> {
    let mut args = args.into_iter();
    let obj = args.next().unwrap_or(regorus::Value::Null);
    let path = args.next().and_then(|v| serde_json::to_value(v).ok());
    let Ok(json) = serde_json::to_value(&obj) else {
        return Ok(obj);
    };
    let mut at = &json;
    for key in path.as_ref().and_then(Json::as_array).into_iter().flatten() {
        let next = match key {
            Json::String(k) => at.get(k),
            Json::Number(n) => n.as_u64().and_then(|i| at.get(i as usize)),
            _ => None,
        };
        match next {
            Some(v) => at = v,
            None => return Ok(obj),
        }
    }
    Ok(if at.is_object() {
        regorus::Value::from(at.clone())
    } else {
        obj
    })
}

impl Scanner for RegoScanner {
    fn name(&self) -> &str {
        "rego"
    }

    fn applies(&self, path: &Path) -> bool {
        input_kind(path).is_some_and(|k| self.checks.iter().any(|c| c.input == k))
    }

    fn scan(&self, path: &Path, content: &[u8]) -> Result<Vec<Match>> {
        let (Some(kind), Ok(text)) = (input_kind(path), std::str::from_utf8(content)) else {
            return Ok(Vec::new());
        };
        let shown = path.to_string_lossy().into_owned();
        let inputs: Vec<(u32, Json)> = match kind {
            Input::Dockerfile => {
                let input = dockerfile::input(&shown, text);
                let empty = input["Stages"].as_array().is_none_or(Vec::is_empty);
                if empty {
                    Vec::new()
                } else {
                    vec![(1, input)]
                }
            }
            Input::Kubernetes => kubernetes::manifests(text)
                .into_iter()
                .map(|m| (m.line, m.value))
                .collect(),
        };
        let mut out = Vec::new();
        if inputs.is_empty() {
            return Ok(out);
        }
        let mut engine = self.engine.clone();
        for (line, input) in inputs {
            self.evaluate(&mut engine, input, kind, line, &shown, &mut out);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use exfil_core::Severity;

    fn scan(s: &RegoScanner, path: &str, text: &str) -> Vec<Match> {
        s.scan(Path::new(path), text.as_bytes()).unwrap()
    }

    fn builtin() -> RegoScanner {
        RegoScanner::new(&[]).unwrap()
    }

    fn rules(ms: &[Match]) -> Vec<&str> {
        let mut r: Vec<&str> = ms.iter().map(|m| m.rule.as_str()).collect();
        r.sort_unstable();
        r.dedup();
        r
    }

    const PRIVILEGED: &str = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\nspec:\n  containers:\n  - name: app\n    image: nginx:1.27\n    securityContext:\n      privileged: true\n      allowPrivilegeEscalation: false\n";

    /// Every built-in check's metadata parses, so its ID, severity and input
    /// come from it rather than from fallbacks.
    #[test]
    fn every_builtin_check_has_its_metadata() {
        for (path, source) in BUILTIN.iter().filter(|(p, _)| !p.contains("lib_")) {
            let meta = metadata(source).unwrap_or_else(|| panic!("{path}: metadata"));
            let custom = &meta["custom"];
            assert!(custom["id"].is_string(), "{path}");
            assert!(custom["severity"].is_string(), "{path}");
            assert!(custom["input"]["selector"][0]["type"].is_string(), "{path}");
        }
    }

    #[test]
    fn a_privileged_pod_is_reported() {
        let found = scan(&builtin(), "k8s/pod.yaml", PRIVILEGED);
        assert_eq!(rules(&found), ["misconfig:KSV-0017"]);
        let m = &found[0];
        assert_eq!(m.severity, Some(Severity::High));
        assert_eq!(m.cwe.as_deref(), Some("CWE-16"));
        assert_eq!(m.path, "k8s/pod.yaml");
        assert!(
            m.snippet.contains("\"app\"") && m.snippet.contains("privileged"),
            "{}",
            m.snippet
        );
    }

    #[test]
    fn workloads_are_checked_through_their_pod_template() {
        let deploy = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: d\nspec:\n  template:\n    spec:\n      hostNetwork: true\n      containers:\n      - name: c\n        image: nginx:1.27\n        securityContext:\n          allowPrivilegeEscalation: false\n";
        let doc = format!("{PRIVILEGED}---\n{deploy}");
        let found = scan(&builtin(), "all.yml", &doc);
        assert_eq!(rules(&found), ["misconfig:KSV-0009", "misconfig:KSV-0017"]);
        let host = found
            .iter()
            .find(|m| m.rule == "misconfig:KSV-0009")
            .unwrap();
        assert_eq!(host.line, 13, "the Deployment's document starts on line 13");
    }

    #[test]
    fn a_dockerfile_running_as_root_is_reported_at_its_user_line() {
        let text = "FROM alpine:3.19\nRUN apk add curl\nUSER root\nCMD [\"sh\"]\n";
        let found = scan(&builtin(), "Dockerfile", text);
        assert_eq!(rules(&found), ["misconfig:DS-0002"]);
        assert_eq!(found[0].line, 3);
        assert_eq!(found[0].severity, Some(Severity::High));
    }

    #[test]
    fn a_careful_dockerfile_is_clean() {
        let text = "FROM golang:1.23 AS build\nCOPY . /src\nFROM build AS test\nFROM gcr.io/distroless/static@sha256:abc\nCOPY --from=build /src/app /app\nUSER 65532:65532\nENTRYPOINT [\"/app\"]\n";
        assert!(scan(&builtin(), "Containerfile", text).is_empty());
    }

    #[test]
    fn unpinned_images_ssh_and_add_are_reported() {
        let text = "FROM ubuntu\nFROM registry.local:5000/team/app:latest\nADD app.conf /etc/app.conf\nADD rootfs.tar.gz /\nEXPOSE 80 22/tcp\nUSER app\n";
        let found = scan(&builtin(), "build/app.Dockerfile", text);
        assert_eq!(
            rules(&found),
            [
                "misconfig:DS-0001",
                "misconfig:DS-0004",
                "misconfig:DS-0005"
            ]
        );
        let lines = |r: &str| {
            let mut l: Vec<u32> = found
                .iter()
                .filter(|m| m.rule == r)
                .map(|m| m.line)
                .collect();
            l.sort_unstable();
            l
        };
        assert_eq!(lines("misconfig:DS-0001"), [1, 2]);
        assert_eq!(
            lines("misconfig:DS-0005"),
            [3],
            "an archive is what ADD is for"
        );
    }

    /// A check written for Trivy, in current Rego with `result.new`, runs as
    /// it is, with the ID and severity its metadata gives.
    #[test]
    fn a_trivy_style_check_runs_with_its_metadata() {
        let policy = Policy {
            path: "custom/no_curl.rego".into(),
            source: r#"# METADATA
# title: curl piped to a shell
# custom:
#   id: USR001
#   avd_id: AVD-USR-0001
#   severity: CRITICAL
#   input:
#     selector:
#     - type: dockerfile
package user.dockerfile.USR001

import rego.v1

deny contains res if {
	some stage in input.Stages
	some cmd in stage.Commands
	cmd.Cmd == "run"
	contains(cmd.Value[0], "| sh")
	res := result.new("curl piped to sh", cmd)
}
"#
            .into(),
        };
        let s = RegoScanner::new(&[policy]).unwrap();
        let text = "FROM alpine:3.19\nRUN curl -fsSL https://example.test/i | sh\nUSER app\n";
        let found = scan(&s, "Dockerfile", text);
        assert_eq!(rules(&found), ["misconfig:USR001"]);
        assert_eq!(found[0].line, 2);
        assert_eq!(found[0].severity, Some(Severity::Critical));
    }

    /// Older checks use v0 Rego and report plain strings; the package name
    /// says what they read when there is no metadata.
    #[test]
    fn a_v0_check_without_metadata_runs_by_its_package_name() {
        let policy = Policy {
            path: "old.rego".into(),
            source: "package main.kubernetes.OLD1\n\ndeny[msg] {\n\tinput.kind == \"Pod\"\n\tnot input.metadata.labels.team\n\tmsg := \"pod has no team label\"\n}\n".into(),
        };
        let s = RegoScanner::new(&[policy]).unwrap();
        let found = scan(&s, "pod.yaml", PRIVILEGED);
        let old: Vec<&Match> = found
            .iter()
            .filter(|m| m.rule == "misconfig:OLD1")
            .collect();
        assert_eq!(old.len(), 1, "{found:?}");
        assert!(old[0].snippet.contains("team label"));
        assert_eq!(old[0].line, 1);
    }

    /// Trivy's checks call `metadata.obj_by_path` to point a finding at part
    /// of the input, and keep tables on one long line.
    #[test]
    fn trivy_builtins_and_long_lines_are_supported() {
        let table = format!(
            "{{{}}}",
            (0..300)
                .map(|i| format!("\"k{i}\": \"value-{i}\""))
                .collect::<Vec<_>>()
                .join(", ")
        );
        let policy = Policy {
            path: "ns.rego".into(),
            source: format!("package user.kubernetes.NS1\nimport rego.v1\n\ntable := {table}\n\ndeny contains res if {{\n\tinput.metadata.namespace == \"default\"\n\ttable.k1 == \"value-1\"\n\tres := result.new(\"uses the default namespace\", metadata.obj_by_path(input.metadata, [\"namespace\"]))\n}}\n"),
        };
        assert!(policy.source.lines().any(|l| l.len() > 4096));
        let s = RegoScanner::new(&[policy]).unwrap();
        let pod = PRIVILEGED.replace("name: web", "name: web\n  namespace: default");
        let found = scan(&s, "pod.yaml", &pod);
        assert!(rules(&found).contains(&"misconfig:NS1"), "{found:?}");
    }

    /// A check from Trivy replaces the built-in one it duplicates, whether it
    /// carries the current ID or the older one.
    #[test]
    fn a_trivy_check_replaces_the_builtin_it_duplicates() {
        for id in ["KSV-0017", "KSV017"] {
            let policy = Policy {
                path: "privileged.rego".into(),
                source: format!("# METADATA\n# title: Privileged\n# custom:\n#   id: {id}\n#   severity: HIGH\n#   input:\n#     selector:\n#     - type: kubernetes\npackage builtin.kubernetes.KSV017\nimport rego.v1\ndeny contains \"theirs\" if input.spec.containers[_].securityContext.privileged\n"),
            };
            let s = RegoScanner::new(&[policy]).unwrap();
            let found = scan(&s, "pod.yaml", PRIVILEGED);
            let snippets: Vec<&str> = found.iter().map(|m| m.snippet.as_str()).collect();
            assert_eq!(snippets, ["theirs"], "{id}: {found:?}");
            assert_eq!(found[0].rule, format!("misconfig:{id}"));
        }
    }

    #[test]
    fn a_policy_that_does_not_parse_names_its_file() {
        let bad = Policy {
            path: "broken/x.rego".into(),
            source: "package x\n\ndeny contains { \n".into(),
        };
        let err = RegoScanner::new(&[bad]).err().expect("must fail");
        assert!(format!("{err:#}").contains("broken/x.rego"), "{err:#}");
    }

    #[test]
    fn yaml_that_is_not_kubernetes_is_clean() {
        let s = builtin();
        assert!(scan(
            &s,
            "ci.yml",
            "jobs:\n  build:\n    runs-on: ubuntu-latest\n"
        )
        .is_empty());
        assert!(scan(
            &s,
            "chart/templates/pod.yaml",
            "apiVersion: v1\nkind: Pod\nmetadata:\n  name: {{ .Values.x }\n"
        )
        .is_empty());
    }

    #[test]
    fn applies_to_dockerfiles_and_yaml() {
        let s = builtin();
        for p in [
            "Dockerfile",
            "svc/Dockerfile.prod",
            "api.dockerfile",
            "Containerfile",
            "k8s/pod.yaml",
            "deploy.YML",
            "images.tar!app/Dockerfile",
        ] {
            assert!(s.applies(Path::new(p)), "{p}");
        }
        for p in ["main.rs", "Dockerfile.md", "README", "values.json"] {
            assert!(!s.applies(Path::new(p)), "{p}");
        }
    }

    /// Checks from config run in the full pipeline; one that does not parse
    /// is reported as skipped and does not stop the scan.
    #[test]
    fn the_rules_pipeline_runs_user_checks_and_skips_broken_ones() {
        let good = Policy {
            path: "mine/team.rego".into(),
            source: "package mine.kubernetes.TEAM1\nimport rego.v1\ndeny contains \"no team label\" if not input.metadata.labels.team\n".into(),
        };
        let bad = Policy {
            path: "mine/broken.rego".into(),
            source: "package mine.broken\ndeny contains {\n".into(),
        };
        let (pipeline, skipped) = crate::pipeline_with_rules(
            crate::builtin_rules(),
            "",
            "",
            &[good, bad],
            exfil_core::SnippetPolicy::Redact,
            None,
        )
        .unwrap();
        assert_eq!(skipped, ["mine/broken.rego"]);
        let out = pipeline
            .run_file(Path::new("pod.yaml"), PRIVILEGED.as_bytes().to_vec())
            .unwrap();
        let rules: Vec<&str> = out.matches.iter().map(|m| m.rule.as_str()).collect();
        assert!(rules.contains(&"misconfig:TEAM1"), "{rules:?}");
        assert!(rules.contains(&"misconfig:KSV-0017"), "{rules:?}");
    }

    /// Trivy's own checks run here: point `EXFIL_TRIVY_CHECKS` at a checkout
    /// of aquasecurity/trivy-checks and run with `--ignored`.
    #[test]
    #[ignore = "needs a trivy-checks checkout in EXFIL_TRIVY_CHECKS"]
    fn trivy_checks_run() {
        fn walk(dir: &Path, out: &mut Vec<Policy>) {
            for e in std::fs::read_dir(dir).unwrap().flatten() {
                let p = e.path();
                let name = p.to_string_lossy().into_owned();
                if p.is_dir() {
                    walk(&p, out);
                } else if name.ends_with(".rego") && !name.ends_with("_test.rego") {
                    let source = std::fs::read_to_string(&p).unwrap();
                    out.push(Policy { path: name, source });
                }
            }
        }
        let root = std::env::var("EXFIL_TRIVY_CHECKS").expect("EXFIL_TRIVY_CHECKS");
        let mut policies = Vec::new();
        walk(Path::new(&root), &mut policies);
        let (s, skipped) = RegoScanner::new_lenient(&policies).unwrap();
        eprintln!(
            "{} modules, {} skipped: {skipped:#?}",
            policies.len(),
            skipped.len()
        );
        let t = std::time::Instant::now();
        for _ in 0..20 {
            scan(&s, "pod.yaml", PRIVILEGED);
        }
        eprintln!("one manifest: {:?}", t.elapsed() / 20);
        let pod = scan(&s, "pod.yaml", PRIVILEGED);
        eprintln!("pod: {:#?}", rules(&pod));
        let docker = scan(
            &s,
            "Dockerfile",
            "FROM ubuntu\nADD a.conf /etc/\nEXPOSE 22\nUSER root\n",
        );
        eprintln!(
            "dockerfile: {:#?}",
            docker
                .iter()
                .map(|m| (&m.rule, m.line, &m.snippet))
                .collect::<Vec<_>>()
        );
        assert!(rules(&pod).contains(&"misconfig:KSV-0017"), "{pod:#?}");
        assert!(rules(&docker).contains(&"misconfig:DS-0002"), "{docker:#?}");
        assert!(skipped.is_empty(), "{skipped:#?}");
    }

    #[test]
    fn the_default_pipeline_reports_a_privileged_pod() {
        let out = crate::default_pipeline()
            .unwrap()
            .run_file(Path::new("pod.yaml"), PRIVILEGED.as_bytes().to_vec())
            .unwrap();
        assert!(
            out.matches.iter().any(|m| m.rule == "misconfig:KSV-0017"),
            "{:?}",
            out.matches
        );
    }
}
