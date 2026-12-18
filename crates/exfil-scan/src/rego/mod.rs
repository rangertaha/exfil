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
//! Terraform files are read as conftest reads them
//! (`input.resource.aws_s3_bucket.logs`; see [`terraform`]), and
//! CloudFormation templates as the template object (`input.Resources.<id>`;
//! see [`cloudformation`]): Trivy's own Terraform and CloudFormation checks
//! read a cloud model built by its Go code instead, and do not run here.
//! Helm charts are rendered with `helm template` and checked as the
//! Kubernetes manifests they produce (see [`helm`]).
//!
//! A small set of checks is built in; more come from `.rego` files listed
//! under `[plugins.rego] policies`.

pub mod cloudformation;
pub mod dockerfile;
pub mod helm;
pub mod kubernetes;
mod lines;
pub mod terraform;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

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
const BUILTIN: [(&str, &str); 26] = [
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
    ("builtin/lib_tf.rego", include_str!("policies/lib_tf.rego")),
    ("builtin/tf001.rego", include_str!("policies/tf001.rego")),
    ("builtin/tf002.rego", include_str!("policies/tf002.rego")),
    ("builtin/tf003.rego", include_str!("policies/tf003.rego")),
    ("builtin/tf004.rego", include_str!("policies/tf004.rego")),
    ("builtin/tf005.rego", include_str!("policies/tf005.rego")),
    ("builtin/tf006.rego", include_str!("policies/tf006.rego")),
    ("builtin/tf007.rego", include_str!("policies/tf007.rego")),
    ("builtin/tf008.rego", include_str!("policies/tf008.rego")),
    (
        "builtin/lib_cfn.rego",
        include_str!("policies/lib_cfn.rego"),
    ),
    ("builtin/cf001.rego", include_str!("policies/cf001.rego")),
    ("builtin/cf002.rego", include_str!("policies/cf002.rego")),
    ("builtin/cf003.rego", include_str!("policies/cf003.rego")),
    ("builtin/cf004.rego", include_str!("policies/cf004.rego")),
    ("builtin/cf005.rego", include_str!("policies/cf005.rego")),
    ("builtin/cf006.rego", include_str!("policies/cf006.rego")),
];

/// The configuration a check reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Input {
    Dockerfile,
    Kubernetes,
    Terraform,
    CloudFormation,
}

/// What a file is, for the checks. A YAML file may be Kubernetes manifests
/// or a CloudFormation template (decided by content), a JSON file may be a
/// CloudFormation template, and a chart's rendered manifests are Kubernetes
/// input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileKind {
    Dockerfile,
    Terraform,
    /// `.yaml`/`.yml`: Kubernetes documents and/or a CloudFormation template.
    Yaml,
    /// `.json`/`.template`: a CloudFormation template, if its content is one.
    Json,
    Chart,
    /// `.tgz`/`.tar.gz`: a packaged Helm chart, if its content is one.
    ChartPackage,
}

impl FileKind {
    /// The input kinds a file of this kind can produce, for `applies`.
    fn inputs(self) -> &'static [Input] {
        match self {
            FileKind::Dockerfile => &[Input::Dockerfile],
            FileKind::Terraform => &[Input::Terraform],
            FileKind::Yaml => &[Input::Kubernetes, Input::CloudFormation],
            FileKind::Json => &[Input::CloudFormation],
            FileKind::Chart | FileKind::ChartPackage => &[Input::Kubernetes],
        }
    }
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

/// Evaluates Rego checks against Dockerfiles, Kubernetes manifests,
/// Terraform files and Helm charts.
pub struct RegoScanner {
    engine: regorus::Engine,
    checks: Vec<Check>,
    /// The `helm` binary that renders charts; without one, charts are
    /// reported as not checked.
    helm: Option<PathBuf>,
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
            let name = match engine.add_policy(path.to_string(), hoist_imports(source)) {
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
        let helm = helm::find_on_path();
        Ok((
            Self {
                engine,
                checks,
                helm,
            },
            skipped,
        ))
    }

    /// Render Helm charts with `helm` (`None`: do not render them), in place
    /// of the one found on `PATH`.
    pub fn with_helm(mut self, helm: Option<PathBuf>) -> Self {
        self.helm = helm;
        self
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
                        key: None,
                    };
                    if !out.iter().any(|o| {
                        o.rule == m.rule
                            && o.line == m.line
                            && o.path == m.path
                            && o.snippet == m.snippet
                    }) {
                        out.push(m);
                    }
                }
            }
        }
    }
}

/// What a file holds for the checks: a Dockerfile, YAML manifests, a
/// Terraform file, or a Helm chart's `Chart.yaml`.
fn file_kind(path: &Path) -> Option<FileKind> {
    let name = path.to_string_lossy();
    let name = name
        .rsplit(['/', '\\', '!'])
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let ext = name.rsplit_once('.').map(|(_, e)| e);
    if name == "chart.yaml" {
        return Some(FileKind::Chart);
    }
    if name.ends_with(".tgz") || name.ends_with(".tar.gz") {
        return Some(FileKind::ChartPackage);
    }
    if matches!(ext, Some("yaml" | "yml")) {
        return Some(FileKind::Yaml);
    }
    if matches!(ext, Some("json" | "template")) {
        return Some(FileKind::Json);
    }
    if ext == Some("tf") {
        return Some(FileKind::Terraform);
    }
    let docker = name == "dockerfile"
        || name == "containerfile"
        || matches!(ext, Some("dockerfile" | "containerfile"))
        || ((name.starts_with("dockerfile.") || name.starts_with("containerfile."))
            && !matches!(
                ext,
                Some("md" | "txt" | "rst" | "dockerignore" | "orig" | "bak")
            ));
    docker.then_some(FileKind::Dockerfile)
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
        "terraform" | "tf" => Some(Input::Terraform),
        "cloudformation" | "cloud_formation" | "cfn" => Some(Input::CloudFormation),
        _ => None,
    }
}

/// Move a module's `import` statements to just after its `package` line.
///
/// regorus (like OPA in strict mode) rejects an `import` after a rule, but
/// some Trivy checks have one there and OPA accepts it. Only `import` at the
/// start of a line is moved, so one inside a rule body or a string is left
/// alone. Moving lines only shifts a parse error's reported line, never a
/// finding's.
fn hoist_imports(source: &str) -> String {
    let lines: Vec<&str> = source.lines().collect();
    let is_import = |l: &&str| l.starts_with("import ");
    let Some(pkg) = lines.iter().position(|l| l.starts_with("package ")) else {
        return source.to_string();
    };
    // The first line after the package that is not blank, a comment, or an
    // import: where rules begin. An import after it is out of order.
    let first_rule = lines[pkg + 1..].iter().position(|l| {
        let t = l.trim();
        !t.is_empty() && !t.starts_with('#') && !l.starts_with("import ")
    });
    let Some(first_rule) = first_rule else {
        return source.to_string();
    };
    if !lines[pkg + 1 + first_rule..].iter().any(is_import) {
        return source.to_string(); // every import is already before the rules
    }
    let imports: Vec<&str> = lines[pkg + 1..]
        .iter()
        .copied()
        .filter(|l| is_import(l))
        .collect();
    let mut out = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        if i == pkg {
            out.push(*line);
            out.extend(imports.iter().copied());
        } else if !(i > pkg && is_import(line)) {
            out.push(*line);
        }
    }
    out.join("\n")
}

/// The rules a module defines that report findings: Trivy and conftest run
/// the ones named `deny`, `warn` or `violation`, alone or with a `_<suffix>`
/// (`deny_images`, `warn_latest`). A name that merely begins with one of
/// those words (`warning`, `denylist`) is a different rule and is left out,
/// so its value is not mistaken for a finding.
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
                .any(|base| {
                    ident == *base
                        || ident
                            .strip_prefix(base)
                            .is_some_and(|rest| rest.starts_with('_'))
                })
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
        let Some(kind) = file_kind(path) else {
            return false;
        };
        self.checks.iter().any(|c| kind.inputs().contains(&c.input))
    }

    /// A packaged chart is a gzip file; everything else must be text.
    fn binary_safe(&self) -> bool {
        true
    }

    fn scan(&self, path: &Path, content: &[u8]) -> Result<Vec<Match>> {
        let shown = path.to_string_lossy().into_owned();
        if file_kind(path) == Some(FileKind::ChartPackage) {
            let mut out = Vec::new();
            let inputs = self.chart_package(content, &shown)?;
            if !inputs.is_empty() {
                let mut engine = self.engine.clone();
                for (file, line, value) in inputs {
                    self.evaluate(&mut engine, value, Input::Kubernetes, line, &file, &mut out);
                }
            }
            return Ok(out);
        }
        let (Some(kind), Ok(text)) = (file_kind(path), std::str::from_utf8(content)) else {
            return Ok(Vec::new());
        };
        // Each input, the kind of check that reads it, the file it is
        // reported against, and the line its document starts on.
        let mut inputs: Vec<(Input, String, u32, Json)> = Vec::new();
        match kind {
            FileKind::ChartPackage => {}
            FileKind::Chart => {
                inputs.extend(
                    self.chart(path, &shown)?
                        .into_iter()
                        .map(|(f, l, v)| (Input::Kubernetes, f, l, v)),
                );
            }
            FileKind::Dockerfile => {
                let input = dockerfile::input(&shown, text);
                if !input["Stages"].as_array().is_none_or(Vec::is_empty) {
                    inputs.push((Input::Dockerfile, shown, 1, input));
                }
            }
            FileKind::Terraform => {
                inputs.extend(terraform::input(text).map(|v| (Input::Terraform, shown, 1, v)));
            }
            FileKind::Yaml => {
                // A chart's template is checked through the rendered chart.
                if self.helm.is_none()
                    || !(helm::is_template(path) || helm::is_packaged_template(path))
                {
                    inputs.extend(kubernetes::manifests(text).into_iter().map(|mut m| {
                        lines::stamp(&mut m.value, &m.text, m.line);
                        (Input::Kubernetes, shown.clone(), m.line, m.value)
                    }));
                }
                // The same file may also be a CloudFormation template.
                inputs.extend(cloudformation::input(text).map(|mut v| {
                    lines::stamp(&mut v, text, 1);
                    (Input::CloudFormation, shown.clone(), 1, v)
                }));
            }
            FileKind::Json => {
                inputs.extend(cloudformation::input(text).map(|mut v| {
                    lines::stamp(&mut v, text, 1);
                    (Input::CloudFormation, shown, 1, v)
                }));
            }
        }
        let mut out = Vec::new();
        if inputs.is_empty() {
            return Ok(out);
        }
        let mut engine = self.engine.clone();
        for (input, file, line, value) in inputs {
            self.evaluate(&mut engine, value, input, line, &file, &mut out);
        }
        Ok(out)
    }
}

impl RegoScanner {
    /// The manifests a packaged chart renders to, each reported against the
    /// template inside the package (`web-1.0.0.tgz!web/templates/x.yaml`).
    /// Any other gzip tar gives none.
    fn chart_package(&self, bytes: &[u8], shown: &str) -> Result<Vec<(String, u32, Json)>> {
        let Some(dir) = helm::packaged_chart(bytes) else {
            return Ok(Vec::new());
        };
        let Some(bin) = &self.helm else {
            anyhow::bail!("Helm chart not checked: helm is not installed (or not on PATH)");
        };
        let rendered = helm::render_package(bin, bytes)?;
        Ok(helm::documents(&rendered)
            .into_iter()
            .flat_map(|doc| {
                let file = format!("{shown}!{dir}/{}", doc.template);
                kubernetes::manifests(&doc.text)
                    .into_iter()
                    .map(move |m| (file.clone(), 1, m.value))
            })
            .collect())
    }

    /// The manifests the chart whose `Chart.yaml` is at `path` renders to,
    /// each with the template it came from. A chart that is not on disk, or
    /// is a subchart its parent renders, gives none; one that cannot be
    /// rendered is an error, so the scan says it went unchecked.
    fn chart(&self, path: &Path, shown: &str) -> Result<Vec<(String, u32, Json)>> {
        let Some(dir) = helm::chart_dir(path) else {
            return Ok(Vec::new());
        };
        if helm::is_subchart(dir) {
            return Ok(Vec::new());
        }
        let Some(bin) = &self.helm else {
            anyhow::bail!("Helm chart not checked: helm is not installed (or not on PATH)");
        };
        let rendered = helm::render(bin, dir)?;
        let base = Path::new(shown).parent().unwrap_or(Path::new(""));
        Ok(helm::documents(&rendered)
            .into_iter()
            .flat_map(|doc| {
                let file = base.join(&doc.template).to_string_lossy().into_owned();
                // Lines in the rendered output are not the template's.
                kubernetes::manifests(&doc.text)
                    .into_iter()
                    .map(move |m| (file.clone(), 1, m.value))
            })
            .collect())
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
        // The Deployment starts on line 13; its pod spec, where hostNetwork
        // is set, on line 20.
        assert_eq!(host.line, 20);
    }

    #[test]
    fn a_finding_is_reported_at_the_container_it_is_about() {
        let pod = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\nspec:\n  containers:\n  - name: ok\n    image: nginx:1.27\n    securityContext:\n      allowPrivilegeEscalation: false\n  - name: bad\n    image: nginx:1.27\n    securityContext:\n      privileged: true\n      allowPrivilegeEscalation: false\n";
        let found = scan(&builtin(), "pod.yaml", pod);
        assert_eq!(rules(&found), ["misconfig:KSV-0017"]);
        assert_eq!(found[0].line, 11, "the second container starts on line 11");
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

    /// A rule whose name merely begins with "warn"/"deny" (a helper like
    /// `warning`) is not a report rule, so its value is not reported.
    #[test]
    fn a_rule_named_like_a_report_rule_is_not_one() {
        let policy = Policy {
            path: "w.rego".into(),
            source: "package user.kubernetes.W1\nimport rego.v1\nwarning := \"be careful\"\ndenylist := [\"x\"]\ndeny contains \"real\" if input.kind == \"Pod\"\nwarn_latest contains \"old\" if input.kind == \"Pod\"\n".into(),
        };
        let s = RegoScanner::new(&[policy]).unwrap();
        let found = scan(&s, "pod.yaml", PRIVILEGED);
        let mut msgs: Vec<&str> = found
            .iter()
            .filter(|m| m.rule == "misconfig:W1")
            .map(|m| m.snippet.as_str())
            .collect();
        msgs.sort_unstable();
        // `deny` and `warn_latest` report; `warning`/`denylist` do not.
        assert_eq!(msgs, ["old", "real"], "{found:#?}");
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
    fn applies_to_dockerfiles_yaml_terraform_json_and_charts() {
        let s = builtin();
        for p in [
            "Dockerfile",
            "svc/Dockerfile.prod",
            "api.dockerfile",
            "Containerfile",
            "k8s/pod.yaml",
            "deploy.YML",
            "images.tar!app/Dockerfile",
            "infra/main.tf",
            "chart/Chart.yaml",
            "infra/stack.json",
            "cfn/vpc.template",
            "values.json",
        ] {
            assert!(s.applies(Path::new(p)), "{p}");
        }
        for p in ["main.rs", "Dockerfile.md", "README", "x.tfvars"] {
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

    const RISKY_TF: &str = r#"resource "aws_s3_bucket" "logs" {
  bucket = "logs"
  acl    = "public-read"
}

resource "aws_s3_bucket_public_access_block" "logs" {
  bucket             = aws_s3_bucket.logs.id
  block_public_acls  = true
  block_public_policy = false
  ignore_public_acls = true
  restrict_public_buckets = true
}

resource "aws_security_group" "bastion" {
  ingress {
    from_port   = 0
    to_port     = 1024
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_ebs_volume" "data" {
  size = 10
}

resource "aws_db_instance" "main" {
  engine              = "postgres"
  storage_encrypted   = true
  publicly_accessible = true
}

resource "aws_iam_policy" "admin" {
  policy = <<POLICY
{"Version": "2012-10-17", "Statement": {"Effect": "Allow", "Action": "*", "Resource": "*"}}
POLICY
}

resource "google_storage_bucket_iam_member" "pub" {
  bucket = "b"
  role   = "roles/storage.objectViewer"
  member = "allUsers"
}

resource "google_compute_firewall" "ssh" {
  source_ranges = ["0.0.0.0/0"]
  allow {
    protocol = "tcp"
    ports    = ["80", "20-30"]
  }
}

resource "azurerm_storage_container" "c" {
  container_access_type = "blob"
}
"#;

    #[test]
    fn risky_terraform_is_reported_at_its_lines() {
        let found = scan(&builtin(), "infra/main.tf", RISKY_TF);
        assert_eq!(
            rules(&found),
            [
                "misconfig:TF-0001",
                "misconfig:TF-0002",
                "misconfig:TF-0003",
                "misconfig:TF-0004",
                "misconfig:TF-0005",
                "misconfig:TF-0006",
                "misconfig:TF-0007",
                "misconfig:TF-0008",
            ],
            "{found:#?}"
        );
        let at = |rule: &str| {
            let mut l: Vec<u32> = found
                .iter()
                .filter(|m| m.rule == rule)
                .map(|m| m.line)
                .collect();
            l.sort_unstable();
            l
        };
        assert_eq!(at("misconfig:TF-0001"), [3], "the acl line");
        assert_eq!(at("misconfig:TF-0002"), [9], "only the setting that is off");
        assert_eq!(
            at("misconfig:TF-0003"),
            [15, 47],
            "the ingress and allow blocks"
        );
        assert_eq!(
            at("misconfig:TF-0004"),
            [23],
            "a missing setting points at the block"
        );
        let tf3 = found
            .iter()
            .find(|m| m.rule == "misconfig:TF-0003")
            .unwrap();
        assert_eq!(tf3.severity, Some(Severity::Critical));
        assert!(tf3.snippet.contains("bastion") || tf3.snippet.contains("ssh"));
    }

    #[test]
    fn careful_terraform_and_unknown_values_are_clean() {
        let text = r#"variable "public" { default = false }

resource "aws_s3_bucket" "logs" {
  bucket = "logs"
}

resource "aws_s3_bucket_acl" "logs" {
  bucket = aws_s3_bucket.logs.id
  acl    = var.acl
}

resource "aws_security_group" "web" {
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.office_cidr]
  }
}

resource "aws_ebs_volume" "data" {
  encrypted = var.encrypt
}

resource "aws_db_instance" "aurora" {
  engine = "aurora-postgresql"
}

data "aws_iam_policy_document" "read" {
  statement {
    actions   = ["s3:GetObject"]
    resources = ["*"]
  }
}
"#;
        let found = scan(&builtin(), "main.tf", text);
        assert!(found.is_empty(), "{found:#?}");
    }

    /// A Terraform check people write themselves reads the same input.
    #[test]
    fn a_users_terraform_check_runs() {
        let policy = Policy {
            path: "mine/tags.rego".into(),
            source: "package mine.terraform.TAG1\nimport rego.v1\ndeny contains res if {\n\tsome name, b in input.resource.aws_s3_bucket\n\tnot b.tags.owner\n\tres := result.new(sprintf(\"bucket %s has no owner tag\", [name]), b)\n}\n".into(),
        };
        let s = RegoScanner::new(&[policy]).unwrap();
        let found = scan(&s, "main.tf", RISKY_TF);
        let tag: Vec<&Match> = found
            .iter()
            .filter(|m| m.rule == "misconfig:TAG1")
            .collect();
        assert_eq!(tag.len(), 1, "{found:#?}");
        assert_eq!(tag[0].line, 1);
    }

    #[test]
    fn terraform_that_does_not_parse_is_clean() {
        assert!(scan(&builtin(), "main.tf", "resource \"x\" {\n  a = \n").is_empty());
    }

    /// A chart on disk: a privileged pod when its default values are used.
    fn chart(root: &Path) -> PathBuf {
        let dir = root.join("web");
        std::fs::create_dir_all(dir.join("templates")).unwrap();
        std::fs::write(
            dir.join("Chart.yaml"),
            "apiVersion: v2\nname: webapp\nversion: 0.1.0\n",
        )
        .unwrap();
        std::fs::write(dir.join("values.yaml"), "privileged: true\n").unwrap();
        std::fs::write(
            dir.join("templates/pod.yaml"),
            "apiVersion: v1\nkind: Pod\nmetadata:\n  name: {{ .Release.Name }}\nspec:\n  containers:\n  - name: app\n    image: nginx:1.27\n    securityContext:\n      privileged: {{ .Values.privileged }}\n      allowPrivilegeEscalation: false\n",
        )
        .unwrap();
        dir
    }

    #[test]
    fn a_helm_chart_is_rendered_and_reported_against_its_template() {
        let Some(bin) = helm::find_on_path() else {
            eprintln!("helm is not installed; skipping");
            return;
        };
        let root = tempfile::tempdir().unwrap();
        let dir = chart(root.path());
        let s = builtin().with_helm(Some(bin));
        let manifest = dir.join("Chart.yaml");
        let found = s
            .scan(&manifest, &std::fs::read(&manifest).unwrap())
            .unwrap();
        assert_eq!(rules(&found), ["misconfig:KSV-0017"], "{found:#?}");
        let template = dir.join("templates/pod.yaml");
        assert_eq!(found[0].path, template.to_string_lossy());
        // The template itself is checked through the chart, not again as
        // written.
        let raw = s
            .scan(&template, &std::fs::read(&template).unwrap())
            .unwrap();
        assert!(raw.is_empty(), "{raw:#?}");
    }

    /// The chart from [`chart`], packaged the way `helm package` does.
    fn packaged(root: &Path) -> Vec<u8> {
        let dir = chart(root);
        let mut tar = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::fast(),
        ));
        for name in ["Chart.yaml", "values.yaml", "templates/pod.yaml"] {
            tar.append_path_with_name(dir.join(name), format!("web/{name}"))
                .unwrap();
        }
        tar.into_inner().unwrap().finish().unwrap()
    }

    #[test]
    fn a_packaged_chart_is_rendered_from_its_archive() {
        let root = tempfile::tempdir().unwrap();
        let bytes = packaged(root.path());
        assert_eq!(helm::packaged_chart(&bytes).as_deref(), Some("web"));
        assert_eq!(helm::packaged_chart(b"not gzip"), None);
        assert!(helm::is_packaged_template(Path::new(
            "dist/web-0.1.0.tgz!web/templates/pod.yaml"
        )));
        assert!(helm::is_packaged_template(Path::new(
            "web.tgz!web/charts/db/templates/x.yaml"
        )));
        assert!(!helm::is_packaged_template(Path::new(
            "app.tgz!k8s/pod.yaml"
        )));
        assert!(!helm::is_packaged_template(Path::new(
            "web/templates/pod.yaml"
        )));

        let err = builtin()
            .with_helm(None)
            .scan(Path::new("web-0.1.0.tgz"), &bytes)
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("helm is not installed"),
            "{err:#}"
        );
        // Any other tarball is none of the scanner's business.
        let other = {
            let mut tar = tar::Builder::new(flate2::write::GzEncoder::new(
                Vec::new(),
                flate2::Compression::fast(),
            ));
            let mut h = tar::Header::new_gnu();
            h.set_size(1);
            h.set_cksum();
            tar.append_data(&mut h, "src/a.txt", &b"x"[..]).unwrap();
            tar.into_inner().unwrap().finish().unwrap()
        };
        assert!(builtin()
            .with_helm(None)
            .scan(Path::new("src.tar.gz"), &other)
            .unwrap()
            .is_empty());

        let Some(bin) = helm::find_on_path() else {
            eprintln!("helm is not installed; skipping the render");
            return;
        };
        let found = builtin()
            .with_helm(Some(bin))
            .scan(Path::new("dist/web-0.1.0.tgz"), &bytes)
            .unwrap();
        assert_eq!(rules(&found), ["misconfig:KSV-0017"], "{found:#?}");
        assert_eq!(found[0].path, "dist/web-0.1.0.tgz!web/templates/pod.yaml");
    }

    #[test]
    fn a_chart_that_cannot_be_rendered_is_an_error() {
        let root = tempfile::tempdir().unwrap();
        let dir = chart(root.path());
        let manifest = dir.join("Chart.yaml");
        let bytes = std::fs::read(&manifest).unwrap();
        let err = builtin()
            .with_helm(None)
            .scan(&manifest, &bytes)
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("helm is not installed"),
            "{err:#}"
        );
        if let Some(bin) = helm::find_on_path() {
            std::fs::write(
                dir.join("templates/bad.yaml"),
                "{{ .Values.x | nosuchfunc }}\n",
            )
            .unwrap();
            let err = builtin()
                .with_helm(Some(bin))
                .scan(&manifest, &bytes)
                .unwrap_err();
            assert!(
                format!("{err:#}").contains("helm template failed"),
                "{err:#}"
            );
        }
    }

    /// A chart inside an archive has no directory to render: nothing is
    /// reported, and no error.
    #[test]
    fn a_chart_in_an_archive_is_not_rendered() {
        let found = builtin()
            .with_helm(None)
            .scan(
                Path::new("charts.tgz!web/Chart.yaml"),
                b"apiVersion: v2\nname: web\n",
            )
            .unwrap();
        assert!(found.is_empty());
    }

    const RISKY_CFN: &str = r#"AWSTemplateFormatVersion: "2010-09-09"
Resources:
  Logs:
    Type: AWS::S3::Bucket
    Properties:
      BucketName: !Ref NameParam
      AccessControl: PublicRead
  Bastion:
    Type: AWS::EC2::SecurityGroup
    Properties:
      GroupDescription: bastion
      SecurityGroupIngress:
        - IpProtocol: tcp
          FromPort: 22
          ToPort: 22
          CidrIp: 0.0.0.0/0
  Data:
    Type: AWS::EC2::Volume
    Properties:
      Size: 10
  Db:
    Type: AWS::RDS::DBInstance
    Properties:
      Engine: postgres
      StorageEncrypted: true
      PubliclyAccessible: true
  Admin:
    Type: AWS::IAM::ManagedPolicy
    Properties:
      PolicyDocument:
        Statement:
          - Effect: Allow
            Action: "*"
            Resource: "*"
"#;

    #[test]
    fn risky_cloudformation_is_reported_at_its_resources() {
        let found = scan(&builtin(), "infra/stack.yaml", RISKY_CFN);
        assert_eq!(
            rules(&found),
            [
                "misconfig:CF-0001",
                "misconfig:CF-0003",
                "misconfig:CF-0004",
                "misconfig:CF-0005",
                "misconfig:CF-0006",
            ],
            "{found:#?}"
        );
        let at = |rule: &str| found.iter().find(|m| m.rule == rule).map(|m| m.line);
        assert_eq!(at("misconfig:CF-0001"), Some(3), "the Logs resource line");
        assert_eq!(
            at("misconfig:CF-0003"),
            Some(8),
            "the Bastion resource line"
        );
        assert_eq!(at("misconfig:CF-0004"), Some(17), "the Data volume line");
        let cf3 = found
            .iter()
            .find(|m| m.rule == "misconfig:CF-0003")
            .unwrap();
        assert_eq!(cf3.severity, Some(Severity::Critical));
        assert!(cf3.snippet.contains("Bastion"), "{}", cf3.snippet);
    }

    /// A parameter default is resolved within the template, so a dangerous
    /// default is caught; and a FindInMap lookup through the Mappings section
    /// is too.
    #[test]
    fn cloudformation_parameter_and_mapping_defaults_are_checked() {
        let text = r#"Parameters:
  AclParam:
    Type: String
    Default: PublicRead
Mappings:
  Net:
    prod:
      Cidr: 0.0.0.0/0
Resources:
  Bucket:
    Type: AWS::S3::Bucket
    Properties:
      AccessControl: !Ref AclParam
  Sg:
    Type: AWS::EC2::SecurityGroup
    Properties:
      SecurityGroupIngress:
        - IpProtocol: tcp
          FromPort: 22
          ToPort: 22
          CidrIp: !FindInMap [Net, prod, Cidr]
"#;
        let found = scan(&builtin(), "stack.yaml", text);
        let r = rules(&found);
        assert!(
            r.contains(&"misconfig:CF-0001"),
            "ACL from a parameter default: {found:#?}"
        );
        assert!(
            r.contains(&"misconfig:CF-0003"),
            "CIDR from a mapping: {found:#?}"
        );
    }

    /// A parameter with no default stays unresolved, so a value that only
    /// becomes dangerous at deploy time is not reported.
    #[test]
    fn an_unresolved_parameter_is_not_reported() {
        let text = "Parameters:\n  AclParam:\n    Type: String\nResources:\n  Bucket:\n    Type: AWS::S3::Bucket\n    Properties:\n      AccessControl: !Ref AclParam\n";
        assert!(scan(&builtin(), "stack.yaml", text).is_empty());
    }

    #[test]
    fn a_json_cloudformation_template_is_scanned() {
        let text = r#"{
  "AWSTemplateFormatVersion": "2010-09-09",
  "Resources": {
    "Vol": {
      "Type": "AWS::EC2::Volume",
      "Properties": { "Size": 10, "Encrypted": false }
    }
  }
}
"#;
        let found = scan(&builtin(), "stack.json", text);
        assert_eq!(rules(&found), ["misconfig:CF-0004"], "{found:#?}");
        assert_eq!(found[0].line, 4);
    }

    #[test]
    fn careful_cloudformation_and_unknown_values_are_clean() {
        let text = r#"AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  Cidr:
    Type: String
Resources:
  Logs:
    Type: AWS::S3::Bucket
    Properties:
      AccessControl: Private
      PublicAccessBlockConfiguration:
        BlockPublicAcls: true
        BlockPublicPolicy: true
        IgnorePublicAcls: true
        RestrictPublicBuckets: true
  Web:
    Type: AWS::EC2::SecurityGroup
    Properties:
      GroupDescription: web
      SecurityGroupIngress:
        - IpProtocol: tcp
          FromPort: 22
          ToPort: 22
          CidrIp: !Ref Cidr
  Vol:
    Type: AWS::EC2::Volume
    Properties:
      Encrypted: true
  Aurora:
    Type: AWS::RDS::DBInstance
    Properties:
      Engine: aurora-postgresql
"#;
        let found = scan(&builtin(), "stack.yaml", text);
        assert!(found.is_empty(), "{found:#?}");
    }

    /// The public-access-block check fires when a setting is left out, not
    /// only when it is false.
    #[test]
    fn a_missing_public_access_block_setting_is_reported() {
        let text = "Resources:\n  B:\n    Type: AWS::S3::Bucket\n    Properties:\n      PublicAccessBlockConfiguration:\n        BlockPublicAcls: true\n";
        let found = scan(&builtin(), "s.yaml", text);
        let ids: Vec<&str> = rules(&found);
        assert!(ids.contains(&"misconfig:CF-0002"), "{found:#?}");
    }

    /// A CloudFormation check people write themselves reads the same input.
    #[test]
    fn a_users_cloudformation_check_runs() {
        let policy = Policy {
            path: "mine/tags.rego".into(),
            source: "package mine.cloudformation.CFN1\nimport rego.v1\ndeny contains res if {\n\tsome id, r in input.Resources\n\tr.Type == \"AWS::S3::Bucket\"\n\tres := result.new(sprintf(\"bucket %s\", [id]), r)\n}\n".into(),
        };
        let s = RegoScanner::new(&[policy]).unwrap();
        let found = scan(&s, "stack.yaml", RISKY_CFN);
        let mine: Vec<&Match> = found
            .iter()
            .filter(|m| m.rule == "misconfig:CFN1")
            .collect();
        assert_eq!(mine.len(), 1, "{found:#?}");
        assert_eq!(mine[0].line, 3);
    }

    /// A Kubernetes manifest in a .yaml file is still checked as Kubernetes,
    /// not mistaken for CloudFormation.
    #[test]
    fn kubernetes_and_cloudformation_do_not_collide() {
        assert_eq!(
            rules(&scan(&builtin(), "pod.yaml", PRIVILEGED)),
            ["misconfig:KSV-0017"]
        );
        let found = scan(&builtin(), "stack.yaml", RISKY_CFN);
        assert!(
            !rules(&found).iter().any(|r| r.starts_with("misconfig:KSV")),
            "{found:#?}"
        );
    }

    /// A check whose `import` comes after a definition (some Trivy checks do
    /// this; OPA accepts it, regorus does not) is loaded by hoisting the
    /// import, so it runs instead of being skipped.
    #[test]
    fn a_check_with_a_late_import_is_loaded_and_runs() {
        let policy = Policy {
            path: "late.rego".into(),
            source: "# METADATA\n# title: late import\n# custom:\n#   id: LATE1\n#   severity: HIGH\n#   input:\n#     selector:\n#     - type: kubernetes\npackage user.kubernetes.LATE1\n\nimport rego.v1\n\nbad := \"default\"\n\nimport data.exfil.lib.k8s\n\ndeny contains res if {\n\tinput.metadata.namespace == bad\n\tsome c in k8s.containers\n\tres := result.new(sprintf(\"%s in the default namespace\", [c.name]), c)\n}\n".into(),
        };
        // new() is strict: it would error if the module did not parse.
        let s = RegoScanner::new(&[policy]).unwrap();
        let pod = PRIVILEGED.replace("name: web", "name: web\n  namespace: default");
        let found = scan(&s, "pod.yaml", &pod);
        assert!(rules(&found).contains(&"misconfig:LATE1"), "{found:#?}");
    }

    #[test]
    fn hoist_imports_reorders_only_when_needed() {
        // Already-ordered source is returned unchanged.
        let ok = "package a\nimport rego.v1\n\ndeny := true\n";
        assert_eq!(hoist_imports(ok), ok);
        // A late import is moved up to just after the package line.
        let late = "package a\nimport rego.v1\n\nx := 1\n\nimport data.lib.b\n\ndeny := true\n";
        let fixed = hoist_imports(late);
        let lines: Vec<&str> = fixed.lines().collect();
        assert_eq!(lines[0], "package a");
        assert_eq!(lines[1], "import rego.v1");
        assert_eq!(lines[2], "import data.lib.b");
        assert!(!fixed.contains("x := 1\n\nimport"), "{fixed}");
        assert_eq!(fixed.matches("import data.lib.b").count(), 1);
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
