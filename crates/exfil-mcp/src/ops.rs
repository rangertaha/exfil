//! The operations behind the MCP tools.
//!
//! Each function is one tool, returning what the agent sees as
//! `structuredContent` (or a typed error). They make the same library calls
//! as the CLI ([`exfil_engine::setup`], [`exfil_remote::target`]), so an
//! agent's scan applies the same ruleset as a shell scan.
//!
//! Each operation opens the store it needs and drops it on return. This is
//! cheap: `exfil_store` keeps one connection per store per process (reopening
//! while the last one was closing corrupted reads). `clean` releases it
//! before deleting the directory.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use exfil_engine::setup::{build_pipeline, open_catalog, open_findings};
use exfil_model::PathScorer;
use exfil_remote::target::{self, Options, Target};
use exfil_report::{reporter_for, Analysis};
use exfil_store::Store;

use crate::error::{ErrorKind, ToolError};
use crate::output::{
    decode_cursor, encode_cursor, mask_secrets, mask_url, severity_word, withheld_snippet,
    withhold_value, AnalyzeResult, BySeverity, ChangeResult, ComponentOut, ConfigResult,
    CountResult, Coverage, CweResult, DatasetOut, DatasetsResult, EvalPointOut, EvalResult,
    ExportResult, FeedOut, FeedsResult, Finding, FlaggedResult, GcResult, GetResult, GraphResult,
    ModelResult, ModelsResult, NeighborOut, NeighborsResult, PluginSettingsResult, PullResult,
    PulledOut, RemoveResult, RuleOut, RulesResult, RunOut, RunsResult, ScanResult, ScoreResult,
    SearchResult, SettingOut, SourceOut, SourcesResult, StatsResult, TrainResult, Warning,
};
use serde_json::Value;

/// Where to find the findings store, the catalog and the config.
#[derive(Debug, Clone)]
pub struct Ctx {
    /// The findings store directory (the `--store` path).
    pub store_dir: PathBuf,
    /// An explicit config path, or `None` for the user default.
    pub config: Option<PathBuf>,
}

impl Ctx {
    /// The config path as the setup helpers want it.
    pub(crate) fn config(&self) -> Option<&Path> {
        self.config.as_deref()
    }

    /// Open the findings store.
    pub async fn findings(&self) -> Result<Store> {
        open_findings(&self.store_dir, self.config()).await
    }

    /// Open the catalog store (datasets, rules, CWE, feeds, plugin settings).
    pub async fn catalog(&self) -> Result<Store> {
        open_catalog(self.config()).await
    }
}

// ── Reading the findings graph ───────────────────────────────────────────────

/// One page of stored findings, worst first, with unredacted snippets
/// withheld.
pub async fn search(
    ctx: &Ctx,
    query: &str,
    limit: usize,
    cursor: Option<&str>,
) -> std::result::Result<SearchResult, ToolError> {
    let offset = match cursor {
        Some(c) => decode_cursor(c, query)?,
        None => 0,
    };
    let store = ctx.findings().await?;
    let mut suppressor = exfil_engine::suppress::Suppressor::for_store(&store).await;
    let (all, hidden): (Vec<_>, Vec<_>) = store
        .search_stored(query)
        .await?
        .into_iter()
        .partition(|f| suppressor.check(&f.m).is_none());
    let page: Vec<Finding> = all
        .iter()
        .skip(offset)
        .take(limit)
        .map(Finding::from)
        .collect();
    let returned = page.len();
    let next = offset + returned;
    Ok(SearchResult {
        findings: page,
        total: all.len() as u64,
        returned: returned as u64,
        suppressed: hidden.len() as u64,
        next_cursor: (returned > 0 && next < all.len()).then(|| encode_cursor(next, query)),
    })
}

/// The findings graph (nodes and edges) for an optional filter.
pub async fn graph(ctx: &Ctx, query: &str) -> std::result::Result<GraphResult, ToolError> {
    Ok(ctx.findings().await?.graph(query).await?.into())
}

/// Everything connected to a node by any edge.
pub async fn neighbors(ctx: &Ctx, id: &str) -> std::result::Result<NeighborsResult, ToolError> {
    let neighbors = ctx
        .findings()
        .await?
        .neighbors(id)
        .await?
        .into_iter()
        .map(|n| {
            let mut data = n.data;
            withhold_value(&mut data);
            NeighborOut {
                rel: n.rel,
                outgoing: n.outgoing,
                id: n.id,
                kind: n.kind,
                label: n.label,
                data,
            }
        })
        .collect();
    Ok(NeighborsResult {
        id: id.to_string(),
        neighbors,
    })
}

/// One record by `table:key`, with an unredacted snippet withheld.
pub async fn get(ctx: &Ctx, id: &str) -> std::result::Result<GetResult, ToolError> {
    let store = ctx.findings().await?;
    let Some(mut record) = store.get_record(id).await? else {
        return Err(ToolError::new(
            ErrorKind::NotFound,
            format!("no record {id}"),
        ));
    };
    withhold_value(&mut record);
    Ok(GetResult {
        id: id.to_string(),
        record,
    })
}

/// Render a report over the stored findings, with unredacted snippets
/// withheld. `json` and `sarif` come back as objects, the rest as text.
pub async fn analyze(
    ctx: &Ctx,
    query: &str,
    format: &str,
) -> std::result::Result<AnalyzeResult, ToolError> {
    let format = if format.is_empty() { "text" } else { format };
    let store = ctx.findings().await?;
    // Suppressions match on the stored snippet, so check before withholding.
    let mut suppressor = exfil_engine::suppress::Suppressor::for_store(&store).await;
    let mut findings = Vec::new();
    let mut suppressed = Vec::new();
    for f in store.search_stored(query).await? {
        let hidden = suppressor.check(&f.m);
        let snippet = withheld_snippet(&f);
        let mut m = f.m;
        m.snippet = exfil_core::Snippet::verbatim(snippet);
        match hidden {
            Some(suppression) => suppressed.push(exfil_report::Suppressed {
                finding: m,
                suppression,
            }),
            None => findings.push(m),
        }
    }
    let (files, scans) = store.counts().await?;
    let analysis = Analysis {
        findings,
        files,
        scans,
        suppressed,
        provenance: exfil_engine::setup::provenance(&store).await,
    };
    let reporter = reporter_for(format)
        .ok_or_else(|| ToolError::invalid("format", format!("unknown report format {format:?}")))?;
    let mut buf = Vec::new();
    reporter.report(&mut buf, &analysis)?;
    let report = if exfil_report::format(format).is_some_and(|f| f.json) {
        serde_json::from_slice(&buf).context("parse the report")?
    } else {
        Value::String(String::from_utf8_lossy(&buf).into_owned())
    };
    Ok(AnalyzeResult {
        format: format.to_string(),
        report,
    })
}

/// What the store holds: counts, findings by severity, and the CIM event
/// tally.
pub async fn stats(ctx: &Ctx) -> std::result::Result<StatsResult, ToolError> {
    let store = ctx.findings().await?;
    let (files, scans) = store.counts().await?;
    let (findings, suppressed) =
        exfil_engine::suppress::apply_in(&store, store.search_findings("").await?).await;
    Ok(StatsResult {
        files,
        scans,
        findings: findings.len() as u64,
        by_severity: BySeverity::count(findings.iter().map(|m| m.severity)),
        suppressed: suppressed.len() as u64,
        events: store
            .event_summary()
            .await
            .unwrap_or_default()
            .into_iter()
            .collect(),
    })
}

/// The whole graph as a portable JSON snapshot.
pub async fn export(ctx: &Ctx) -> std::result::Result<ExportResult, ToolError> {
    let mut snapshot = ctx.findings().await?.export_snapshot().await?;
    withhold_value(&mut snapshot);
    Ok(ExportResult { snapshot })
}

// ── Reading the catalog and config ───────────────────────────────────────────

/// The rules a scan would apply (built-ins plus catalog datasets), optionally
/// filtered by a substring of name, description, CWE or severity, up to
/// `limit`.
pub async fn rules(
    ctx: &Ctx,
    filter: &str,
    limit: usize,
) -> std::result::Result<RulesResult, ToolError> {
    let needle = filter.to_lowercase();
    let mut all: Vec<(String, exfil_core::Rule)> = exfil_scan::builtin_rules()
        .into_iter()
        .map(|r| ("builtin".to_string(), r))
        .collect();
    // `all_rules` drops which dataset a rule came from, so walk the datasets.
    if let Ok(catalog) = ctx.catalog().await {
        for (name, _) in catalog.list_datasets().await.unwrap_or_default() {
            if let Ok(Some(dataset)) = catalog.get_dataset(&name).await {
                all.extend(dataset.rules.into_iter().map(|r| (name.clone(), r)));
            }
        }
    }
    let matching: Vec<RuleOut> = all
        .into_iter()
        .filter(|(_, r)| {
            let sev = r.severity.map(severity_word).unwrap_or_default();
            needle.is_empty()
                || r.name.to_lowercase().contains(&needle)
                || r.description.to_lowercase().contains(&needle)
                || r.cwe
                    .as_deref()
                    .is_some_and(|c| c.to_lowercase().contains(&needle))
                || sev == needle
        })
        .map(|(dataset, r)| RuleOut {
            name: r.name,
            dataset,
            severity: r.severity.map(severity_word),
            cwe: r.cwe,
            description: r.description,
        })
        .collect();
    let total = matching.len() as u64;
    let rules: Vec<RuleOut> = matching.into_iter().take(limit).collect();
    Ok(RulesResult {
        returned: rules.len() as u64,
        total,
        rules,
    })
}

/// The error for a CWE the catalog lacks: `not_ready` when the catalog holds
/// no CWE data at all, `not_found` otherwise. Either way, pulling the MITRE
/// catalog is what fixes it.
pub fn cwe_missing(id: &str, catalog_empty: bool) -> ToolError {
    let kind = if catalog_empty {
        ErrorKind::NotReady
    } else {
        ErrorKind::NotFound
    };
    ToolError::new(kind, format!("no {id} in the local CWE catalog"))
        .with_hint("call pull with reference \"mitre://cwe\"")
}

/// Look up one weakness in the local MITRE CWE catalog.
pub async fn cwe(ctx: &Ctx, id: &str) -> std::result::Result<CweResult, ToolError> {
    let id = if id.starts_with("CWE-") {
        id.to_string()
    } else {
        format!("CWE-{id}")
    };
    let catalog = ctx.catalog().await?;
    match catalog.cwe_get(&id).await? {
        Some(e) => Ok(CweResult {
            id: e.id,
            name: e.name,
            abstraction: e.abstraction,
            status: e.status,
            description: e.description,
        }),
        None => Err(cwe_missing(&id, catalog.cwe_catalog().await?.is_empty())),
    }
}

/// Catalog datasets and their rule counts.
pub async fn datasets(ctx: &Ctx) -> std::result::Result<DatasetsResult, ToolError> {
    let datasets = ctx.catalog().await?.list_datasets().await?;
    Ok(DatasetsResult {
        datasets: datasets
            .into_iter()
            .map(|(name, rules)| DatasetOut { name, rules })
            .collect(),
    })
}

/// Configured URL feeds.
pub async fn feeds(ctx: &Ctx) -> std::result::Result<FeedsResult, ToolError> {
    let feeds = ctx.catalog().await?.list_feeds().await?;
    Ok(FeedsResult {
        feeds: feeds
            .into_iter()
            .map(|(name, url)| FeedOut {
                name,
                url: mask_url(&url),
            })
            .collect(),
    })
}

/// The dataset source plugins and the references they handle.
pub fn sources() -> SourcesResult {
    let sources = exfil_source::Registry::new()
        .names()
        .into_iter()
        .map(|name| {
            let schemes = match name {
                "builtin" => "builtin://",
                "file" => "file:// or a path",
                "http" => "http:// https://",
                _ => "",
            };
            SourceOut {
                name: name.to_string(),
                schemes: schemes.to_string(),
            }
        })
        .collect();
    SourcesResult { sources }
}

/// The resolved config path and contents.
pub fn config(ctx: &Ctx) -> std::result::Result<ConfigResult, ToolError> {
    let cfg = exfil_config::load(ctx.config())?;
    let contents = std::fs::read_to_string(&cfg.path).unwrap_or_default();
    Ok(ConfigResult {
        path: cfg.path.display().to_string(),
        contents: mask_secrets(&contents),
    })
}

/// A plugin's stored setting overrides.
pub async fn plugin_settings(
    ctx: &Ctx,
    plugin: &str,
) -> std::result::Result<PluginSettingsResult, ToolError> {
    let settings = ctx.catalog().await?.list_plugin_settings(plugin).await?;
    Ok(PluginSettingsResult {
        plugin: plugin.to_string(),
        settings: settings
            .into_iter()
            .map(|(key, value)| SettingOut { key, value })
            .collect(),
    })
}

// ── Scanning ─────────────────────────────────────────────────────────────────

/// Scan a target: a local path, `processes`, `host:port` banners, a host/CIDR
/// swept across ports, or an `http(s)://` URL to crawl.
///
/// `budget` caps the work, most promising files first when a trained path
/// model exists. A budgeted result always states its coverage, so a partial
/// scan can't pass for a clean tree.
pub async fn scan(
    ctx: &Ctx,
    spec: &str,
    opts: &Options,
    budget: Option<exfil_engine::Budget>,
    name: &str,
    ignore_unfixed: bool,
) -> std::result::Result<ScanResult, ToolError> {
    let target = target::parse(Some(spec), opts)?;
    // Always redact: findings go to a model and into its transcript.
    let built = build_pipeline(
        ctx.config(),
        exfil_core::SnippetPolicy::Redact,
        ignore_unfixed,
    )
    .await?;
    let store = ctx.findings().await?;
    // A local walk must exclude the store itself; remote targets have no
    // directory to skip.
    let skip = matches!(target, Target::Path(_)).then_some(ctx.store_dir.as_path());

    // Always record the fingerprint, so the next scan notices a ruleset
    // change and stops trusting "unchanged".
    let plan = exfil_engine::ScanPlan {
        model: if budget.is_some() {
            load_model(ctx).await.map(|m| m.into_scorer())
        } else {
            None
        },
        budget,
        ruleset: exfil_engine::setup::ruleset_fingerprint_with(ctx.config(), ignore_unfixed).await,
        name: name.to_string(),
        // Same walk as the CLI: ignore files don't apply, skip-dirs do.
        walk: exfil_engine::setup::walk_policy(ctx.config(), false),
    };

    let ignored_budget = budget.is_some() && !target.honors_plan();
    // The tree whose stored findings this scan speaks for (local paths only).
    let mut scope = match &target {
        Target::Path(p) => Some(exfil_engine::setup::scope_forms(p)),
        _ => None,
    };
    let env = target::RunEnv {
        config: ctx.config().map(std::path::Path::to_path_buf),
        ignore_unfixed,
    };
    let outcome = target::run(
        target,
        &built.pipeline,
        &store,
        skip,
        None,
        None,
        &plan,
        &env,
    )
    .await?;
    if let Some(root) = &outcome.scope {
        scope = Some(vec![root.clone()]);
    }
    let s = &outcome.summary;
    let pull = |reference: &str| format!("call pull with reference \"{reference}\"");
    let mut warnings = Vec::new();
    if s.is_partial() {
        warnings.push(Warning {
            kind: "partial_coverage".into(),
            message: format!(
                "{} of {} files examined ({:.0}%) \u{2014} {} NOT examined. This scan did not \
                 look at the whole target; absence of findings does not mean the target is clean.",
                s.candidates - s.skipped,
                s.candidates,
                s.coverage() * 100.0,
                s.skipped,
            ),
            remedy: None,
        });
    }
    for note in &outcome.notes {
        warnings.push(Warning {
            kind: "note".into(),
            message: note.clone(),
            remedy: None,
        });
    }
    if ignored_budget {
        warnings.push(Warning {
            kind: "budget_ignored".into(),
            message: "budget ignored \u{2014} it applies only to a local path scan. This target \
                      was scanned in full."
                .into(),
            remedy: None,
        });
    }
    // Dependencies that could not be checked are not dependencies found clean.
    let unchecked =
        exfil_engine::setup::unchecked_lockfiles(&store, ctx.config(), scope.as_deref()).await?;
    if !unchecked.lockfiles.is_empty() {
        warnings.push(Warning {
            kind: "vulnerability_data_missing".into(),
            message: format!(
                "{} lockfile(s) or package list(s) not checked for known vulnerabilities ({})",
                unchecked.lockfiles.len(),
                unchecked.ecosystems.join(", "),
            ),
            remedy: Some(match unchecked.updates.first() {
                Some(reference) => pull(reference),
                None => unchecked.remedy(),
            }),
        });
    }
    for stale in exfil_engine::setup::stale_vuln_data(ctx.config()) {
        warnings.push(Warning {
            kind: "stale_data".into(),
            message: format!(
                "{} vulnerability data is {} days old",
                stale.dataset, stale.days
            ),
            remedy: Some(pull(&stale.reference)),
        });
    }
    if !built.skipped.is_empty() {
        warnings.push(Warning {
            kind: "skipped_rules".into(),
            message: format!(
                "skipped {} rule(s) with unsupported patterns",
                built.skipped.len()
            ),
            remedy: None,
        });
    }
    let by_severity = match &s.run {
        Some(run) => BySeverity::count(
            store
                .search_stored(&format!("run={run}"))
                .await?
                .iter()
                .map(|f| f.m.severity),
        ),
        None => BySeverity::default(),
    };
    Ok(ScanResult {
        run: s.run.clone(),
        target: spec.to_string(),
        unit: outcome.target.unit().to_string(),
        mode: outcome.mode.to_string(),
        files: s.files,
        unchanged: s.unchanged,
        matches: s.matches,
        unreadable: s.errors,
        by_severity,
        coverage: Coverage {
            complete: s.is_complete(),
            examined: s.candidates - s.skipped,
            candidates: s.candidates,
            percent: s.coverage() * 100.0,
            ranking: if plan.model.is_some() {
                "probability"
            } else {
                "walk-order"
            }
            .into(),
        },
        warnings,
        next: s
            .run
            .as_ref()
            .map(|run| format!("search with query \"run={run}\"")),
    })
}

/// The trained path model from the catalog, if any. A missing or undecodable
/// model is not an error: ranking degrades to walk order.
async fn load_model(ctx: &Ctx) -> Option<exfil_model::StoredScorer> {
    let catalog = ctx.catalog().await.ok()?;
    let value = catalog.load_path_model("default").await.ok()??;
    serde_json::from_value(value).ok()
}

// ── The path model ───────────────────────────────────────────────────────────

/// The `not_ready` error for a tool that needs a trained model.
pub fn no_model() -> ToolError {
    ToolError::new(ErrorKind::NotReady, "no trained model").with_hint("call train first")
}

/// The `not_ready` error for a tool that needs scanned files.
fn nothing_scanned(what: &str) -> ToolError {
    ToolError::new(
        ErrorKind::NotReady,
        format!("nothing to {what}: no scanned files"),
    )
    .with_hint("call scan first")
}

/// Train the path model on the scans already in the store.
pub async fn model_train(
    ctx: &Ctx,
    states: usize,
    iterations: usize,
) -> std::result::Result<TrainResult, ToolError> {
    let samples = ctx.findings().await?.training_paths().await?;
    if samples.is_empty() {
        return Err(nothing_scanned("train on"));
    }
    // Needs both classes, or one chain is fitted on nothing.
    let positives = samples.iter().filter(|(_, found)| *found).count();
    let negatives = samples.len() - positives;
    if positives == 0 || negatives == 0 {
        let which = if positives == 0 {
            "none carry a finding"
        } else {
            "every one carries a finding"
        };
        return Err(ToolError::new(
            ErrorKind::NotReady,
            format!(
                "{} file(s) recorded but {which}: a model needs examples of both to \
                 tell them apart",
                samples.len()
            ),
        )
        .with_hint("scan a target that has findings and files without them"));
    }
    let cfg = exfil_model::TrainConfig {
        states: states.max(1),
        iterations: iterations.max(1),
        ruleset: exfil_engine::setup::ruleset_fingerprint(ctx.config()).await,
        ..exfil_model::TrainConfig::default()
    };
    let model = exfil_model::train(&samples, &cfg);
    ctx.catalog()
        .await?
        .upsert_path_model(
            "default",
            &serde_json::to_value(&model).map_err(anyhow::Error::from)?,
        )
        .await?;
    let base_rate = positives as f64 / samples.len() as f64;
    Ok(TrainResult {
        changed: true,
        samples: samples.len() as u64,
        positives: positives as u64,
        base_rate,
        states: model.states() as u64,
        tokens: model.vocab.len() as u64,
        message: format!(
            "trained on {} path(s), {positives} with findings ({:.1}% base rate): \
             {} states/chain, {} tokens",
            samples.len(),
            100.0 * base_rate,
            model.states(),
            model.vocab.len(),
        ),
    })
}

/// Score one path under the trained model, with the per-component evidence.
pub async fn model_score(ctx: &Ctx, path: &str) -> std::result::Result<ScoreResult, ToolError> {
    let stored = load_model(ctx).await.ok_or_else(no_model)?;
    let model = stored.as_scorer();
    // Only the sequence model has a vocabulary, so only it can report that a
    // component was never seen in training.
    let obs = match &stored {
        exfil_model::StoredScorer::PathHmm(m) => m.observe(path),
        _ => Vec::new(),
    };
    let components = model
        .explain(path)
        .into_iter()
        .enumerate()
        .map(|(i, (token, log_odds))| ComponentOut {
            token,
            log_odds,
            unseen: obs.get(i) == Some(&exfil_model::UNK),
        })
        .collect();
    Ok(ScoreResult {
        path: path.to_string(),
        model: model.name().to_string(),
        score: model.score(path),
        base_rate: model.base_rate(),
        components,
    })
}

/// Measure the model out of sample: recall-at-budget against a
/// directory-frequency baseline and against blind selection.
pub async fn model_eval(
    ctx: &Ctx,
    holdout: f64,
    states: usize,
) -> std::result::Result<EvalResult, ToolError> {
    let samples = ctx.findings().await?.training_paths().await?;
    if samples.is_empty() {
        return Err(nothing_scanned("evaluate"));
    }
    let cfg = exfil_model::TrainConfig {
        states: states.max(1),
        ruleset: exfil_engine::setup::ruleset_fingerprint(ctx.config()).await,
        ..exfil_model::TrainConfig::default()
    };
    let Some(report) = exfil_model::eval::evaluate(&samples, &cfg, holdout) else {
        return Err(ToolError::new(
            ErrorKind::NotReady,
            format!(
                "{} path(s), but the split leaves nothing to measure: a corpus needs \
                 findings on both sides of it",
                samples.len()
            ),
        )
        .with_hint("call scan first"));
    };
    let (verdict, message) = if report.mean_lift() <= 1.1 {
        (
            "not_beating_random",
            "not beating blind selection: do not rely on budgeted scans here.",
        )
    } else if !report.beats_baseline() {
        (
            "baseline_as_good",
            "a plain directory-frequency prior does as well; the sequence model is not \
             earning its complexity on this corpus.",
        )
    } else {
        (
            "beats_both",
            "beats both blind selection and the directory baseline.",
        )
    };
    Ok(EvalResult {
        train: report.train as u64,
        test: report.test as u64,
        test_positives: report.test_positives as u64,
        points: report
            .points
            .iter()
            .map(|p| EvalPointOut {
                budget: p.budget,
                model: p.model,
                baseline: p.baseline,
                random: p.random,
                lift: p.lift(),
            })
            .collect(),
        mean_lift: report.mean_lift(),
        brier: report.brier,
        ece: report.ece,
        calibrated: report.is_calibrated(),
        verdict: verdict.to_string(),
        message: message.to_string(),
    })
}

/// The recorded scan runs, newest first.
pub async fn run_list(ctx: &Ctx) -> std::result::Result<RunsResult, ToolError> {
    let runs = ctx.findings().await?.list_runs().await?;
    Ok(RunsResult {
        runs: runs.into_iter().map(RunOut::from).collect(),
    })
}

/// One run's details, by name.
pub async fn run_get(ctx: &Ctx, name: &str) -> std::result::Result<RunOut, ToolError> {
    ctx.findings()
        .await?
        .get_run(name)
        .await?
        .map(RunOut::from)
        .ok_or_else(|| {
            ToolError::new(ErrorKind::NotFound, format!("no run {name:?}"))
                .with_hint("call run_list for the recorded runs")
        })
}

/// Forget a run record. Its files and findings stay (another run may use
/// them); `gc` reclaims anything left unreferenced.
pub async fn run_remove(ctx: &Ctx, name: &str) -> std::result::Result<RemoveResult, ToolError> {
    let n = ctx.findings().await?.remove_run(name).await?;
    Ok(RemoveResult {
        changed: n > 0,
        removed: n as u64,
        message: if n == 0 {
            format!("no run {name:?}")
        } else {
            format!(
                "removed {n} run(s) named {name:?}; findings kept, `gc` reclaims unreferenced ones"
            )
        },
    })
}

/// The names of every trained model in the catalog.
pub async fn model_list(ctx: &Ctx) -> std::result::Result<ModelsResult, ToolError> {
    Ok(ModelsResult {
        models: ctx.catalog().await?.list_path_models().await?,
    })
}

/// Forget a trained model.
pub async fn model_remove(ctx: &Ctx, name: &str) -> std::result::Result<RemoveResult, ToolError> {
    let removed = ctx.catalog().await?.remove_path_model(name).await?;
    Ok(RemoveResult {
        changed: removed,
        removed: u64::from(removed),
        message: if removed {
            format!("removed model {name:?}")
        } else {
            format!("no model {name:?}")
        },
    })
}

/// Summarize the trained path model.
pub async fn model_status(ctx: &Ctx) -> std::result::Result<ModelResult, ToolError> {
    let stored = load_model(ctx).await.ok_or_else(no_model)?;
    let model = stored.as_scorer();
    let current = exfil_engine::setup::ruleset_fingerprint(ctx.config()).await;
    let stale = !model.ruleset().is_empty() && model.ruleset() != current;
    let mut out = ModelResult {
        kind: stored.kind().to_string(),
        observations: stored.observations(),
        base_rate: model.base_rate(),
        ruleset: model.ruleset().to_string(),
        stale,
        current_ruleset: stale.then_some(current),
        states: None,
        vocabulary: None,
        calibrated: None,
        directories: None,
    };
    // What one kind can say and the other cannot is reported per kind.
    match &stored {
        exfil_model::StoredScorer::PathHmm(m) => {
            out.states = Some(m.states() as u64);
            out.vocabulary = Some(m.vocab.len() as u64);
            out.calibrated = Some(m.has_calibration());
        }
        exfil_model::StoredScorer::DirPrior(p) => {
            out.directories = Some(p.rate.len() as u64);
        }
    }
    Ok(out)
}

// ── Catalog maintenance ──────────────────────────────────────────────────────

/// Download a dataset into the catalog: a specific reference, or every
/// configured `[[update]]` entry when none is given. Each is reported on its
/// own; one failing does not fail the call.
pub async fn pull(
    ctx: &Ctx,
    reference: &str,
    from_source: bool,
) -> std::result::Result<PullResult, ToolError> {
    let origin = if from_source {
        exfil_engine::datasets::Origin::Source
    } else {
        exfil_engine::datasets::Origin::Published
    };
    let refs: Vec<(String, String)> = if reference.is_empty() {
        exfil_config::load(ctx.config())?
            .update
            .into_iter()
            .map(|u| (u.name, u.reference))
            .collect()
    } else {
        vec![(reference.to_string(), reference.to_string())]
    };
    if refs.is_empty() {
        return Err(ToolError::new(
            ErrorKind::NotReady,
            "nothing to pull: no reference and no [[update]] entries configured",
        )
        .with_hint("pass reference, or add [[update]] entries to the config"));
    }
    let catalog = ctx.catalog().await?;
    let registry = exfil_source::Registry::new();

    let mut datasets = Vec::new();
    // A reference may come from config and carry a token: report it, and
    // every URL in what happened, masked.
    let mut push = |reference: &str, ok: bool, message: String| {
        let masked = mask_url(reference);
        let mut message = message.replace(reference, &masked);
        // An error may name the reference without its scheme (a file path).
        if let (Some((_, raw)), Some((_, safe))) =
            (reference.split_once("://"), masked.split_once("://"))
        {
            message = message.replace(raw, safe);
        }
        let message = message
            .split(' ')
            .map(|w| {
                if w.contains("://") {
                    mask_url(w)
                } else {
                    w.to_string()
                }
            })
            .collect::<Vec<_>>()
            .join(" ");
        datasets.push(PulledOut {
            reference: masked,
            ok,
            message,
        })
    };
    for (name, reference) in refs {
        if exfil_engine::datasets::is_builtin_dataset(&reference) {
            match exfil_engine::datasets::update(&reference, origin, &catalog, ctx.config()).await {
                Ok(outcomes) => {
                    for o in outcomes {
                        push(&o.reference, o.ok, o.line);
                    }
                }
                Err(e) => push(&reference, false, format!("{e:#}")),
            }
            continue;
        }
        if let Some(which) = reference.strip_prefix("browser://") {
            match exfil_remote::browser::install_named(which).await {
                Ok(got) => push(
                    &reference,
                    true,
                    format!("headless Chrome {} at {}", got.version, got.path.display()),
                ),
                Err(e) => push(
                    &reference,
                    false,
                    format!("failed to pull {reference}: {e:#}"),
                ),
            }
            continue;
        }
        match registry.fetch(&reference).await {
            Ok(dataset) => match catalog.upsert_dataset(&dataset).await {
                Ok(n) => push(
                    &reference,
                    true,
                    format!("pulled {:?} ({n} rules) from {reference}", dataset.name),
                ),
                Err(e) => push(&reference, false, format!("{e:#}")),
            },
            Err(e) => push(
                &reference,
                false,
                format!("failed to pull {name:?} from {reference}: {e:#}"),
            ),
        }
    }
    Ok(PullResult { datasets })
}

/// Add or update a URL feed.
pub async fn feed_add(
    ctx: &Ctx,
    name: &str,
    url: &str,
) -> std::result::Result<ChangeResult, ToolError> {
    ctx.catalog().await?.upsert_feed(name, url).await?;
    Ok(ChangeResult {
        changed: true,
        message: format!("feed {name:?} -> {url}"),
    })
}

/// A [`RemoveResult`] for a removal of one named thing.
fn removed_one(removed: bool, what: &str, name: &str) -> RemoveResult {
    RemoveResult {
        changed: removed,
        removed: u64::from(removed),
        message: if removed {
            format!("removed {what} {name:?}")
        } else {
            format!("no {what} {name:?}")
        },
    }
}

/// Remove a URL feed.
pub async fn feed_rm(ctx: &Ctx, name: &str) -> std::result::Result<RemoveResult, ToolError> {
    let removed = ctx.catalog().await?.remove_feed(name).await?;
    Ok(removed_one(removed, "feed", name))
}

/// Remove a dataset and its rules from the catalog.
pub async fn dataset_rm(ctx: &Ctx, name: &str) -> std::result::Result<RemoveResult, ToolError> {
    let removed = ctx.catalog().await?.remove_dataset(name).await?;
    Ok(removed_one(removed, "dataset", name))
}

/// `invalid_argument` on `plugin` unless it names a plugin with settings.
fn known_plugin(plugin: &str) -> std::result::Result<(), ToolError> {
    if exfil_remote::PLUGIN_SCHEMAS
        .iter()
        .any(|p| p.name == plugin)
    {
        return Ok(());
    }
    let names: Vec<&str> = exfil_remote::PLUGIN_SCHEMAS
        .iter()
        .map(|p| p.name)
        .collect();
    Err(ToolError::invalid(
        "plugin",
        format!(
            "unknown plugin {plugin:?}; plugins with settings: {}",
            names.join(", ")
        ),
    ))
}

/// Store a per-plugin setting override in the catalog.
pub async fn plugin_set(
    ctx: &Ctx,
    plugin: &str,
    key: &str,
    value: &str,
) -> std::result::Result<ChangeResult, ToolError> {
    // Validate first: an invalid override is ignored on read, so storing it
    // would report success for a change that never applies.
    known_plugin(plugin)?;
    let Some((_, field)) = exfil_remote::find_plugin_field(plugin, key) else {
        return Err(
            ToolError::invalid("key", format!("unknown setting {plugin}.{key}"))
                .with_hint(format!("call plugin_settings with plugin {plugin:?}")),
        );
    };
    let normalized = field.validate(value).map_err(|e| {
        ToolError::invalid("value", format!("invalid value for {plugin}.{key}: {e}"))
    })?;
    ctx.catalog()
        .await?
        .set_plugin_setting(plugin, key, &normalized)
        .await?;
    Ok(ChangeResult {
        changed: true,
        message: format!("{plugin}.{key} = {normalized}"),
    })
}

/// Drop a stored plugin override, restoring the config file's value or the
/// built-in default. With no key, drops every override on the plugin.
pub async fn plugin_remove(
    ctx: &Ctx,
    plugin: &str,
    key: Option<&str>,
) -> std::result::Result<RemoveResult, ToolError> {
    known_plugin(plugin)?;
    let n = ctx
        .catalog()
        .await?
        .remove_plugin_setting(plugin, key)
        .await?;
    Ok(RemoveResult {
        changed: n > 0,
        removed: n as u64,
        message: match (n, key) {
            (0, Some(k)) => format!("no override on {plugin}.{k}"),
            (0, None) => format!("no overrides on {plugin}"),
            (n, _) => {
                format!("removed {n} override(s); {plugin} now uses its config/default values")
            }
        },
    })
}

// ── Post-scan passes ─────────────────────────────────────────────────────────

/// Normalize stored findings into CIM events for cross-source correlation.
pub async fn normalize(ctx: &Ctx) -> std::result::Result<CountResult, ToolError> {
    let store = ctx.findings().await?;
    let findings = store.findings_with_ids("").await?;
    for (fid, m) in &findings {
        let event = exfil_scan::cim::normalize(m);
        let value = serde_json::to_value(&event).unwrap_or_default();
        store.upsert_event(fid, &value).await?;
    }
    let mut message = format!("normalized {} finding(s) into CIM events", findings.len());
    for (category, n) in store.event_summary().await? {
        message.push_str(&format!("; {category} {n}"));
    }
    Ok(CountResult {
        changed: !findings.is_empty(),
        count: findings.len() as u64,
        message,
    })
}

/// Annotate findings with authoritative CWE names from a pulled MITRE catalog.
pub async fn annotate_cwe(ctx: &Ctx) -> std::result::Result<CountResult, ToolError> {
    let findings = ctx.findings().await?;
    let catalog = ctx.catalog().await?.cwe_catalog().await?;
    if catalog.is_empty() {
        return Err(ToolError::new(ErrorKind::NotReady, "no CWE catalog pulled")
            .with_hint("call pull with reference mitre://cwe"));
    }
    let mut annotated = 0u64;
    for (fid, m) in findings.findings_with_ids("").await? {
        if let Some(entry) = m.cwe.as_deref().and_then(|id| catalog.get(id)) {
            findings
                .set_field(&fid, "cwe_name", serde_json::json!(entry.name))
                .await?;
            annotated += 1;
        }
    }
    Ok(CountResult {
        changed: annotated > 0,
        count: annotated,
        message: format!("annotated {annotated} finding(s) with CWE names from the MITRE catalog"),
    })
}

/// Resolve every observed domain and flag those pointing at reserved addresses.
/// Online: makes DNS queries.
pub async fn check_dns(ctx: &Ctx) -> std::result::Result<FlaggedResult, ToolError> {
    let store = ctx.findings().await?;
    let domains = store.indicator_domains().await?;
    let mut flagged = Vec::new();
    for (hash, list) in domains {
        for domain in list {
            let d = domain.clone();
            let finding =
                tokio::task::spawn_blocking(move || exfil_scan::dns::check_domain(&d, "dns"))
                    .await
                    .ok()
                    .flatten();
            if let Some(m) = finding {
                store.add_finding(&m, &hash).await?;
                flagged.push(domain);
            }
        }
    }
    Ok(FlaggedResult {
        message: format!("{} domain(s) resolve to reserved addresses", flagged.len()),
        flagged,
    })
}

/// WHOIS-check every observed domain and flag newly-registered ones. Online:
/// makes port-43 queries.
pub async fn check_whois(
    ctx: &Ctx,
    recent_days: i64,
) -> std::result::Result<FlaggedResult, ToolError> {
    let store = ctx.findings().await?;
    let domains = store.indicator_domains().await?;
    let today = exfil_scan::whois::today_epoch_days();
    let mut flagged = Vec::new();
    // One lookup per registrable domain, however many files name it or its
    // subdomains. None is a lookup that failed.
    let mut replies: std::collections::HashMap<String, Option<String>> = Default::default();
    for (hash, list) in domains {
        for domain in list {
            let key = exfil_scan::domain::registrable(&domain).unwrap_or_else(|| domain.clone());
            if !replies.contains_key(&key) {
                let d = key.clone();
                let reply = tokio::task::spawn_blocking(move || exfil_scan::whois::lookup(&d).ok())
                    .await
                    .ok()
                    .flatten();
                replies.insert(key.clone(), reply);
            }
            let Some(Some(whois)) = replies.get(&key) else {
                continue;
            };
            if let Some(m) = exfil_scan::whois::check(whois, &domain, today, recent_days, "whois") {
                store.add_finding(&m, &hash).await?;
                flagged.push(domain);
            }
        }
    }
    let failed = replies.values().filter(|r| r.is_none()).count();
    let mut message = format!("{} newly-registered domain(s)", flagged.len());
    if failed > 0 {
        message.push_str(&format!("; {failed} lookup(s) failed and weren't checked"));
    }
    Ok(FlaggedResult { message, flagged })
}

// ── Store maintenance ────────────────────────────────────────────────────────

/// Garbage-collect records unreachable from the newest scan.
pub async fn gc(ctx: &Ctx) -> std::result::Result<GcResult, ToolError> {
    let stats = ctx.findings().await?.gc().await?;
    Ok(GcResult {
        changed: stats.scans + stats.files + stats.findings > 0,
        scans: stats.scans as u64,
        files: stats.files as u64,
        findings: stats.findings as u64,
    })
}

/// Delete the findings store directory. Irreversible. The catalog is
/// untouched.
pub async fn clean(ctx: &Ctx) -> std::result::Result<RemoveResult, ToolError> {
    let dir = ctx.store_dir.display();
    if !ctx.store_dir.exists() {
        return Ok(RemoveResult {
            changed: false,
            removed: 0,
            message: format!("no store at {dir}"),
        });
    }
    Store::release(&ctx.store_dir).await;
    std::fs::remove_dir_all(&ctx.store_dir).with_context(|| format!("remove store {dir}"))?;
    Ok(RemoveResult {
        changed: true,
        removed: 1,
        message: format!("removed store {dir}"),
    })
}
