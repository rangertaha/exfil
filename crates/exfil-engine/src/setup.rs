//! Shared run setup: opening the two stores and building the scan pipeline
//! from config plus catalog contents.
//!
//! Shared by the CLI and the MCP server so both apply the same ruleset.
//!
//! A config of `None` means the default user config, not no config.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::Result;
use exfil_store::Store;
use exfil_task::Pipeline;

/// The `[database]` override from config, or `None` for the embedded default.
/// An empty (or absent) endpoint keeps the built-in per-path embedded stores.
pub fn database_override(config: Option<&Path>) -> Option<exfil_store::DbConfig> {
    let db = exfil_config::load(config).ok()?.database?;
    if db.endpoint.trim().is_empty() {
        return None;
    }
    Some(exfil_store::DbConfig {
        endpoint: db.endpoint,
    })
}

/// Open the findings database: the configured `[database]` endpoint, or the
/// embedded on-disk store at `store_dir`.
pub async fn open_findings(store_dir: &Path, config: Option<&Path>) -> Result<Store> {
    match database_override(config) {
        Some(db) => Store::connect(&db, exfil_store::DB_FINDINGS).await,
        None => Store::open_findings(store_dir).await,
    }
}

/// Open the catalog database (datasets, rules, CWE): the configured
/// `[database]` endpoint, or the embedded catalog in the user data directory.
pub async fn open_catalog(config: Option<&Path>) -> Result<Store> {
    if let Some(db) = database_override(config) {
        return Store::connect(&db, exfil_store::DB_CATALOG).await;
    }
    let dir = exfil_config::catalog_dir()?;
    if let Some(parent) = dir.parent() {
        std::fs::create_dir_all(parent).ok();
    }
    Store::open_catalog(&dir).await
}

/// A built pipeline plus the names of rules whose patterns didn't compile.
/// The scan runs with everything that did.
pub struct BuiltPipeline {
    /// The dependency-ordered task pipeline.
    pub pipeline: Pipeline,
    /// Names of rules skipped because their pattern would not compile.
    pub skipped: Vec<String>,
}

/// Build the scan pipeline: built-in rules plus any catalog datasets, plus
/// YARA rules, ClamAV signatures and Rego checks from the files listed under
/// `[plugins.yara]` / `[plugins.clamav]` / `[plugins.rego]` in config. Non-compiling external
/// regex patterns are reported in [`BuiltPipeline::skipped`] and skipped.
pub async fn build_pipeline(
    config: Option<&Path>,
    policy: exfil_core::SnippetPolicy,
    ignore_unfixed: bool,
) -> Result<BuiltPipeline> {
    let mut rules = exfil_scan::builtin_rules();
    // YARA rules from feeds are stored as `yara:<source>` in the catalog;
    // split them out and compile them into the YARA scanner.
    let mut yara_from_feeds = String::new();
    if let Ok(catalog) = open_catalog(config).await {
        for rule in catalog.all_rules().await.unwrap_or_default() {
            if let Some(src) = exfil_scan::yara::is_yara_source(&rule.pattern) {
                yara_from_feeds.push_str(exfil_scan::yara::SOURCE_SEPARATOR);
                yara_from_feeds.push_str(src);
            } else {
                rules.push(rule);
            }
        }
    }
    let clamav_signatures = load_plugin_files(config, "clamav", "signatures");
    let yara_rules = format!(
        "{}\n{yara_from_feeds}",
        load_plugin_files(config, "yara", "rules")
    );
    // Dependency vulnerability matching reads the local OSV index only; a
    // scan never downloads anything.
    let vuln = vuln_scanner(config, ignore_unfixed);
    let rego = load_rego_policies(config);
    let (mut pipeline, skipped) = exfil_scan::pipeline_with_rules(
        rules,
        &clamav_signatures,
        &yara_rules,
        &rego,
        policy,
        vuln,
    )?;
    let licenses = license_policy(config);
    if !licenses.is_empty() {
        pipeline = pipeline.with_task(Box::new(exfil_scan::ScanTask(
            exfil_scan::license::LicenseScanner::new(licenses, Arc::new(license_cache())),
        )))?;
    }
    Ok(BuiltPipeline { pipeline, skipped })
}

/// Licenses looked up for packages whose lockfile records none. Empty until
/// `exfil dataset update licenses://deps.dev` has run.
pub fn license_cache() -> exfil_scan::license::Cache {
    exfil_config::catalog_dir()
        .map(|dir| exfil_scan::license::Cache::load(&dir))
        .unwrap_or_default()
}

/// Versions registries list, for requirements a lockfile doesn't pin. Empty
/// until `exfil dataset update versions://nuget` has run.
pub fn versions_cache() -> exfil_scan::versions::Cache {
    exfil_config::catalog_dir()
        .map(|dir| exfil_scan::versions::Cache::load(&dir))
        .unwrap_or_default()
}

/// `[plugins.license] allow` and `deny` from config.
pub fn license_policy(config: Option<&Path>) -> exfil_scan::license::Policy {
    let cfg = exfil_config::load(config).ok();
    let list = |key: &str| {
        cfg.as_ref()
            .map(|c| c.plugin_strings("license", key))
            .unwrap_or_default()
    };
    exfil_scan::license::Policy {
        allow: list("allow"),
        deny: list("deny"),
    }
}

/// A vulnerability matcher over the local OSV indexes, as configured; `None`
/// when `[plugins.vuln] enabled = false`. `ignore_unfixed` adds to the
/// config's own setting.
pub fn vuln_scanner(
    config: Option<&Path>,
    ignore_unfixed: bool,
) -> Option<exfil_scan::VulnScanner> {
    match osv_dir() {
        Ok(dir) if vuln_enabled(config) => Some(
            exfil_scan::VulnScanner::new(dir)
                .with_ignore_unfixed(ignore_unfixed || vuln_ignore_unfixed(config)),
        ),
        _ => None,
    }
}

/// Where the OSV vulnerability indexes live: the catalog's `osv/` directory.
pub fn osv_dir() -> Result<std::path::PathBuf> {
    Ok(exfil_config::catalog_dir()?.join("osv"))
}

/// Whether dependency vulnerability matching runs: `[plugins.vuln] enabled`,
/// on unless set to `false`.
pub fn vuln_enabled(config: Option<&Path>) -> bool {
    exfil_config::load(config)
        .ok()
        .and_then(|c| c.plugin_field("vuln", "enabled"))
        .is_none_or(|v| v != "false")
}

/// `[plugins.vuln] ignore-unfixed`: leave out vulnerabilities with no fixed
/// version yet. Off unless set to `true`.
pub fn vuln_ignore_unfixed(config: Option<&Path>) -> bool {
    exfil_config::load(config)
        .ok()
        .and_then(|c| c.plugin_field("vuln", "ignore-unfixed"))
        .is_some_and(|v| v == "true")
}

/// The fingerprint entries for the OSV indexes under `dir`: which ecosystems
/// have data, and when each was downloaded. Updating vulnerability data moves
/// the fingerprint, so a rescan re-checks lockfiles that did not change.
///
/// KEV and EPSS (in `threat/` beside `dir`) count too: they change what a
/// vulnerability finding says.
pub fn osv_fingerprint(dir: &Path) -> Vec<String> {
    use exfil_scan::vuln::threat::{read_epss_meta, read_kev_meta};
    use exfil_scan::vuln::{read_meta, Ecosystem};
    let mut entries: Vec<String> = Ecosystem::ALL
        .iter()
        .map(|&eco| match read_meta(dir, eco) {
            Some(m) => format!("osv:{}={}", eco.file_stem(), m.downloaded_unix),
            None => format!("osv:{}=absent", eco.file_stem()),
        })
        .collect();
    for eco in exfil_scan::vuln::tracker::SOURCES {
        entries.push(match read_meta(&tracker_dir_beside(dir), eco) {
            Some(m) => format!("tracker:{}={}", eco.file_stem(), m.downloaded_unix),
            None => format!("tracker:{}=absent", eco.file_stem()),
        });
    }
    let threat = threat_dir_beside(dir);
    for (name, meta) in [
        ("kev", read_kev_meta(&threat)),
        ("epss", read_epss_meta(&threat)),
    ] {
        entries.push(match meta {
            Some(m) => format!("{name}={}", m.downloaded_unix),
            None => format!("{name}=absent"),
        });
    }
    entries
}

/// The exfil version, the last scan's ruleset and every downloaded dataset,
/// for a report to carry.
pub async fn provenance(store: &exfil_store::Store) -> exfil_report::Provenance {
    exfil_report::Provenance {
        exfil: env!("CARGO_PKG_VERSION").to_string(),
        ruleset: store.last_ruleset().await.ok().flatten(),
        datasets: osv_dir().map(|d| datasets_in(&d)).unwrap_or_default(),
    }
}

/// The OSV indexes in `osv_dir`, then KEV and EPSS beside it.
pub fn datasets_in(osv_dir: &Path) -> Vec<exfil_report::DatasetVersion> {
    use exfil_scan::vuln::threat::{read_epss_meta, read_kev_meta};
    use exfil_scan::vuln::{read_meta, Ecosystem};
    use exfil_source::published::rfc3339;
    let mut datasets = Vec::new();
    for eco in Ecosystem::ALL {
        if let Some(m) = read_meta(osv_dir, eco) {
            let downloaded = rfc3339(m.downloaded_unix);
            datasets.push(exfil_report::DatasetVersion {
                name: format!("osv:{}", eco.file_stem()),
                // OSV has no release numbers; the day it was fetched is its
                // version.
                version: downloaded[..10].to_string(),
                downloaded,
                records: m.advisories,
            });
        }
    }
    for eco in exfil_scan::vuln::tracker::SOURCES {
        if let Some(m) = read_meta(&tracker_dir_beside(osv_dir), eco) {
            let downloaded = rfc3339(m.downloaded_unix);
            datasets.push(exfil_report::DatasetVersion {
                name: format!("tracker:{}", eco.file_stem()),
                version: downloaded[..10].to_string(),
                downloaded,
                records: m.advisories,
            });
        }
    }
    let threat = threat_dir_beside(osv_dir);
    for (name, meta) in [
        ("kev", read_kev_meta(&threat)),
        ("epss", read_epss_meta(&threat)),
    ] {
        if let Some(m) = meta {
            let downloaded = rfc3339(m.downloaded_unix);
            datasets.push(exfil_report::DatasetVersion {
                name: name.to_string(),
                version: if m.version.is_empty() {
                    downloaded[..10].to_string()
                } else {
                    m.version
                },
                downloaded,
                records: m.records,
            });
        }
    }
    datasets
}

/// `tracker/` beside the OSV directory `osv_dir`.
fn tracker_dir_beside(osv_dir: &Path) -> PathBuf {
    exfil_scan::vuln::tracker::tracker_dir(osv_dir.parent().unwrap_or(osv_dir))
}

/// `threat/` beside the OSV directory `osv_dir`.
fn threat_dir_beside(osv_dir: &Path) -> PathBuf {
    exfil_scan::vuln::threat::threat_dir(osv_dir.parent().unwrap_or(osv_dir))
}

/// Downloaded vulnerability data older than the configured maximum age: which
/// dataset, the reference that refreshes it, and how old it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaleData {
    /// An OSV ecosystem's name, `KEV` or `EPSS`.
    pub dataset: String,
    /// The dataset reference that refreshes it: `osv://all`, `cisa://kev` or
    /// `first://epss`.
    pub reference: String,
    /// Days since it was downloaded.
    pub days: u64,
}

impl StaleData {
    /// The warning line the CLI prints for it.
    pub fn line(&self) -> String {
        let what = if self.reference.starts_with("osv://") {
            format!("{} vulnerability data", self.dataset)
        } else {
            format!("{} data", self.dataset)
        };
        format!(
            "warning: {what} is {} days old \u{2014} run: exfil dataset update {}",
            self.days, self.reference
        )
    }
}

/// KEV and EPSS data under `threat` older than `max_days`.
pub fn stale_threat_data(threat: &Path, max_days: u64, now_unix: u64) -> Vec<StaleData> {
    use exfil_scan::vuln::threat::{read_epss_meta, read_kev_meta};
    [
        ("KEV", "cisa://kev", read_kev_meta(threat)),
        ("EPSS", "first://epss", read_epss_meta(threat)),
    ]
    .into_iter()
    .filter_map(|(name, reference, meta)| {
        let days = now_unix.saturating_sub(meta?.downloaded_unix) / 86_400;
        (days > max_days).then(|| StaleData {
            dataset: name.to_string(),
            reference: reference.to_string(),
            days,
        })
    })
    .collect()
}

/// One warning line per stale KEV or EPSS dataset under `threat`.
pub fn stale_threat_warnings(threat: &Path, max_days: u64, now_unix: u64) -> Vec<String> {
    stale_threat_data(threat, max_days, now_unix)
        .iter()
        .map(StaleData::line)
        .collect()
}

/// Whether the user has opted in to vulnerability matching: an `[[update]]`
/// entry fetches `osv://…`, or OSV data was downloaded into `dir` at some
/// point. Until then the `--fail-on` gate only warns about unchecked
/// lockfiles, so upgrading exfil alone never breaks a CI job.
pub fn vuln_opted_in_at(updates: &[exfil_config::Update], dir: &Path) -> bool {
    updates.iter().any(|u| u.reference.starts_with("osv://"))
        || exfil_scan::vuln::Ecosystem::ALL
            .iter()
            .any(|&eco| exfil_scan::vuln::meta_path(dir, eco).exists())
}

/// [`vuln_opted_in_at`] for the configured updates and the catalog's OSV dir.
pub fn vuln_opted_in(config: Option<&Path>) -> bool {
    let updates = exfil_config::load(config)
        .map(|c| c.update)
        .unwrap_or_default();
    osv_dir().is_ok_and(|dir| vuln_opted_in_at(&updates, &dir))
}

/// `[plugins.vuln] max-age` in days: `"7d"` or a bare number; default 7.
pub fn vuln_max_age_days(config: Option<&Path>) -> u64 {
    exfil_config::load(config)
        .ok()
        .and_then(|c| c.plugin_field("vuln", "max-age"))
        .and_then(|v| parse_days(&v))
        .unwrap_or(7)
}

/// Parse `"7d"` / `"7"` as a number of days.
pub fn parse_days(v: &str) -> Option<u64> {
    let v = v.trim();
    v.strip_suffix('d').unwrap_or(v).trim().parse().ok()
}

/// Ecosystems under `dir` whose data is older than `max_days` at `now_unix`,
/// with their age in whole days.
pub fn stale_osv(
    dir: &Path,
    max_days: u64,
    now_unix: u64,
) -> Vec<(exfil_scan::vuln::Ecosystem, u64)> {
    exfil_scan::vuln::Ecosystem::ALL
        .iter()
        .filter_map(|&eco| {
            let meta = exfil_scan::vuln::read_meta(dir, eco)?;
            let days = now_unix.saturating_sub(meta.downloaded_unix) / 86_400;
            (days > max_days).then_some((eco, days))
        })
        .collect()
}

/// Lockfiles in a scanned tree that have no vulnerability data to be checked
/// against, and the ecosystems they belong to.
#[derive(Debug, Default)]
pub struct Unchecked {
    /// Paths of the unchecked lockfiles and OS package databases.
    pub lockfiles: Vec<String>,
    /// What went unchecked: ecosystems' OSV names, plus `OS packages` for
    /// images whose package database cannot be checked at all. Sorted,
    /// without repeats.
    pub ecosystems: Vec<String>,
    /// The `osv://` references that would fill the gaps, `osv://all` first.
    pub updates: Vec<String>,
}

impl Unchecked {
    /// What the user can do about it: the downloads that would fill the
    /// gaps, or, when only unsupported package databases are left, that
    /// nothing will.
    pub fn remedy(&self) -> String {
        if self.updates.is_empty() {
            "the image's OS package database cannot be checked".to_string()
        } else {
            format!("run: exfil dataset update {}", self.updates.join(" and "))
        }
    }
}

/// Stored `vulnerability-data-missing` and `os-packages-not-checked`
/// findings under `scope` (all of them when `scope` is `None`). Read from the
/// store, not one run, since unchanged lockfiles aren't re-read.
pub async fn unchecked_lockfiles(
    store: &Store,
    config: Option<&Path>,
    scope: Option<&[String]>,
) -> Result<Unchecked> {
    use exfil_scan::vuln::scanner::{RULE_DATA_MISSING, RULE_OS_UNCHECKED};
    use exfil_scan::vuln::Ecosystem;
    let mut out = Unchecked::default();
    if !vuln_enabled(config) {
        return Ok(out);
    }
    let mut found = store
        .search_findings(&format!("rule={RULE_DATA_MISSING}"))
        .await?;
    found.extend(
        store
            .search_findings(&format!("rule={RULE_OS_UNCHECKED}"))
            .await?,
    );
    for m in found {
        let wanted = m.rule == RULE_DATA_MISSING || m.rule == RULE_OS_UNCHECKED;
        if !wanted || !scope.is_none_or(|roots| under_any(&m.path, roots)) {
            continue;
        }
        if out.lockfiles.contains(&m.path) {
            continue;
        }
        if m.rule == RULE_OS_UNCHECKED {
            out.ecosystems.push("OS packages".to_string());
        } else {
            // The missing-data note ends with the download that fills it.
            let eco = m
                .snippet
                .as_str()
                .rsplit_once("osv://")
                .and_then(|(_, name)| Ecosystem::from_ref(name.trim()))
                .or_else(|| exfil_scan::vuln::lockfile::detect(Path::new(&m.path)));
            if let Some(eco) = eco {
                out.ecosystems.push(eco.osv_name().to_string());
                let update = if Ecosystem::DEFAULT_UPDATE.contains(&eco) {
                    "osv://all".to_string()
                } else {
                    eco.update_ref()
                };
                out.updates.push(update);
            }
        }
        out.lockfiles.push(m.path);
    }
    out.ecosystems.sort_unstable();
    out.ecosystems.dedup();
    out.updates
        .sort_unstable_by_key(|u| (u != "osv://all", u.clone()));
    out.updates.dedup();
    Ok(out)
}

/// The forms a scanned tree's paths can be stored under: as given, made
/// absolute, and canonical.
///
/// A finding keeps the path as the walk reached it, so a canonical-only scope
/// misses symlinked paths: macOS temp dirs (`/var` -> `/private/var`), and on
/// Windows short names (`RUNNER~1`) or paths without the `\\?\` prefix.
pub fn scope_forms(path: &Path) -> Vec<String> {
    path_forms(&path.display().to_string())
}

/// `path` as given, made absolute with `.` and `..` folded away, and
/// canonical. A virtual path (`dist.zip!app/.env`) keeps its `!` tail on each
/// form of the file it was expanded from.
fn path_forms(path: &str) -> Vec<String> {
    let (real, tail) = path.find('!').map_or((path, ""), |i| path.split_at(i));
    let mut forms = vec![path.to_string()];
    if let Ok(abs) = std::path::absolute(real) {
        let mut folded = std::path::PathBuf::new();
        for c in abs.components() {
            match c {
                std::path::Component::CurDir => {}
                std::path::Component::ParentDir => {
                    folded.pop();
                }
                other => folded.push(other),
            }
        }
        forms.push(format!("{}{tail}", folded.display()));
    }
    if let Ok(canonical) = std::fs::canonicalize(real) {
        forms.push(format!("{}{tail}", canonical.display()));
    }
    forms.sort_unstable();
    forms.dedup();
    forms
}

/// The walk policy for a scan: `respect_gitignore`, plus the `skip-dirs` the
/// config file replaces the built-in list with. Shared by the CLI and MCP.
///
/// An explicitly empty list skips nothing; an unreadable config falls back to
/// the defaults.
pub fn walk_policy(config: Option<&Path>, respect_gitignore: bool) -> crate::WalkPolicy {
    let configured = exfil_config::load(config)
        .ok()
        .and_then(|cfg| cfg.plugin_strings_if_set("scan", "skip-dirs"));
    crate::WalkPolicy {
        respect_gitignore,
        skip_dirs: configured.unwrap_or_else(|| {
            crate::DEFAULT_SKIP_DIRS
                .iter()
                .map(|s| s.to_string())
                .collect()
        }),
    }
}

/// Whether finding path `path` lies inside any of `roots`.
///
/// The finding's path is compared in each of its forms too: it keeps the
/// spelling of the scan that recorded it (`tree/a.env`), which a later scan
/// of `./tree` or of the absolute path must still recognise.
pub fn under_any(path: &str, roots: &[String]) -> bool {
    if roots.iter().any(|root| under(path, root)) {
        return true;
    }
    let forms = path_forms(path);
    roots
        .iter()
        .any(|root| forms.iter().any(|form| under(form, root)))
}

/// Whether finding path `path` lies inside directory `root` (whole path
/// components, so `app-legacy` is not under `app`).
fn under(path: &str, root: &str) -> bool {
    let root = root.trim_end_matches(['/', '\\']);
    path == root
        || path
            .strip_prefix(root)
            .is_some_and(|rest| rest.starts_with(['/', '\\', '!']))
}

/// One warning line per ecosystem whose downloaded vulnerability data is
/// older than `[plugins.vuln] max-age`. Stale data is not a failure: it still
/// finds every vulnerability it knows about.
pub fn stale_vuln_warnings(config: Option<&Path>) -> Vec<String> {
    stale_vuln_data(config)
        .iter()
        .map(StaleData::line)
        .collect()
}

/// Every downloaded vulnerability dataset (OSV per ecosystem, KEV, EPSS) older
/// than `[plugins.vuln] max-age`.
pub fn stale_vuln_data(config: Option<&Path>) -> Vec<StaleData> {
    if !vuln_enabled(config) {
        return Vec::new();
    }
    let Ok(dir) = osv_dir() else {
        return Vec::new();
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let max = vuln_max_age_days(config);
    let mut stale: Vec<StaleData> = stale_osv(&dir, max, now)
        .into_iter()
        .map(|(eco, days)| StaleData {
            dataset: eco.osv_name().to_string(),
            reference: "osv://all".to_string(),
            days,
        })
        .collect();
    stale.extend(stale_threat_data(&threat_dir_beside(&dir), max, now));
    stale
}

/// A stable fingerprint of the ruleset a scan would apply: the built-in rules
/// plus everything in the catalog, hashed by name and pattern.
///
/// Decides whether an unchanged file can still be skipped: new rules have
/// never seen it. Order-independent, so reordering a dataset doesn't force a
/// rescan.
pub async fn ruleset_fingerprint(config: Option<&Path>) -> String {
    ruleset_fingerprint_with(config, false).await
}

/// [`ruleset_fingerprint`] for a run that may also pass `--ignore-unfixed`:
/// whether unfixed vulnerabilities are reported changes what a lockfile's
/// findings should be, so flipping it must re-read unchanged lockfiles.
pub async fn ruleset_fingerprint_with(config: Option<&Path>, ignore_unfixed: bool) -> String {
    hash_entries(fingerprint_entries(config, ignore_unfixed).await)
}

/// The shape of a stored finding. Bumped when findings gain fields an
/// unchanged file's old rows lack (v2: `redacted`, `known_exploited`, `epss`),
/// so the next scan re-examines every file once and rewrites them.
const FINDING_SCHEMA: &str = "finding-schema=2";

/// Everything [`ruleset_fingerprint_with`] hashes.
async fn fingerprint_entries(config: Option<&Path>, ignore_unfixed: bool) -> Vec<String> {
    let mut entries: Vec<String> = exfil_scan::builtin_rules().iter().map(rule_entry).collect();
    if let Ok(catalog) = open_catalog(config).await {
        for rule in catalog.all_rules().await.unwrap_or_default() {
            entries.push(rule_entry(&rule));
        }
    }
    if let Ok(dir) = osv_dir() {
        entries.extend(osv_fingerprint(&dir));
    }
    // Local YARA rules and ClamAV signatures are rules too: editing one changes
    // what a scan finds, so its contents count, not just its name.
    for (plugin, field) in [("yara", "rules"), ("clamav", "signatures")] {
        let text = load_plugin_files(config, plugin, field);
        if !text.is_empty() {
            entries.push(format!(
                "{plugin}:{}",
                blake3::hash(text.as_bytes()).to_hex()
            ));
        }
    }
    // Rego policies too, so a new or edited check re-reads what it applies to.
    let rego = load_rego_policies(config);
    if !rego.is_empty() {
        let mut h = blake3::Hasher::new();
        for p in &rego {
            h.update(p.path.as_bytes());
            h.update(&[0]);
            h.update(p.source.as_bytes());
            h.update(&[0]);
        }
        entries.push(format!("rego:{}", h.finalize().to_hex()));
    }
    // Turning matching on (or off) changes what a lockfile's findings should
    // be, so unchanged lockfiles must be re-read either way.
    entries.push(format!("vuln:enabled={}", vuln_enabled(config)));
    let licenses = license_policy(config);
    if !licenses.is_empty() {
        entries.push(format!(
            "license:allow={};deny={}",
            licenses.allow.join(","),
            licenses.deny.join(",")
        ));
        // Licenses looked up since the last scan change what an unchanged
        // lockfile's findings should be.
        if let Ok(dir) = exfil_config::catalog_dir() {
            if let Ok(bytes) = std::fs::read(dir.join(exfil_scan::license::Cache::FILE)) {
                entries.push(format!("license-cache:{}", blake3::hash(&bytes).to_hex()));
            }
        }
    }
    // Versions looked up since the last scan settle requirements an
    // unchanged lockfile left open, so the lockfile is read again.
    if let Ok(dir) = exfil_config::catalog_dir() {
        if let Ok(bytes) = std::fs::read(dir.join(exfil_scan::versions::Cache::FILE)) {
            entries.push(format!("versions-cache:{}", blake3::hash(&bytes).to_hex()));
        }
    }
    entries.push(format!(
        "vuln:ignore-unfixed={}",
        ignore_unfixed || vuln_ignore_unfixed(config)
    ));
    entries.push(FINDING_SCHEMA.to_string());
    // Scanners change between releases too, so a new exfil rereads files its
    // predecessor already scanned.
    entries.push(format!("exfil={}", env!("CARGO_PKG_VERSION")));
    entries
}

/// One rule's fingerprint entry: what it matches and what a match is
/// reported as, since either changing alters an unchanged file's findings.
fn rule_entry(r: &exfil_core::Rule) -> String {
    format!(
        "{}={} sev={:?} cwe={:?} cve={:?}",
        r.name, r.pattern, r.severity, r.cwe, r.cve
    )
}

/// The order-independent hash of fingerprint entries.
fn hash_entries(mut entries: Vec<String>) -> String {
    entries.sort();
    entries.dedup();
    blake3::hash(entries.join("\n").as_bytes()).to_hex()[..16].to_string()
}

/// Read and concatenate the files listed in a plugin's string-array field
/// (e.g. `[plugins.clamav] signatures = [...]`). Missing files are skipped
/// silently; a missing/unreadable config or absent field yields an empty
/// string.
pub fn load_plugin_files(config: Option<&Path>, plugin: &str, field: &str) -> String {
    let Ok(cfg) = exfil_config::load(config) else {
        return String::new();
    };
    let mut text = String::new();
    for path in cfg.plugin_strings(plugin, field) {
        if let Ok(contents) = std::fs::read_to_string(&path) {
            text.push_str(&contents);
            text.push('\n');
        }
    }
    text
}

/// The Rego modules listed under `[plugins.rego] policies`: each entry a
/// `.rego` file, or a directory searched for them (a checkout of Trivy's
/// checks, say, libraries included). Rego unit tests (`_test.rego`) are left
/// out; entries that cannot be read are skipped.
pub fn load_rego_policies(config: Option<&Path>) -> Vec<exfil_scan::rego::Policy> {
    let Ok(cfg) = exfil_config::load(config) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in cfg.plugin_strings("rego", "policies") {
        collect_rego(Path::new(&entry), &mut out);
    }
    // What `exfil dataset update trivy://checks` installed.
    if let Ok(catalog) = exfil_config::catalog_dir() {
        let trivy = exfil_source::known::trivy_checks_dir(&catalog);
        if trivy.is_dir() {
            collect_rego(&trivy, &mut out);
        }
    }
    out
}

fn collect_rego(path: &Path, out: &mut Vec<exfil_scan::rego::Policy>) {
    if path.is_dir() {
        let Ok(entries) = std::fs::read_dir(path) else {
            return;
        };
        let mut children: Vec<_> = entries.flatten().map(|e| e.path()).collect();
        children.sort();
        for child in children {
            // Hidden directories (.git) hold nothing to load, and a linked
            // directory inside the tree may lead back up it.
            let hidden = child
                .file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with('.'));
            if !hidden && !(child.is_symlink() && child.is_dir()) {
                collect_rego(&child, out);
            }
        }
        return;
    }
    let name = path.to_string_lossy();
    if !name.ends_with(".rego") || name.ends_with("_test.rego") {
        return;
    }
    if let Ok(source) = std::fs::read_to_string(path) {
        out.push(exfil_scan::rego::Policy {
            path: name.into_owned(),
            source,
        });
    }
}

#[cfg(test)]
mod tests {
    /// A tree scanned as `tree` and gated as `./tree` (or by its absolute
    /// path, or the other way round) is one tree: its findings are in scope.
    #[test]
    fn a_scope_matches_findings_however_the_tree_was_spelled() {
        // Relative to the crate directory, where tests run.
        let abs = std::fs::canonicalize("src").unwrap().display().to_string();
        for (finding, scope) in [
            ("src/setup.rs", "./src"),
            ("./src/setup.rs", "src"),
            ("src/setup.rs", abs.as_str()),
            ("src/x.zip!inner/a.env", "./src"),
        ] {
            assert!(
                under_any(finding, &scope_forms(Path::new(scope))),
                "{finding} under {scope}"
            );
        }
        assert!(!under_any("srcx/a.env", &scope_forms(Path::new("./src"))));
    }

    use super::*;

    #[test]
    fn datasets_list_each_download_with_its_date() {
        let dir = tempfile::tempdir().unwrap();
        assert!(datasets_in(dir.path()).is_empty());
        // 2026-12-05T03:00:00Z
        osv_meta(dir.path(), exfil_scan::vuln::Ecosystem::Npm, 1_796_439_600);
        let d = datasets_in(dir.path());
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].name, "osv:npm");
        assert_eq!(d[0].version, "2026-12-05");
        assert_eq!(d[0].downloaded, "2026-12-05T03:00:00Z");
        assert_eq!(d[0].records, 1);
    }

    fn osv_meta(dir: &Path, eco: exfil_scan::vuln::Ecosystem, when: u64) {
        std::fs::create_dir_all(dir).unwrap();
        let meta = exfil_scan::vuln::IndexMeta {
            ecosystem: eco.osv_name().into(),
            downloaded_unix: when,
            advisories: 1,
        };
        std::fs::write(
            exfil_scan::vuln::meta_path(dir, eco),
            serde_json::to_vec(&meta).unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn osv_fingerprint_moves_when_data_is_downloaded_or_updated() {
        let dir = tempfile::tempdir().unwrap();
        let before = osv_fingerprint(dir.path());
        osv_meta(dir.path(), exfil_scan::vuln::Ecosystem::Npm, 1);
        let after = osv_fingerprint(dir.path());
        assert_ne!(before, after);
        osv_meta(dir.path(), exfil_scan::vuln::Ecosystem::Npm, 2);
        assert_ne!(after, osv_fingerprint(dir.path()));
    }

    #[test]
    fn opting_in_is_an_osv_update_entry_or_downloaded_data() {
        let dir = tempfile::tempdir().unwrap();
        let builtin = exfil_config::Update {
            name: "security".into(),
            reference: "builtin://security".into(),
        };
        assert!(!vuln_opted_in_at(
            std::slice::from_ref(&builtin),
            dir.path()
        ));
        let osv = exfil_config::Update {
            name: "osv".into(),
            reference: "osv://all".into(),
        };
        assert!(vuln_opted_in_at(&[builtin.clone(), osv], dir.path()));
        osv_meta(dir.path(), exfil_scan::vuln::Ecosystem::Go, 1);
        assert!(vuln_opted_in_at(&[builtin], dir.path()));
    }

    /// A store scanned before findings recorded `redacted` (and KEV/EPSS)
    /// must re-examine every file once: its fingerprint, which lacked the
    /// schema entry, cannot match the current one.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_finding_schema_moves_the_fingerprint() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("c.toml");
        std::fs::write(&cfg, "").unwrap();
        let entries = fingerprint_entries(Some(&cfg), false).await;
        assert!(entries.iter().any(|e| e == FINDING_SCHEMA), "{entries:?}");
        let before: Vec<String> = entries
            .into_iter()
            .filter(|e| !e.starts_with("finding-schema="))
            .collect();
        assert_ne!(
            hash_entries(before),
            ruleset_fingerprint_with(Some(&cfg), false).await
        );
    }

    /// Editing a local YARA or ClamAV file changes what a scan finds, so it
    /// must move the fingerprint, or unchanged files are never re-read with
    /// the new rules.
    #[tokio::test(flavor = "multi_thread")]
    async fn editing_local_yara_or_clamav_files_moves_the_fingerprint() {
        let dir = tempfile::tempdir().unwrap();
        let yar = dir.path().join("r.yar");
        let ndb = dir.path().join("s.ndb");
        let cfg = dir.path().join("config.toml");
        std::fs::write(
            &cfg,
            format!(
                "[plugins.yara]\nrules = [{:?}]\n[plugins.clamav]\nsignatures = [{:?}]\n",
                yar.display().to_string(),
                ndb.display().to_string()
            ),
        )
        .unwrap();
        std::fs::write(&yar, "rule a { strings: $a = \"x\" condition: $a }").unwrap();
        std::fs::write(&ndb, "Sig.A:0:*:41414141").unwrap();
        let before = ruleset_fingerprint(Some(&cfg)).await;
        std::fs::write(&yar, "rule a { strings: $a = \"y\" condition: $a }").unwrap();
        let after_yara = ruleset_fingerprint(Some(&cfg)).await;
        assert_ne!(before, after_yara);
        std::fs::write(&ndb, "Sig.A:0:*:42424242").unwrap();
        assert_ne!(after_yara, ruleset_fingerprint(Some(&cfg)).await);
    }

    /// A rule whose severity or CWE changes yields different findings for
    /// the same match, so unchanged files must be re-read.
    #[test]
    fn a_rules_severity_and_cwe_are_in_its_entry() {
        let base = exfil_core::Rule {
            name: "r".into(),
            pattern: "p".into(),
            description: String::new(),
            severity: Some(exfil_core::Severity::Medium),
            cwe: Some("CWE-1".into()),
            cve: None,
        };
        let mut sev = base.clone();
        sev.severity = Some(exfil_core::Severity::Critical);
        let mut cwe = base.clone();
        cwe.cwe = Some("CWE-2".into());
        assert_ne!(rule_entry(&base), rule_entry(&sev));
        assert_ne!(rule_entry(&base), rule_entry(&cwe));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn turning_vuln_matching_on_or_off_moves_the_fingerprint() {
        let dir = tempfile::tempdir().unwrap();
        let on = dir.path().join("on.toml");
        std::fs::write(&on, "[plugins.vuln]\nenabled = true\n").unwrap();
        let off = dir.path().join("off.toml");
        std::fs::write(&off, "[plugins.vuln]\nenabled = false\n").unwrap();
        assert_ne!(
            ruleset_fingerprint(Some(&on)).await,
            ruleset_fingerprint(Some(&off)).await
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn ignoring_unfixed_moves_the_fingerprint_from_config_or_flag() {
        let dir = tempfile::tempdir().unwrap();
        let plain = dir.path().join("plain.toml");
        std::fs::write(&plain, "").unwrap();
        let cfg = dir.path().join("ign.toml");
        std::fs::write(&cfg, "[plugins.vuln]\nignore-unfixed = true\n").unwrap();
        let base = ruleset_fingerprint_with(Some(&plain), false).await;
        assert_ne!(base, ruleset_fingerprint_with(Some(&plain), true).await);
        assert_eq!(
            ruleset_fingerprint_with(Some(&cfg), false).await,
            ruleset_fingerprint_with(Some(&plain), true).await
        );
        assert!(vuln_ignore_unfixed(Some(&cfg)));
        assert!(!vuln_ignore_unfixed(Some(&plain)));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn unchecked_counts_os_package_lists_and_names_their_update() {
        use exfil_scan::vuln::scanner::{RULE_DATA_MISSING, RULE_OS_UNCHECKED};
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("c.toml");
        std::fs::write(&cfg, "").unwrap();
        let store = Store::open_findings(&dir.path().join("store"))
            .await
            .unwrap();
        let add = |path: &str, rule: &str, text: &str| {
            let (path, rule, text) = (path.to_string(), rule.to_string(), text.to_string());
            let store = &store;
            async move {
                let hash = blake3::hash(path.as_bytes()).to_hex().to_string();
                let meta = exfil_core::FileMeta {
                    path: path.clone(),
                    abs: path.clone(),
                    host: "h".into(),
                    mode: 0,
                    uid: 0,
                    gid: 0,
                    user: String::new(),
                    group: String::new(),
                    size: 0,
                    mtime: String::new(),
                    hash: hash.clone(),
                };
                store.upsert_file(&meta).await.unwrap();
                let m = exfil_core::Match {
                    rule,
                    path,
                    line: 1,
                    col: 1,
                    snippet: exfil_core::Snippet::describe(text),
                    severity: Some(exfil_core::Severity::Info),
                    ..Default::default()
                };
                store.add_finding(&m, &hash).await.unwrap();
            }
        };
        add(
            "img@sha256:1!/var/lib/dpkg/status",
            RULE_DATA_MISSING,
            "no Ubuntu vulnerability data — run: exfil dataset update osv://ubuntu",
        )
        .await;
        add(
            "img2@sha256:2!/var/lib/rpm/Packages",
            RULE_OS_UNCHECKED,
            "OS packages not checked for vulnerabilities: not a BerkeleyDB hash database",
        )
        .await;
        add(
            "/repo/package-lock.json",
            RULE_DATA_MISSING,
            "no npm vulnerability data — run: exfil dataset update osv://npm",
        )
        .await;

        let one = unchecked_lockfiles(&store, Some(&cfg), Some(&["img@sha256:1".to_string()]))
            .await
            .unwrap();
        assert_eq!(one.lockfiles, ["img@sha256:1!/var/lib/dpkg/status"]);
        assert_eq!(one.ecosystems, ["Ubuntu"]);
        assert_eq!(one.remedy(), "run: exfil dataset update osv://ubuntu");

        let all = unchecked_lockfiles(&store, Some(&cfg), None).await.unwrap();
        assert_eq!(all.lockfiles.len(), 3);
        assert_eq!(all.ecosystems, ["OS packages", "Ubuntu", "npm"]);
        assert_eq!(
            all.remedy(),
            "run: exfil dataset update osv://all and osv://ubuntu"
        );

        let os = unchecked_lockfiles(&store, Some(&cfg), Some(&["img2@sha256:2".to_string()]))
            .await
            .unwrap();
        assert_eq!(
            os.remedy(),
            "the image's OS package database cannot be checked"
        );
    }

    #[test]
    fn image_scopes_end_at_the_container_marker() {
        assert!(under("x@sha256:1!/etc/a", "x@sha256:1"));
        assert!(!under("x@sha256:12!/etc/a", "x@sha256:1"));
        assert!(under("/repo/a.txt", "/repo"));
    }

    #[test]
    fn max_age_parses_days() {
        assert_eq!(parse_days("7d"), Some(7));
        assert_eq!(parse_days(" 30 "), Some(30));
        assert_eq!(parse_days("1w"), None);
    }

    #[test]
    fn stale_data_is_reported_with_its_age() {
        let dir = tempfile::tempdir().unwrap();
        let day = 86_400;
        osv_meta(dir.path(), exfil_scan::vuln::Ecosystem::Npm, 0);
        osv_meta(dir.path(), exfil_scan::vuln::Ecosystem::PyPI, 9 * day);
        let stale = stale_osv(dir.path(), 7, 10 * day);
        assert_eq!(stale, vec![(exfil_scan::vuln::Ecosystem::Npm, 10)]);
    }

    fn kev_meta(threat: &Path, downloaded_unix: u64) {
        use exfil_scan::vuln::threat::{write_kev, ThreatMeta};
        let meta = ThreatMeta {
            source: "test".into(),
            version: "v".into(),
            downloaded_unix,
            records: 0,
        };
        write_kev(threat, &[], &meta).unwrap();
    }

    #[test]
    fn fingerprint_moves_when_kev_is_updated() {
        let catalog = tempfile::tempdir().unwrap();
        let osv = catalog.path().join("osv");
        let threat = catalog.path().join("threat");
        let before = osv_fingerprint(&osv);
        kev_meta(&threat, 1);
        let after = osv_fingerprint(&osv);
        assert_ne!(before, after);
        kev_meta(&threat, 2);
        assert_ne!(after, osv_fingerprint(&osv));
    }

    #[test]
    fn stale_kev_warns() {
        let catalog = tempfile::tempdir().unwrap();
        let day = 86_400;
        kev_meta(&catalog.path().join("threat"), 0);
        let lines = stale_threat_warnings(&catalog.path().join("threat"), 30, 40 * day);
        assert_eq!(
            lines,
            vec!["warning: KEV data is 40 days old \u{2014} run: exfil dataset update cisa://kev"]
        );
        assert!(stale_threat_warnings(&catalog.path().join("threat"), 50, 40 * day).is_empty());
    }

    #[test]
    fn stale_data_renders_the_same_warning_text() {
        let npm = StaleData {
            dataset: "npm".into(),
            reference: "osv://all".into(),
            days: 9,
        };
        assert_eq!(
            npm.line(),
            "warning: npm vulnerability data is 9 days old \u{2014} run: exfil dataset update osv://all"
        );
        let catalog = tempfile::tempdir().unwrap();
        kev_meta(&catalog.path().join("threat"), 0);
        let stale = stale_threat_data(&catalog.path().join("threat"), 30, 40 * 86_400);
        assert_eq!(stale.len(), 1);
        assert_eq!(
            (
                stale[0].dataset.as_str(),
                stale[0].reference.as_str(),
                stale[0].days
            ),
            ("KEV", "cisa://kev", 40)
        );
    }

    /// A config with no `[database]` block keeps the embedded stores.
    #[test]
    fn absent_and_empty_endpoints_keep_embedded_stores() {
        let dir = std::env::temp_dir().join(format!("exfil-setup-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();

        let none = dir.join("none.toml");
        std::fs::write(&none, "store = \".exfil\"\n").unwrap();
        assert!(database_override(Some(&none)).is_none());

        let empty = dir.join("empty.toml");
        std::fs::write(&empty, "[database]\nendpoint = \"\"\n").unwrap();
        assert!(database_override(Some(&empty)).is_none());

        let set = dir.join("set.toml");
        std::fs::write(&set, "[database]\nendpoint = \"mem://\"\n").unwrap();
        assert_eq!(database_override(Some(&set)).unwrap().endpoint, "mem://");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Listed signature files are concatenated; missing ones are skipped.
    #[test]
    fn load_plugin_files_concatenates_and_skips_missing() {
        let dir = std::env::temp_dir().join(format!("exfil-setup-files-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sig = dir.join("a.ndb");
        std::fs::write(&sig, "one").unwrap();
        let cfg = dir.join("config.toml");
        std::fs::write(
            &cfg,
            format!(
                "[plugins.clamav]\nsignatures = [{:?}, {:?}]\n",
                sig.display().to_string(),
                dir.join("missing.ndb").display().to_string()
            ),
        )
        .unwrap();

        let text = load_plugin_files(Some(&cfg), "clamav", "signatures");
        assert_eq!(text, "one\n");
        // An absent plugin block is empty.
        assert!(load_plugin_files(Some(&cfg), "yara", "rules").is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `[plugins.rego] policies` lists files and directories; a directory
    /// gives every `.rego` under it except tests, as a Trivy checks checkout
    /// is laid out.
    #[test]
    fn rego_policies_load_from_files_and_directories() {
        let dir = tempfile::tempdir().unwrap();
        let checks = dir.path().join("checks/docker");
        std::fs::create_dir_all(&checks).unwrap();
        std::fs::write(checks.join("ds1.rego"), "package a").unwrap();
        std::fs::write(checks.join("ds1_test.rego"), "package a_test").unwrap();
        std::fs::write(checks.join("notes.md"), "no").unwrap();
        let one = dir.path().join("one.rego");
        std::fs::write(&one, "package b").unwrap();
        let cfg = dir.path().join("config.toml");
        std::fs::write(
            &cfg,
            format!(
                "[plugins.rego]\npolicies = [{:?}, {:?}, {:?}]\n",
                dir.path().join("checks").display().to_string(),
                one.display().to_string(),
                dir.path().join("missing").display().to_string()
            ),
        )
        .unwrap();
        let mut got: Vec<String> = load_rego_policies(Some(&cfg))
            .into_iter()
            .map(|p| p.source)
            .collect();
        got.sort();
        assert_eq!(got, ["package a", "package b"]);
    }

    /// A link back up the tree is not followed round and round.
    #[cfg(unix)]
    #[test]
    fn a_symlink_loop_in_a_policy_directory_ends() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.rego"), "package a").unwrap();
        std::os::unix::fs::symlink(dir.path(), dir.path().join("loop")).unwrap();
        let mut out = Vec::new();
        collect_rego(dir.path(), &mut out);
        assert_eq!(out.len(), 1);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn build_pipeline_includes_builtin_rules() {
        let dir = std::env::temp_dir().join(format!("exfil-setup-pipe-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = dir.join("config.toml");
        std::fs::write(&cfg, "store = \".exfil\"\n").unwrap();

        let built = build_pipeline(Some(&cfg), Default::default(), false)
            .await
            .unwrap();
        let names: Vec<&str> = built.pipeline.tasks().iter().map(|t| t.name()).collect();
        assert!(names.contains(&"regex"), "{names:?}");
        // The AST extractor must precede its taint consumer.
        let ast = names.iter().position(|n| *n == "ast").unwrap();
        let taint = names.iter().position(|n| *n == "taint").unwrap();
        assert!(ast < taint, "{names:?}");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
