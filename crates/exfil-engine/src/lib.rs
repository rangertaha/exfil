//! The scan engine: walk a tree in parallel, read each regular file once,
//! hash it (blake3), run the scanner registry over its bytes, stream matches
//! as they are found, then upsert the results into the store and commit a
//! scan record.
//!
//! Rescans are incremental: a stat fast-path (size + mtime against the stored
//! file index) skips re-reading unchanged files, and re-scanned files have
//! their findings replaced, not duplicated.
//!
//! The walk runs on the `ignore` crate's threads and sends results over an
//! mpsc channel; the store writes are async.

pub mod datasets;
pub mod licenses;
pub mod plan;
pub mod run;
pub mod sbom;
pub mod setup;
pub mod snapshot;
pub mod suppress;
pub mod versions;

pub use plan::{Budget, ScanPlan, WalkPolicy, DEFAULT_SKIP_DIRS};

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use exfil_core::{platform::ownership, FileMeta, Match};
use exfil_store::{FileStat, ScanRecord, Store};
use exfil_task::Pipeline;
use ignore::{WalkBuilder, WalkState};

/// How much of a file's head to check for NUL bytes when deciding whether it
/// is binary. Binary files are still recorded, but only `binary_safe` tasks
/// (YARA, ClamAV) run on them; text scanners would match binary noise.
const BINARY_SNIFF_LEN: usize = 8192;

/// Max archive-within-archive depth, to bound work on hostile nested archives.
const MAX_EXPAND_DEPTH: u32 = 8;

/// Most bytes scanned out of one file across every level of nesting. Each
/// container caps what it yields, but a zip of small zips that each yield
/// that cap would multiply it.
const MAX_EXPANDED_BYTES: u64 = 1 << 30;

/// Largest file whose content is scanned. Scanning reads the whole file and
/// the walk is parallel, so this caps peak memory at about
/// `threads × MAX_SCAN_BYTES`. Larger files are still stat'ed, hashed and
/// recorded, just not scanned.
const MAX_SCAN_BYTES: u64 = 512 * 1024 * 1024;

/// Chunk size for [`hash_file_streaming`].
const HASH_CHUNK: usize = 1024 * 1024;

/// Result of one scan run.
#[derive(Debug, Default, Clone)]
pub struct Summary {
    /// Regular files recorded (including unchanged ones).
    pub files: u64,
    /// Matches found in files that were (re)scanned this run. Findings on
    /// unchanged files are already in the store and are not re-counted.
    pub matches: u64,
    /// Files skipped by the stat fast-path: same size and mtime as the last
    /// scan, so their stored records and findings were reused unread.
    pub unchanged: u64,
    /// Files that could not be read (permission, races); they are skipped.
    pub errors: u64,
    /// Files that were recorded but whose content was never searched (too
    /// large, or a task failed). Not the same as [`errors`](Self::errors)
    /// (couldn't open) or [`skipped`](Self::skipped) (budget never reached).
    pub unexamined: Unexamined,
    /// Files a [`Budget`](plan::Budget) stopped the scan before reaching.
    /// Non-zero means the scan was partial and the caller must say so.
    pub skipped: u64,
    /// Files the walk found on disk, whether or not they were examined.
    ///
    /// Counts paths, not archive entries, in both walks, so
    /// [`coverage`](Self::coverage) is comparable between them.
    pub candidates: u64,
    /// The ruleset changed since the last scan, so the stat fast-path was
    /// bypassed and every file was re-examined under the new rules.
    pub ruleset_changed: bool,
    /// Wall-clock time spent writing records and findings into the store.
    pub store_time: std::time::Duration,
    /// The name of the run this scan recorded, which `run=<name>` filters on.
    pub run: Option<String>,
}

/// Content a scan recorded but did not search, by reason. Without this, these
/// files counted as scanned and "0 findings" looked like a clean result.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Unexamined {
    /// Larger than `MAX_SCAN_BYTES`: stat'ed, hashed and recorded, but never
    /// read into memory, so no scanner saw the contents.
    pub oversize: u64,
    /// A task failed on this file. Its findings are unknown, not absent.
    pub failed: u64,
    /// A container (archive, disc image, database) whose contents were only
    /// partly read: a size or count cap, a read error, or nesting past
    /// `MAX_EXPAND_DEPTH`.
    pub partial: u64,
}

impl Unexamined {
    /// Total files not searched.
    pub fn total(&self) -> u64 {
        self.oversize + self.failed + self.partial
    }

    /// Whether anything went unsearched.
    pub fn any(&self) -> bool {
        self.total() > 0
    }

    /// A short phrase for a summary line, e.g. `2 too large, 1 failed`.
    pub fn describe(&self) -> String {
        let mut parts = Vec::new();
        if self.oversize > 0 {
            parts.push(format!("{} too large", self.oversize));
        }
        if self.failed > 0 {
            parts.push(format!("{} failed", self.failed));
        }
        if self.partial > 0 {
            parts.push(format!("{} only partly read", self.partial));
        }
        parts.join(", ")
    }
}

impl Summary {
    /// Whether a budget stopped this scan short of the whole tree.
    pub fn is_partial(&self) -> bool {
        self.skipped > 0
    }

    /// Whether this scan searched everything it set out to: no budget stop,
    /// no oversize, failed or unreadable files. This is what `--fail-on` and
    /// any "clean tree" claim should check.
    pub fn is_complete(&self) -> bool {
        !self.is_partial() && !self.unexamined.any() && self.errors == 0
    }

    /// Files whose content was actually searched.
    pub fn examined(&self) -> u64 {
        self.files.saturating_sub(self.unexamined.total())
    }

    /// Fraction of candidate files actually examined, in `0.0..=1.0`.
    pub fn coverage(&self) -> f64 {
        if self.candidates == 0 {
            return 1.0;
        }
        (self.candidates - self.skipped) as f64 / self.candidates as f64
    }
}

/// One processed file: its metadata, any matches, an optional parsed AST, and,
/// for files expanded from an archive, the content hash of the container.
struct FileResult {
    meta: FileMeta,
    /// Whether this file's content was searched, and if not, why.
    examined: Examined,
    matches: Vec<Match>,
    /// The parsed AST, when a language task produced one (for `has_ast`).
    ast: Option<exfil_task::Ast>,
    /// Observables extracted from the file (for `has_indicators`).
    indicators: Option<exfil_task::Indicators>,
    /// The packages it lists, when it's a lockfile or package database.
    packages: Option<exfil_core::Inventory>,
    /// `Some(container_hash)` when this file was expanded from an archive.
    contained_in: Option<String>,
    /// Whether this record replaces whatever an earlier scan stored for its
    /// path: true for a file read off the local disk, whose `abs` names one
    /// place; false for expanded entries and remote sources, whose records
    /// are kept or dropped with their container or source.
    replaces_path: bool,
}

/// Whether a file's content was searched. Tracked per file because "nothing
/// found" and "nothing looked for" are different.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Examined {
    /// Content was read and handed to the pipeline.
    Yes,
    /// Over `MAX_SCAN_BYTES`; recorded and hashed, never read.
    Oversize,
    /// A task returned an error for this file.
    Failed,
    /// A container whose contents were only partly expanded.
    Partial,
}

/// What a walker thread concluded about one on-disk file. A single archive
/// yields several results: the archive itself plus every file expanded from it.
enum WalkOutcome {
    /// Read, hashed, and scanned; the container plus any expanded descendants.
    Scanned(Vec<FileResult>),
    /// Stat fast-path hit: size+mtime match the stored record, so the file was
    /// not read. Carries every stored hash it stands for (the file plus, for a
    /// container, everything expanded from it) so they all stay in this
    /// scan's `includes`. With only the container hash, `gc` would collect
    /// the archive's contents.
    Unchanged { hashes: Vec<String> },
    /// The file could not be stat'ed or read.
    Error,
}

/// What the previous scan knows, consulted before deciding to re-read a file.
/// The stat cache and containment edges together say which stored records a
/// path still stands for.
#[derive(Debug, Default)]
struct ScanIndex {
    /// Absolute path -> the stat row recorded for it.
    files: HashMap<String, FileStat>,
    /// Container content hash -> the hashes expanded out of it last scan.
    contained: HashMap<String, Vec<String>>,
}

impl ScanIndex {
    /// The stat row for `abs`, if the last scan recorded one.
    fn get(&self, abs: &Path) -> Option<&FileStat> {
        self.files.get(&abs.display().to_string())
    }

    /// Every file record an unchanged `hash` stands for: itself plus, for a
    /// container, everything expanded out of it, transitively. Deduplicated,
    /// so identical nested content can't loop.
    fn closure(&self, hash: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut seen = std::collections::HashSet::new();
        let mut stack = vec![hash.to_string()];
        while let Some(h) = stack.pop() {
            if !seen.insert(h.clone()) {
                continue;
            }
            if let Some(children) = self.contained.get(&h) {
                stack.extend(children.iter().cloned());
            }
            out.push(h);
        }
        out
    }
}

/// Live progress events emitted while a scan runs.
///
/// The engine never prints; the caller renders these. Pass `None` to [`scan`]
/// to skip them.
#[derive(Debug, Clone)]
pub enum ScanEvent {
    /// Total number of regular files the walk will visit (sent once, first).
    Total(u64),
    /// A match was found (streamed as it happens).
    Match(Box<Match>),
    /// One file finished processing (a progress tick).
    FileDone,
}

/// Configure the walk shared by [`scan`] and its pre-count.
///
/// All exclusions come from one [`WalkPolicy`](plan::WalkPolicy): dotfiles
/// are always included, ignore files only if the policy says so, the policy's
/// directory list is skipped, and so is the store directory (`skip`, compared
/// by canonical path so a `--store` inside the tree is excluded).
fn walk_builder(root: &Path, skip: Option<&Path>, policy: &plan::WalkPolicy) -> WalkBuilder {
    let skip = skip.and_then(|p| std::fs::canonicalize(p).ok());
    let policy = policy.clone();
    let mut builder = WalkBuilder::new(root);
    builder
        .hidden(false) // dotfiles are content too
        .ignore(policy.respect_gitignore)
        .git_ignore(policy.respect_gitignore)
        .git_global(policy.respect_gitignore)
        .git_exclude(policy.respect_gitignore)
        .parents(policy.respect_gitignore)
        // Honour ignore rules wherever they are found, not only inside a git
        // checkout (e.g. an unpacked tarball).
        .require_git(false)
        .filter_entry(move |e| {
            let is_dir = e.file_type().is_some_and(|ft| ft.is_dir());
            if is_dir {
                if e.file_name().to_str().is_some_and(|n| policy.skips(n)) {
                    return false;
                }
                if let Some(skip) = &skip {
                    if std::fs::canonicalize(e.path()).ok().as_deref() == Some(skip.as_path()) {
                        return false;
                    }
                }
            }
            true
        });
    builder
}

/// Count the regular files a scan of `root` will visit, using the same walk
/// filters as the scan itself. Cheap (stat-only) pre-pass for progress totals.
fn count_files(root: &Path, skip: Option<&Path>, policy: &plan::WalkPolicy) -> u64 {
    walk_builder(root, skip, policy)
        .build()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_some_and(|ft| ft.is_file()))
        .count() as u64
}

/// Walk `root` in parallel, run the task `pipeline` over every regular file,
/// and persist files, findings, and the scan record into `store`. Progress and
/// matches stream over `events` when a sender is provided. `skip_dir` names
/// a directory to exclude from the walk (the store itself).
pub async fn scan(
    root: &Path,
    pipeline: &Pipeline,
    store: &Store,
    skip_dir: Option<&Path>,
    events: Option<mpsc::Sender<ScanEvent>>,
) -> Result<Summary> {
    scan_with_plan(
        root,
        pipeline,
        store,
        skip_dir,
        events,
        &ScanPlan::default(),
    )
    .await
}

/// Walk `root` under a [`ScanPlan`]: rank candidates worst-first with the
/// plan's model, and stop when its budget is spent.
///
/// With neither a model nor a budget this falls through to the plain
/// streaming walk.
pub async fn scan_with_plan(
    root: &Path,
    pipeline: &Pipeline,
    store: &Store,
    skip_dir: Option<&Path>,
    events: Option<mpsc::Sender<ScanEvent>>,
    plan: &ScanPlan,
) -> Result<Summary> {
    if plan.is_ranked() {
        return scan_ranked(root, pipeline, store, skip_dir, events, plan).await;
    }
    scan_streaming(root, pipeline, store, skip_dir, events, plan).await
}

/// The original streaming walk: process every file as the walker reaches it.
async fn scan_streaming(
    root: &Path,
    pipeline: &Pipeline,
    store: &Store,
    skip_dir: Option<&Path>,
    events: Option<mpsc::Sender<ScanEvent>>,
    plan: &ScanPlan,
) -> Result<Summary> {
    let redacted = pipeline.policy() == exfil_core::SnippetPolicy::Redact;
    let persist = Persist {
        store,
        redacted,
        ruleset: &plan.ruleset,
        pending: Default::default(),
    };
    if let Some(ev) = &events {
        let _ = ev.send(ScanEvent::Total(count_files(root, skip_dir, &plan.walk)));
    }
    let (index, ruleset_changed) = stat_index(store, plan).await;
    let host = gethostname::gethostname().to_string_lossy().into_owned();
    let started_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);

    // Parallel walk: worker threads read/hash/scan and send results over a
    // channel; progress events stream immediately from the workers.
    let (tx, rx) = mpsc::channel::<WalkOutcome>();
    let walker = walk_builder(root, skip_dir, &plan.walk).build_parallel();

    walker.run(|| {
        let tx = tx.clone();
        let host = host.clone();
        let pipeline = &pipeline;
        let events = events.clone();
        let index = index.clone();
        Box::new(move |entry| {
            let Ok(entry) = entry else {
                let _ = tx.send(WalkOutcome::Error);
                return WalkState::Continue;
            };
            let Some(ft) = entry.file_type() else {
                return WalkState::Continue;
            };
            if !ft.is_file() {
                return WalkState::Continue;
            }
            let outcome = match process_file(entry.path(), &host, pipeline, &index) {
                Ok(outcome) => outcome,
                Err(_) => WalkOutcome::Error,
            };
            if let Some(ev) = &events {
                if let WalkOutcome::Scanned(results) = &outcome {
                    for res in results {
                        for m in &res.matches {
                            let _ = ev.send(ScanEvent::Match(Box::new(m.clone())));
                        }
                    }
                }
                if !matches!(outcome, WalkOutcome::Error) {
                    let _ = ev.send(ScanEvent::FileDone);
                }
            }
            let _ = tx.send(outcome);
            WalkState::Continue
        })
    });
    drop(tx);

    // recv() on a std channel is fine here: the senders are walker
    // threads, not async tasks.
    let mut summary = Summary {
        ruleset_changed,
        ..Summary::default()
    };
    let mut hashes = Vec::new();
    // One outcome per on-disk path, which is what `candidates` counts. Not
    // `summary.files`, which also counts archive entries, so `coverage()`
    // matches the ranked walk.
    while let Ok(res) = rx.recv() {
        summary.candidates += 1;
        persist_outcome(&persist, res, &mut summary, &mut hashes).await?;
    }
    flush(&persist, &mut summary).await?;

    drop_vanished(store, root, &host).await?;
    let run = plan.run_name(started_at);
    summary.run = Some(run.clone());
    store
        .commit_scan(
            &ScanRecord {
                name: run,
                // Absolute, so suppression files can be bounded by it later.
                root: std::fs::canonicalize(root)
                    .unwrap_or_else(|_| root.to_path_buf())
                    .display()
                    .to_string(),
                host,
                started_at,
                files: summary.files,
                matches: summary.matches,
                ruleset: plan.ruleset.clone(),
            },
            &hashes,
        )
        .await?;
    Ok(summary)
}

/// The stat cache to scan against, or an empty one if the ruleset changed
/// since the last scan. Stored findings only stand for the rules that made
/// them, so new rules mean every file is re-examined once.
async fn stat_index(store: &Store, plan: &ScanPlan) -> (std::sync::Arc<ScanIndex>, bool) {
    let changed = if plan.ruleset.is_empty() {
        false // caller didn't say; don't invalidate on a guess
    } else {
        match store.last_ruleset().await {
            Ok(Some(prev)) => prev != plan.ruleset,
            Ok(None) => false, // nothing recorded yet, so nothing to contradict
            // If the store can't answer, don't skip anything.
            Err(e) => {
                eprintln!("warning: could not read the last scan's ruleset ({e:#}); re-scanning everything");
                true
            }
        }
    };
    if changed {
        return (std::sync::Arc::new(ScanIndex::default()), true);
    }
    (
        std::sync::Arc::new(ScanIndex {
            files: trusted(store.file_index().await.unwrap_or_default(), &plan.ruleset),
            contained: store.containment_index().await.unwrap_or_default(),
        }),
        false,
    )
}

/// Drop what earlier scans stored for files under `root` that are no longer
/// files on disk, so a deleted file's findings stop counting. One that became
/// a directory or a symlink (which the walk doesn't follow) is gone too.
async fn drop_vanished(store: &Store, root: &Path, host: &str) -> Result<()> {
    let Ok(root) = std::fs::canonicalize(root) else {
        return Ok(());
    };
    let mut stale = Vec::new();
    for abs in store.top_level_paths(host).await? {
        let path = Path::new(&abs);
        let still_a_file = std::fs::symlink_metadata(path).is_ok_and(|m| m.is_file());
        if path.starts_with(&root) && !still_a_file {
            stale.extend(store.files_at(&abs, host, "").await?);
        }
    }
    store.drop_files(&stale).await
}

/// The stat rows a scan with `ruleset` may trust: those checked with it.
/// A file last checked with other rules (another tree's scan moved the
/// store's latest fingerprint without reading it) is read again.
fn trusted(mut files: HashMap<String, FileStat>, ruleset: &str) -> HashMap<String, FileStat> {
    if !ruleset.is_empty() {
        files.retain(|_, f| f.ruleset.as_deref().is_none_or(|r| r == ruleset));
    }
    files
}

/// One file the walk found, with everything needed to decide whether it is
/// worth opening.
struct Candidate {
    path: PathBuf,
    size: u64,
    /// Whether the stat fast-path says this file changed since the last scan.
    changed: bool,
    /// Model value: probability of a finding per unit of work.
    value: f64,
    /// The model's `P(finding)` for this path, kept separately from `value`
    /// because a confidence budget sums probabilities, not value-per-byte.
    score: f64,
    /// The content hash the last scan recorded for this path, if any. A file
    /// the budget never reaches keeps that record in this scan's `includes`,
    /// so `gc` does not take a budget's limit for a deletion.
    prior: Option<String>,
}

/// Ranked, budgeted scan: enumerate and score first, then scan in value order
/// until the budget is spent.
///
///
/// The enumeration pass replaces `count_files`, so ranking costs no extra
/// walk.
async fn scan_ranked(
    root: &Path,
    pipeline: &Pipeline,
    store: &Store,
    skip_dir: Option<&Path>,
    events: Option<mpsc::Sender<ScanEvent>>,
    plan: &ScanPlan,
) -> Result<Summary> {
    let redacted = pipeline.policy() == exfil_core::SnippetPolicy::Redact;
    let persist = Persist {
        store,
        redacted,
        ruleset: &plan.ruleset,
        pending: Default::default(),
    };
    let (index, ruleset_changed) = stat_index(store, plan).await;
    let host = gethostname::gethostname().to_string_lossy().into_owned();
    let started_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);

    // Phase 1: enumerate and score (stat only, no reads).
    let mut walk_errors = 0u64;
    let mut candidates: Vec<Candidate> = walk_builder(root, skip_dir, &plan.walk)
        .build()
        .filter_map(|e| e.map_err(|_| walk_errors += 1).ok())
        .filter(|e| e.file_type().is_some_and(|ft| ft.is_file()))
        .map(|e| {
            let path = e.path().to_path_buf();
            let md = e.metadata().ok();
            let size = md.as_ref().map(|m| m.len()).unwrap_or(0);
            // Canonicalize once for both the stat lookup and the model. The
            // store keys files by `abs` and the model is trained on it, so
            // `exfil scan ./tree` and `exfil scan /abs/tree` rank the same.
            let abs = std::fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
            let changed = is_changed(&abs, md.as_ref(), &index);
            let prior = index.get(&abs).map(|prev| prev.hash.clone());
            let score = plan
                .model
                .as_ref()
                .map(|m| m.score(&abs.display().to_string()))
                .unwrap_or(0.5);
            Candidate {
                path,
                size,
                changed,
                value: plan::value(score, size),
                score,
                prior,
            }
        })
        .collect();

    // Changed files first: only they can produce new findings, and the stat
    // index knows which they are. Then by model value, then by path so ties
    // don't depend on directory order.
    candidates.sort_by(|a, b| {
        b.changed
            .cmp(&a.changed)
            .then_with(|| {
                b.value
                    .partial_cmp(&a.value)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| a.path.cmp(&b.path))
    });

    let total = candidates.len() as u64;
    if let Some(ev) = &events {
        let _ = ev.send(ScanEvent::Total(total));
    }

    // A file-count budget can be applied up front; time and byte budgets can
    // only be enforced as the scan runs.
    let limit = match plan.budget {
        // Confidence needs the ranked scores: take candidates until they
        // cover the requested share of expected findings.
        Some(plan::Budget::Confidence(c)) => {
            let scores: Vec<f64> = candidates.iter().map(|c| c.score).collect();
            plan::confidence_limit(&scores, c)
        }
        other => other
            .and_then(|b| b.file_limit(total))
            .map(|n| n.min(total) as usize)
            .unwrap_or(candidates.len()),
    };

    // Phase 2: scan in order until the budget is spent.
    let (tx, rx) = mpsc::channel::<WalkOutcome>();
    let cursor = std::sync::atomic::AtomicUsize::new(0);
    let bytes_read = std::sync::atomic::AtomicU64::new(0);
    let stop = std::sync::atomic::AtomicBool::new(false);
    let reached: Vec<std::sync::atomic::AtomicBool> = candidates
        .iter()
        .map(|_| std::sync::atomic::AtomicBool::new(false))
        .collect();
    let started = std::time::Instant::now();
    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);

    std::thread::scope(|scope| {
        for _ in 0..workers {
            let tx = tx.clone();
            let host = host.clone();
            let index = index.clone();
            let events = events.clone();
            let candidates = &candidates;
            let cursor = &cursor;
            let bytes_read = &bytes_read;
            let stop = &stop;
            let reached = &reached;
            let budget = plan.budget;
            scope.spawn(move || {
                use std::sync::atomic::Ordering::Relaxed;
                loop {
                    if stop.load(Relaxed) {
                        break;
                    }
                    let i = cursor.fetch_add(1, Relaxed);
                    if i >= limit {
                        break;
                    }
                    let cand = &candidates[i];

                    // Time/byte budgets, checked before starting each file so
                    // the budget caps what is started.
                    match budget {
                        Some(plan::Budget::Time(limit)) if started.elapsed() >= limit => {
                            stop.store(true, Relaxed);
                            break;
                        }
                        Some(plan::Budget::Bytes(cap))
                            if bytes_read.fetch_add(cand.size, Relaxed) + cand.size > cap =>
                        {
                            stop.store(true, Relaxed);
                            break;
                        }
                        _ => {}
                    }

                    reached[i].store(true, Relaxed);
                    let outcome = match process_file(&cand.path, &host, pipeline, &index) {
                        Ok(outcome) => outcome,
                        Err(_) => WalkOutcome::Error,
                    };
                    if let Some(ev) = &events {
                        if let WalkOutcome::Scanned(results) = &outcome {
                            for res in results {
                                for m in &res.matches {
                                    let _ = ev.send(ScanEvent::Match(Box::new(m.clone())));
                                }
                            }
                        }
                        if !matches!(outcome, WalkOutcome::Error) {
                            let _ = ev.send(ScanEvent::FileDone);
                        }
                    }
                    let _ = tx.send(outcome);
                }
            });
        }
        drop(tx);
    });

    let mut summary = Summary {
        candidates: total,
        ruleset_changed,
        errors: walk_errors,
        ..Summary::default()
    };
    let mut hashes = Vec::new();
    let mut attempted = 0u64;
    while let Ok(res) = rx.recv() {
        attempted += 1;
        persist_outcome(&persist, res, &mut summary, &mut hashes).await?;
    }
    flush(&persist, &mut summary).await?;
    summary.skipped = total.saturating_sub(attempted);
    // Files the budget didn't reach keep what the last scan found in them.
    for (cand, reached) in candidates.iter().zip(&reached) {
        if let (false, Some(prev)) = (
            reached.load(std::sync::atomic::Ordering::Relaxed),
            &cand.prior,
        ) {
            hashes.extend(index.closure(prev));
        }
    }

    drop_vanished(store, root, &host).await?;
    let run = plan.run_name(started_at);
    summary.run = Some(run.clone());
    store
        .commit_scan(
            &ScanRecord {
                name: run,
                // Absolute, so suppression files can be bounded by it later.
                root: std::fs::canonicalize(root)
                    .unwrap_or_else(|_| root.to_path_buf())
                    .display()
                    .to_string(),
                host,
                started_at,
                files: summary.files,
                matches: summary.matches,
                ruleset: plan.ruleset.clone(),
            },
            &hashes,
        )
        .await?;
    Ok(summary)
}

/// Whether a file differs from what the last scan recorded (size+mtime, as in
/// the streaming walk). `abs` must be canonical, since the store keys its
/// index that way. A file the store has never seen counts as changed.
fn is_changed(abs: &Path, md: Option<&std::fs::Metadata>, index: &ScanIndex) -> bool {
    let Some(md) = md else {
        return true;
    };
    !index.get(abs).is_some_and(|prev| prev.still_matches(md))
}

/// Write one walk outcome into the store, accumulating counters. Shared by the
/// streaming and ranked walks so both persist identically.
/// Where and how a scan writes its results: the store, whether snippets
/// were redacted, and the ruleset fingerprint the files were checked with.
struct Persist<'a> {
    store: &'a Store,
    redacted: bool,
    ruleset: &'a str,
    /// Files waiting to be written in the next batch.
    pending: std::sync::Mutex<Vec<Pending>>,
}

/// How many files go into one store transaction.
const WRITE_BATCH: usize = 256;

/// One file's records, owned, waiting for [`flush`].
struct Pending {
    meta: FileMeta,
    matches: Vec<exfil_core::Match>,
    ast: Option<(String, serde_json::Value)>,
    indicators: Option<serde_json::Value>,
    packages: Option<serde_json::Value>,
    contained_in: Option<String>,
}

/// Write every pending file in one transaction.
async fn flush(p: &Persist<'_>, summary: &mut Summary) -> Result<()> {
    let batch = std::mem::take(&mut *p.pending.lock().expect("pending writes"));
    if batch.is_empty() {
        return Ok(());
    }
    let started = std::time::Instant::now();
    let writes: Vec<exfil_store::FileWrite> = batch
        .iter()
        .map(|w| exfil_store::FileWrite {
            meta: &w.meta,
            matches: &w.matches,
            ast: w.ast.as_ref().map(|(l, s)| (l.as_str(), s.clone())),
            indicators: w.indicators.clone(),
            packages: w.packages.clone(),
            contained_in: w.contained_in.as_deref(),
            redacted: p.redacted,
            ruleset: p.ruleset,
        })
        .collect();
    let r = p.store.write_files(&writes).await;
    summary.store_time += started.elapsed();
    r
}

async fn persist_outcome(
    p: &Persist<'_>,
    outcome: WalkOutcome,
    summary: &mut Summary,
    hashes: &mut Vec<String>,
) -> Result<()> {
    match outcome {
        WalkOutcome::Scanned(results) => {
            for fr in results {
                persist_file_result(p, fr, summary, hashes).await?;
            }
        }
        // One unchanged path can stand for several records (an archive and
        // its entries). Count them all so rescans match the first scan.
        WalkOutcome::Unchanged { hashes: unchanged } => {
            summary.files += unchanged.len() as u64;
            summary.unchanged += unchanged.len() as u64;
            hashes.extend(unchanged);
        }
        WalkOutcome::Error => summary.errors += 1,
    }
    Ok(())
}

/// Write one file's records into the store and count it into `summary`.
///
/// The only place a [`FileResult`] becomes rows, shared by the local and
/// remote scans so both persist the same way.
async fn persist_file_result(
    p: &Persist<'_>,
    fr: FileResult,
    summary: &mut Summary,
    hashes: &mut Vec<String>,
) -> Result<()> {
    let store = p.store;
    summary.files += 1;
    summary.matches += fr.matches.len() as u64;
    match fr.examined {
        Examined::Yes => {}
        Examined::Oversize => summary.unexamined.oversize += 1,
        Examined::Failed => summary.unexamined.failed += 1,
        Examined::Partial => summary.unexamined.partial += 1,
    }
    // Replace, don't append: stale findings for this content are removed
    // before the new ones go in.
    let ast = fr.ast.as_ref().filter(|a| !a.symbols.is_empty()).map(|a| {
        (
            a.lang.clone(),
            serde_json::to_value(&a.symbols).unwrap_or_default(),
        )
    });
    let indicators = fr
        .indicators
        .as_ref()
        .filter(|i| !i.is_empty())
        .map(|i| serde_json::to_value(i).unwrap_or_default());
    let packages = fr
        .packages
        .as_ref()
        .filter(|p| !p.is_empty())
        .map(|p| serde_json::to_value(p).unwrap_or_default());
    // A file not fully examined is stored without its mtime, so the next
    // scan examines it again instead of treating it as unchanged.
    let mut meta = fr.meta.clone();
    if !matches!(fr.examined, Examined::Yes) {
        meta.mtime = String::new();
    }
    // The path held other content last time: that record, what was expanded
    // out of it and their findings describe a file that no longer exists.
    // Write what's pending first, so the drop sees the store as it would be.
    if fr.replaces_path {
        flush(p, summary).await?;
        let stale = store
            .files_at(&fr.meta.abs, &fr.meta.host, &fr.meta.hash)
            .await?;
        store.drop_files(&stale).await?;
    }
    let full = {
        let mut pending = p.pending.lock().expect("pending writes");
        pending.push(Pending {
            meta,
            matches: fr.matches,
            ast,
            indicators,
            packages,
            contained_in: fr.contained_in,
        });
        pending.len() >= WRITE_BATCH
    };
    if full {
        flush(p, summary).await?;
    }
    hashes.push(fr.meta.hash);
    Ok(())
}

/// A remote filesystem the engine can scan: list files under a root and read
/// their bytes. Implemented over SSH/SFTP (see `exfil-remote`) or in memory
/// for tests.
#[async_trait::async_trait]
pub trait RemoteFs: Send + Sync {
    /// The host these files live on (stored on every file record).
    fn host(&self) -> &str;

    /// List the regular files under `root` (recursively), as remote paths.
    async fn list(&self, root: &str) -> Result<Vec<String>>;

    /// Read one remote file's bytes.
    async fn read(&self, path: &str) -> Result<Vec<u8>>;

    /// Provenance appended to every finding's snippet for `path` (and for
    /// files expanded out of it), as `<snippet> — <note>`.
    fn annotate(&self, _path: &str) -> Option<String> {
        None
    }

    /// Whether dependency-vulnerability rules apply to `path`. False for
    /// files only in an image's earlier layers: their packages aren't the
    /// image's, but every other scanner still runs (a secret there still
    /// leaks).
    fn dependency_checks(&self, _path: &str) -> bool {
        true
    }

    /// The path prefix [`list`](Self::list) listed everything under, so a
    /// file there that an earlier scan stored and this one didn't list is
    /// gone. None by default: a crawl or a capped listing sees only part of
    /// its source, and an image or a process shares its host with others, so
    /// their earlier findings mustn't be dropped.
    fn listed_under(&self) -> Option<String> {
        None
    }

    /// Findings the source itself has for `path`, appended after the
    /// pipeline's (e.g. an image's OS package matches, which need the
    /// image's distribution).
    fn extra_matches(&self, _path: &str, _content: &[u8]) -> Vec<Match> {
        Vec::new()
    }
}

/// The rules dependency-vulnerability matching produces; dropped for files a
/// [`RemoteFs`] says are not subject to dependency checks.
const DEPENDENCY_RULES: [&str; 5] = [
    exfil_scan::vuln::scanner::RULE_VULNERABLE,
    exfil_scan::vuln::scanner::RULE_MALWARE,
    exfil_scan::vuln::scanner::RULE_DATA_MISSING,
    exfil_scan::vuln::scanner::RULE_INCOMPLETE,
    exfil_scan::vuln::scanner::RULE_OS_UNCHECKED,
];

/// The record id for `content_hash` at `path`: `blake3(path \0 hash)`.
///
/// Every occurrence of a file is its own record: keyed by content alone,
/// identical bytes at two places would share one record and overwrite each
/// other's path and findings.
fn record_id(content_hash: &str, path: &str) -> String {
    let mut h = blake3::Hasher::new();
    h.update(path.as_bytes());
    h.update(b"\0");
    h.update(content_hash.as_bytes());
    h.finalize().to_hex().to_string()
}

/// Scan a remote host's files with `pipeline`, persisting file and finding
/// records (tagged with the remote host) into `store`. Archives expand and all
/// scanners run exactly as for a local scan; there is no incremental fast-path
/// (every remote file is read). Files that fail to read are counted, not fatal.
pub async fn scan_remote(
    fs: &dyn RemoteFs,
    root: &str,
    pipeline: &Pipeline,
    store: &Store,
    events: Option<mpsc::Sender<ScanEvent>>,
) -> Result<Summary> {
    let redacted = pipeline.policy() == exfil_core::SnippetPolicy::Redact;
    let persist = Persist {
        store,
        redacted,
        ruleset: "",
        pending: Default::default(),
    };
    let host = fs.host().to_string();
    let started_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);

    let paths = fs.list(root).await.context("list remote files")?;
    let listed: std::collections::HashSet<String> =
        paths.iter().map(|p| format!("{host}:{p}")).collect();
    if let Some(ev) = &events {
        let _ = ev.send(ScanEvent::Total(paths.len() as u64));
    }

    let mut summary = Summary::default();
    let mut hashes = Vec::new();
    for path in paths {
        let content = match fs.read(&path).await {
            Ok(c) => c,
            Err(_) => {
                summary.errors += 1;
                continue;
            }
        };
        let hash = record_id(&blake3::hash(&content).to_hex(), &path);
        let extra = fs.extra_matches(&path, &content);
        let meta = FileMeta {
            path: path.clone(),
            abs: format!("{host}:{path}"),
            host: host.clone(),
            mode: 0,
            uid: 0,
            gid: 0,
            user: String::new(),
            group: String::new(),
            size: content.len() as u64,
            mtime: String::new(),
            hash: hash.clone(),
        };

        let mut results = Vec::new();
        // Same MAX_SCAN_BYTES rule as the local walk. Here it can only apply
        // after the read (`RemoteFs` returns a whole `Vec<u8>`, no stat), so it
        // bounds scanning work, not the allocation. This loop is sequential,
        // so peak memory is one file.
        let oversize = content.len() as u64 > MAX_SCAN_BYTES;
        let processed = if oversize {
            Processed::default()
        } else {
            run_pipeline(Path::new(&path), content, pipeline)
        };
        let mut matches = processed.matches;
        matches.extend(extra);
        results.push(FileResult {
            meta,
            examined: examined_state(oversize, processed.failed, processed.incomplete),
            matches,
            ast: processed.ast,
            indicators: processed.indicators,
            packages: processed.packages,
            contained_in: None,
            // `host:path` names one place, so new content there replaces
            // what an earlier scan stored.
            replaces_path: true,
        });
        let _ = expand_all(&hash, processed.expanded, &host, pipeline, &mut results);

        let dependency_checks = fs.dependency_checks(&path);
        let note = fs.annotate(&path);
        for fr in &mut results {
            if !dependency_checks {
                fr.matches
                    .retain(|m| !DEPENDENCY_RULES.contains(&m.rule.as_str()));
            }
            if let Some(note) = &note {
                for m in &mut fr.matches {
                    m.snippet =
                        exfil_core::Snippet::describe(format!("{} — {note}", m.snippet.as_str()));
                }
            }
        }

        for fr in results {
            if let Some(ev) = &events {
                for m in &fr.matches {
                    let _ = ev.send(ScanEvent::Match(Box::new(m.clone())));
                }
            }
            persist_file_result(&persist, fr, &mut summary, &mut hashes).await?;
        }
        if let Some(ev) = &events {
            let _ = ev.send(ScanEvent::FileDone);
        }
    }
    flush(&persist, &mut summary).await?;
    // What an earlier scan of this source stored and this one didn't list is
    // gone from it, when the listing is known to be whole.
    if let Some(under) = fs.listed_under() {
        let under = format!("{host}:{under}");
        let mut stale = Vec::new();
        for abs in store.top_level_paths(&host).await? {
            if abs.starts_with(&under) && !listed.contains(&abs) {
                stale.extend(store.files_at(&abs, &host, "").await?);
            }
        }
        store.drop_files(&stale).await?;
    }

    let run = plan::generated_run_name(started_at);
    summary.run = Some(run.clone());
    store
        .commit_scan(
            &ScanRecord {
                name: run,
                root: format!("{host}:{root}"),
                host,
                started_at,
                files: summary.files,
                matches: summary.matches,
                // Remote scans have no stat fast-path to invalidate, so they
                // record no fingerprint.
                ruleset: String::new(),
            },
            &hashes,
        )
        .await?;
    Ok(summary)
}

/// Hash a file in [`HASH_CHUNK`] pieces so memory stays bounded. Used for
/// files over `MAX_SCAN_BYTES`.
fn hash_file_streaming(path: &Path) -> Result<String> {
    use std::io::Read;

    let mut file = std::fs::File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; HASH_CHUNK];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().to_hex().to_string())
}

/// Process one regular file: stat it, then either take the fast path (size
/// and mtime match the stored record, so reuse it unread) or read, hash and
/// scan.
fn process_file(
    path: &Path,
    host: &str,
    pipeline: &Pipeline,
    index: &ScanIndex,
) -> Result<WalkOutcome> {
    let md = std::fs::metadata(path).with_context(|| format!("stat {}", path.display()))?;
    let mtime = exfil_core::mtime_stamp(&md).unwrap_or_default();
    let abs: PathBuf = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());

    // Stat fast-path: an unchanged file keeps its stored records and findings,
    // and so does everything the last scan expanded out of it.
    if let Some(prev) = index.get(&abs) {
        if prev.still_matches(&md) {
            return Ok(WalkOutcome::Unchanged {
                hashes: index.closure(&prev.hash),
            });
        }
    }

    // Parallel walk + whole-file reads: without a cap, a VM image or DB dump
    // could take the process down. Past the cap the file is still hashed
    // (streamed) and recorded; only its content goes unscanned.
    let oversize = md.len() > MAX_SCAN_BYTES;
    let content = if oversize {
        Vec::new()
    } else {
        std::fs::read(path).with_context(|| format!("read {}", path.display()))?
    };
    let content_hash = if oversize {
        hash_file_streaming(path).with_context(|| format!("hash {}", path.display()))?
    } else {
        blake3::hash(&content).to_hex().to_string()
    };
    // Keyed by path as well as content: the same bytes at two paths are two
    // files, each with its own findings and stat entry.
    let abs_str = abs.display().to_string();
    let hash = record_id(&content_hash, &abs_str);
    let own = ownership(&md);

    let meta = FileMeta {
        path: path.display().to_string(),
        abs: abs_str,
        host: host.to_string(),
        mode: own.mode,
        uid: own.uid,
        gid: own.gid,
        user: own.user,
        group: own.group,
        size: md.len(),
        mtime,
        hash: hash.clone(),
    };

    // The container file plus everything expanded out of it (recursively).
    let mut results = Vec::new();
    let processed = if oversize {
        Processed::default()
    } else {
        run_pipeline(path, content, pipeline)
    };
    results.push(FileResult {
        meta,
        examined: examined_state(oversize, processed.failed, processed.incomplete),
        matches: processed.matches,
        ast: processed.ast,
        indicators: processed.indicators,
        packages: processed.packages,
        contained_in: None,
        replaces_path: true,
    });
    let cut = expand_all(&hash, processed.expanded, host, pipeline, &mut results);
    // If an entry wasn't fully examined, drop the container's mtime too, or
    // the next scan would skip the archive and never revisit that entry.
    if cut || results.iter().skip(1).any(|r| r.examined != Examined::Yes) {
        if let Some(container) = results.first_mut() {
            container.meta.mtime.clear();
        }
    }

    Ok(WalkOutcome::Scanned(results))
}

/// Classify one file's treatment from the ways content goes unsearched.
fn examined_state(oversize: bool, failed: bool, partial: bool) -> Examined {
    if oversize {
        Examined::Oversize
    } else if failed {
        Examined::Failed
    } else if partial {
        Examined::Partial
    } else {
        Examined::Yes
    }
}

/// What running the pipeline over one file's bytes yielded.
#[derive(Default)]
struct Processed {
    /// Whether a task errored, so a failed scan isn't mistaken for a clean
    /// file.
    failed: bool,
    /// Whether a container task left part of this file unexpanded.
    incomplete: bool,
    matches: Vec<Match>,
    expanded: Vec<exfil_core::VirtualFile>,
    ast: Option<exfil_task::Ast>,
    indicators: Option<exfil_task::Indicators>,
    packages: Option<exfil_core::Inventory>,
}

/// Run the pipeline over one file's bytes. Binary content (archives,
/// databases, executables) runs only the binary-safe tasks: the expanders
/// plus binary-signature scanners (YARA, ClamAV). Regex scanners would only
/// match compression noise. Text content runs everything.
///
/// Binary-ness is decided by content, not filename: expanders match on
/// extension, so a text file named `notes.db` expands to nothing and is then
/// scanned as text.
fn run_pipeline(path: &Path, content: Vec<u8>, pipeline: &Pipeline) -> Processed {
    run_pipeline_with(path, content, pipeline, true)
}

/// [`run_pipeline`], with container expansion off when `expand` is false.
fn run_pipeline_with(
    path: &Path,
    content: Vec<u8>,
    pipeline: &Pipeline,
    expand: bool,
) -> Processed {
    // Binary files get a record either way; only binary-safe tasks run on the
    // content.
    let head = &content[..content.len().min(BINARY_SNIFF_LEN)];
    let opts = exfil_task::RunOpts {
        binary_only: head.contains(&0),
        no_expand: !expand,
    };
    let result = pipeline.run_with(path, content, opts);
    match result {
        // A task that failed is reported, but what the others found is kept.
        Ok(out) => Processed {
            failed: !out.errors.is_empty(),
            incomplete: out.incomplete,
            matches: out.matches,
            expanded: out.expanded,
            ast: out.ast,
            indicators: out.indicators,
            packages: out.packages,
        },
        Err(_) => Processed {
            failed: true,
            ..Processed::default()
        },
    }
}

/// Expand what one file yielded into `results`, after its own result, within
/// [`MAX_EXPANDED_BYTES`]. When that runs out the file is marked partly read
/// and this returns true.
fn expand_all(
    hash: &str,
    expanded: Vec<exfil_core::VirtualFile>,
    host: &str,
    pipeline: &Pipeline,
    results: &mut Vec<FileResult>,
) -> bool {
    let mut budget = ExpandBudget {
        left: MAX_EXPANDED_BYTES,
        cut: false,
    };
    expand_into(hash, expanded, host, pipeline, 1, &mut budget, results);
    if budget.cut {
        if let Some(container) = results.first_mut() {
            if container.examined == Examined::Yes {
                container.examined = Examined::Partial;
            }
        }
    }
    budget.cut
}

/// What's left of [`MAX_EXPANDED_BYTES`] for one file, and whether it ran out.
struct ExpandBudget {
    left: u64,
    cut: bool,
}

/// Turn expanded virtual files into [`FileResult`]s, recursing into nested
/// archives up to [`MAX_EXPAND_DEPTH`]. Each result links to its container.
fn expand_into(
    container_hash: &str,
    expanded: Vec<exfil_core::VirtualFile>,
    host: &str,
    pipeline: &Pipeline,
    depth: u32,
    budget: &mut ExpandBudget,
    out: &mut Vec<FileResult>,
) {
    for vf in expanded {
        let Some(left) = budget.left.checked_sub(vf.content.len() as u64) else {
            budget.cut = true;
            return;
        };
        budget.left = left;
        let hash = record_id(&blake3::hash(&vf.content).to_hex(), &vf.path);
        let size = vf.content.len() as u64;
        let vpath = PathBuf::from(&vf.path);
        // At the depth cap a container isn't expanded at all, and the
        // pipeline marks it incomplete, so what it holds isn't dropped
        // unnoticed.
        let too_deep = depth >= MAX_EXPAND_DEPTH;
        let processed = run_pipeline_with(&vpath, vf.content, pipeline, !too_deep);
        out.push(FileResult {
            examined: examined_state(false, processed.failed, processed.incomplete),
            meta: FileMeta {
                path: vf.path.clone(),
                abs: vf.path,
                host: host.to_string(),
                mode: 0,
                uid: 0,
                gid: 0,
                user: String::new(),
                group: String::new(),
                size,
                mtime: String::new(),
                hash: hash.clone(),
            },
            matches: processed.matches,
            ast: processed.ast,
            indicators: processed.indicators,
            packages: processed.packages,
            contained_in: Some(container_hash.to_string()),
            replaces_path: false,
        });
        if !too_deep {
            expand_into(
                &hash,
                processed.expanded,
                host,
                pipeline,
                depth + 1,
                budget,
                out,
            );
            if budget.cut {
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use exfil_scan::default_pipeline;

    /// A tree of `n` files, half of them carrying a secret, plus a store dir.
    fn ranked_tree(name: &str, n: usize) -> (std::path::PathBuf, std::path::PathBuf) {
        let base = std::env::temp_dir().join(format!("exfil-ranked-{}-{name}", std::process::id()));
        let tree = base.join("tree");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(tree.join("secrets")).unwrap();
        std::fs::create_dir_all(tree.join("docs")).unwrap();
        for i in 0..n {
            std::fs::write(
                tree.join("secrets").join(format!("k{i}.env")),
                format!("AWS_KEY=AKIA0123456789ABCDE{}\n", i % 10),
            )
            .unwrap();
            std::fs::write(
                tree.join("docs").join(format!("d{i}.md")),
                format!("just some prose, document {i}\n"),
            )
            .unwrap();
        }
        (base.join("store"), tree)
    }

    /// A task that always fails, for exercising the failure paths.
    struct Failing;
    impl exfil_task::FileTask for Failing {
        fn name(&self) -> &str {
            "failing"
        }
        fn needs(&self) -> exfil_task::ArtifactKind {
            exfil_task::ArtifactKind::Bytes
        }
        fn provides(&self) -> exfil_task::ArtifactKind {
            exfil_task::ArtifactKind::Matches
        }
        fn run(&self, _p: &Path, _i: &exfil_task::Artifact) -> Result<exfil_task::Artifact> {
            anyhow::bail!("boom")
        }
    }

    /// A file a task failed on keeps the other tasks' findings, is reported as
    /// unexamined, and is examined again by the next scan rather than skipped
    /// as unchanged.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_failed_file_keeps_its_findings_and_is_retried() {
        let (store_dir, tree) = ranked_tree("failed", 1);
        let pipeline = Pipeline::new(vec![
            Box::new(exfil_scan::ScanTask(
                exfil_scan::RegexScanner::new(exfil_scan::builtin_rules()).unwrap(),
            )),
            Box::new(Failing),
        ])
        .unwrap();
        let store = Store::open_findings(&store_dir).await.unwrap();
        let plan = ScanPlan {
            ruleset: "r".into(),
            ..Default::default()
        };
        for pass in 0..2 {
            let s = scan_with_plan(&tree, &pipeline, &store, Some(&store_dir), None, &plan)
                .await
                .unwrap();
            assert_eq!(s.unchanged, 0, "pass {pass}: failed files are re-examined");
            assert_eq!(s.unexamined.failed, 2, "pass {pass}");
            assert!(!s.is_complete(), "pass {pass}");
            assert!(s.matches >= 1, "pass {pass}: the secret is still found");
        }
        assert!(!store.search_stored("").await.unwrap().is_empty());
    }

    /// A ruleset change is per file, not per store: scanning tree B with new
    /// rules must not make tree A's unchanged files look already checked.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_new_ruleset_reaches_every_tree_not_just_the_next_one() {
        let base =
            std::env::temp_dir().join(format!("exfil-engine-ruleset2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        for t in ["a", "b"] {
            std::fs::create_dir_all(base.join(t)).unwrap();
            std::fs::write(base.join(t).join("x.txt"), format!("tree {t}\n")).unwrap();
        }
        let pipeline = default_pipeline().unwrap();
        let store = Store::open_findings(&base.join("store")).await.unwrap();
        let plan = |r: &str| ScanPlan {
            ruleset: r.into(),
            ..Default::default()
        };
        scan_with_plan(&base.join("a"), &pipeline, &store, None, None, &plan("r1"))
            .await
            .unwrap();
        scan_with_plan(&base.join("b"), &pipeline, &store, None, None, &plan("r2"))
            .await
            .unwrap();
        let again = scan_with_plan(&base.join("a"), &pipeline, &store, None, None, &plan("r2"))
            .await
            .unwrap();
        assert_eq!(again.unchanged, 0, "tree a has not seen r2 yet");
        let third = scan_with_plan(&base.join("a"), &pipeline, &store, None, None, &plan("r2"))
            .await
            .unwrap();
        assert_eq!(third.unchanged, 1, "now it has");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// An archive whose inner entry a task failed on is read again next
    /// scan: unchanged on disk, but not yet fully examined.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_archive_with_a_failed_entry_is_retried() {
        use std::io::Write;
        let base =
            std::env::temp_dir().join(format!("exfil-engine-zipfail-{}", std::process::id()));
        let tree = base.join("tree");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&tree).unwrap();
        let mut zip_bytes = Vec::new();
        {
            let mut w = zip::ZipWriter::new(std::io::Cursor::new(&mut zip_bytes));
            let opts: zip::write::FileOptions<()> = zip::write::FileOptions::default();
            w.start_file("notes.txt", opts).unwrap();
            w.write_all(b"plain text\n").unwrap();
            w.finish().unwrap();
        }
        std::fs::write(tree.join("a.zip"), &zip_bytes).unwrap();
        let pipeline = Pipeline::new(vec![
            Box::new(exfil_scan::ArchiveExpander::default()),
            Box::new(Failing),
        ])
        .unwrap();
        let store = Store::open_findings(&base.join("store")).await.unwrap();
        let plan = ScanPlan {
            ruleset: "r".into(),
            ..Default::default()
        };
        for pass in 0..2 {
            let s = scan_with_plan(&tree, &pipeline, &store, None, None, &plan)
                .await
                .unwrap();
            assert_eq!(s.unchanged, 0, "pass {pass}: the archive is re-read");
            assert_eq!(
                s.unexamined.failed, 1,
                "pass {pass}: the inner entry failed"
            );
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Past the byte budget nothing more is scanned, and the walk says so.
    #[test]
    fn expansion_stops_when_the_byte_budget_runs_out() {
        let pipeline =
            Pipeline::new(vec![Box::new(exfil_scan::ArchiveExpander::default())]).unwrap();
        let files = (0..3)
            .map(|i| exfil_core::VirtualFile {
                path: format!("a.zip!f{i}"),
                content: b"123456".to_vec(),
            })
            .collect();
        let mut budget = ExpandBudget {
            left: 13,
            cut: false,
        };
        let mut out = Vec::new();
        expand_into("c", files, "h", &pipeline, 1, &mut budget, &mut out);
        assert_eq!(out.len(), 2);
        assert!(budget.cut);
    }

    /// A zip holding `inner` under `name`.
    fn zip_of(name: &str, inner: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut bytes = Vec::new();
        let mut w = zip::ZipWriter::new(std::io::Cursor::new(&mut bytes));
        let opts: zip::write::FileOptions<()> = zip::write::FileOptions::default();
        w.start_file(name, opts).unwrap();
        w.write_all(inner).unwrap();
        w.finish().unwrap();
        bytes
    }

    /// Archives nested past the depth cap are reported as partly read and
    /// read again next scan, never dropped silently.
    #[tokio::test(flavor = "multi_thread")]
    async fn archives_nested_past_the_depth_cap_are_reported() {
        let base = std::env::temp_dir().join(format!("exfil-engine-deep-{}", std::process::id()));
        let tree = base.join("tree");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&tree).unwrap();
        let pipeline =
            Pipeline::new(vec![Box::new(exfil_scan::ArchiveExpander::default())]).unwrap();
        let store = Store::open_findings(&base.join("store")).await.unwrap();
        let plan = ScanPlan {
            ruleset: "r".into(),
            ..Default::default()
        };

        // At the cap: everything is read.
        let mut bytes = zip_of("notes.txt", b"plain text\n");
        for _ in 1..MAX_EXPAND_DEPTH {
            bytes = zip_of("inner.zip", &bytes);
        }
        std::fs::write(tree.join("ok.zip"), &bytes).unwrap();
        let s = scan_with_plan(&tree, &pipeline, &store, None, None, &plan)
            .await
            .unwrap();
        assert_eq!(s.unexamined.partial, 0);
        assert!(s.is_complete());

        // One level more: the innermost zip is not opened, and that shows. On
        // the second pass too, so deep.zip was read again, not skipped.
        std::fs::write(tree.join("deep.zip"), zip_of("inner.zip", &bytes)).unwrap();
        for pass in 0..2 {
            let s = scan_with_plan(&tree, &pipeline, &store, None, None, &plan)
                .await
                .unwrap();
            assert_eq!(s.unexamined.partial, 1, "pass {pass}");
            assert!(!s.is_complete(), "pass {pass}");
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn summary_names_its_run() {
        let (store_dir, tree) = ranked_tree("run-name", 1);
        let pipeline = default_pipeline().unwrap();
        let store = Store::open_findings(&store_dir).await.unwrap();
        let plan = ScanPlan {
            name: "r1".into(),
            ..Default::default()
        };
        let summary = scan_with_plan(&tree, &pipeline, &store, Some(&store_dir), None, &plan)
            .await
            .unwrap();
        assert_eq!(summary.run.as_deref(), Some("r1"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn findings_record_the_pipelines_snippet_policy() {
        use exfil_core::SnippetPolicy;
        for (policy, redacted) in [
            (SnippetPolicy::Redact, true),
            (SnippetPolicy::ShowSecrets, false),
        ] {
            let (store_dir, tree) = ranked_tree(&format!("policy-{redacted}"), 1);
            let pipeline = default_pipeline().unwrap().with_policy(policy);
            let store = Store::open_findings(&store_dir).await.unwrap();
            scan_with_plan(
                &tree,
                &pipeline,
                &store,
                Some(&store_dir),
                None,
                &ScanPlan::default(),
            )
            .await
            .unwrap();
            let rows = store.search_stored("").await.unwrap();
            assert!(!rows.is_empty());
            assert!(rows.iter().all(|r| r.redacted == redacted), "{policy:?}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_changed_ruleset_bypasses_the_stat_fast_path() {
        let (store_dir, tree) = ranked_tree("ruleset", 4);
        let pipeline = default_pipeline().unwrap();
        let store = Store::open_findings(&store_dir).await.unwrap();

        let plan_a = ScanPlan {
            ruleset: "ruleset-aaaa".into(),
            ..Default::default()
        };
        let first = scan_with_plan(&tree, &pipeline, &store, Some(&store_dir), None, &plan_a)
            .await
            .unwrap();
        assert_eq!(first.unchanged, 0, "nothing is unchanged on a first scan");
        assert!(!first.ruleset_changed);

        // Same rules, nothing touched: the fast-path does its job.
        let second = scan_with_plan(&tree, &pipeline, &store, Some(&store_dir), None, &plan_a)
            .await
            .unwrap();
        assert_eq!(second.unchanged, second.files, "all files unchanged");
        assert!(!second.ruleset_changed);

        // New ruleset, nothing touched: every file must be re-examined.
        let plan_b = ScanPlan {
            ruleset: "ruleset-bbbb".into(),
            ..Default::default()
        };
        let third = scan_with_plan(&tree, &pipeline, &store, Some(&store_dir), None, &plan_b)
            .await
            .unwrap();
        assert!(third.ruleset_changed, "the ruleset moved");
        assert_eq!(
            third.unchanged, 0,
            "new rules have never seen these files, so none may be skipped"
        );

        // And once re-scanned under the new rules, the fast-path returns.
        let fourth = scan_with_plan(&tree, &pipeline, &store, Some(&store_dir), None, &plan_b)
            .await
            .unwrap();
        assert!(!fourth.ruleset_changed);
        assert_eq!(fourth.unchanged, fourth.files);

        let _ = std::fs::remove_dir_all(store_dir.parent().unwrap());
    }

    /// An empty fingerprint means "unknown" and must never count as a
    /// mismatch, or every scan would invalidate everything.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_unknown_fingerprint_never_invalidates() {
        let (store_dir, tree) = ranked_tree("nofp", 3);
        let pipeline = default_pipeline().unwrap();
        let store = Store::open_findings(&store_dir).await.unwrap();

        let known = ScanPlan {
            ruleset: "ruleset-aaaa".into(),
            ..Default::default()
        };
        scan_with_plan(&tree, &pipeline, &store, Some(&store_dir), None, &known)
            .await
            .unwrap();

        let unknown = ScanPlan::default();
        let out = scan_with_plan(&tree, &pipeline, &store, Some(&store_dir), None, &unknown)
            .await
            .unwrap();
        assert!(!out.ruleset_changed);
        assert_eq!(out.unchanged, out.files, "fast-path still applies");

        let _ = std::fs::remove_dir_all(store_dir.parent().unwrap());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn budget_stops_early_and_reports_partial_coverage() {
        let (store_dir, tree) = ranked_tree("budget", 10);
        let pipeline = default_pipeline().unwrap();
        let store = Store::open_findings(&store_dir).await.unwrap();

        let plan = ScanPlan {
            model: None,
            budget: Some(Budget::Fraction(0.5)),
            ..Default::default()
        };
        let summary = scan_with_plan(&tree, &pipeline, &store, Some(&store_dir), None, &plan)
            .await
            .unwrap();

        assert_eq!(summary.candidates, 20, "the walk found every file");
        assert_eq!(summary.files, 10, "but only half were examined");
        assert_eq!(summary.skipped, 10);
        assert!(summary.is_partial(), "a half scan must know it is partial");
        assert!((summary.coverage() - 0.5).abs() < 1e-9);

        let _ = std::fs::remove_dir_all(store_dir.parent().unwrap());
    }

    /// A budget limits what one run examines, not what the store remembers:
    /// files the budget never reached keep their last results through `gc`.
    #[tokio::test(flavor = "multi_thread")]
    async fn gc_after_a_budgeted_scan_keeps_unreached_files() {
        let (store_dir, tree) = ranked_tree("budget-gc", 10);
        let pipeline = default_pipeline().unwrap();
        let store = Store::open_findings(&store_dir).await.unwrap();

        let full = ScanPlan::default();
        scan_with_plan(&tree, &pipeline, &store, Some(&store_dir), None, &full)
            .await
            .unwrap();
        let (files_before, _) = store.counts().await.unwrap();
        let findings_before = store.search_findings("").await.unwrap().len();
        assert!(findings_before > 0);

        let half = ScanPlan {
            model: None,
            budget: Some(Budget::Fraction(0.5)),
            ..Default::default()
        };
        let summary = scan_with_plan(&tree, &pipeline, &store, Some(&store_dir), None, &half)
            .await
            .unwrap();
        assert_eq!(summary.skipped, 10);

        store.gc().await.unwrap();
        let (files_after, _) = store.counts().await.unwrap();
        assert_eq!(files_after, files_before, "unreached files survive gc");
        assert_eq!(
            store.search_findings("").await.unwrap().len(),
            findings_before
        );

        let _ = std::fs::remove_dir_all(store_dir.parent().unwrap());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_full_budget_is_not_a_partial_scan() {
        let (store_dir, tree) = ranked_tree("full", 5);
        let pipeline = default_pipeline().unwrap();
        let store = Store::open_findings(&store_dir).await.unwrap();

        let plan = ScanPlan {
            model: None,
            budget: Some(Budget::Fraction(1.0)),
            ..Default::default()
        };
        let summary = scan_with_plan(&tree, &pipeline, &store, Some(&store_dir), None, &plan)
            .await
            .unwrap();
        assert_eq!(summary.skipped, 0);
        assert!(!summary.is_partial());
        assert_eq!(summary.coverage(), 1.0);
        assert_eq!(summary.files, 10);

        let _ = std::fs::remove_dir_all(store_dir.parent().unwrap());
    }

    /// With a model that knows `secrets/` is risky, a half-budget scan should
    /// find well over half the findings.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_model_makes_a_partial_scan_find_more_than_its_share() {
        let (store_dir, tree) = ranked_tree("model", 12);
        let pipeline = default_pipeline().unwrap();
        let store = Store::open_findings(&store_dir).await.unwrap();

        // Train on labelled paths of the same shape as the tree.
        let mut samples = Vec::new();
        for i in 0..60 {
            samples.push((format!("/t/secrets/k{i}.env"), true));
            samples.push((format!("/t/docs/d{i}.md"), false));
        }
        let model = exfil_model::train(&samples, &exfil_model::TrainConfig::default());

        let plan = ScanPlan {
            model: Some(Box::new(model)),
            budget: Some(Budget::Fraction(0.5)),
            ..Default::default()
        };
        let summary = scan_with_plan(&tree, &pipeline, &store, Some(&store_dir), None, &plan)
            .await
            .unwrap();

        assert_eq!(summary.skipped, 12, "half of 24 files left unexamined");
        // A blind half-scan would average 6 of the 12 secrets.
        assert!(
            summary.matches >= 10,
            "ranked half-scan found only {} of 12 secrets",
            summary.matches
        );

        let _ = std::fs::remove_dir_all(store_dir.parent().unwrap());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn ranked_and_streaming_walks_agree_when_nothing_is_capped() {
        let (store_a, tree) = ranked_tree("agree", 6);
        let store_b = store_a.parent().unwrap().join("store-b");
        let pipeline = default_pipeline().unwrap();

        let a = Store::open_findings(&store_a).await.unwrap();
        let streamed = scan(&tree, &pipeline, &a, Some(&store_a), None)
            .await
            .unwrap();

        let b = Store::open_findings(&store_b).await.unwrap();
        let plan = ScanPlan {
            model: None,
            budget: Some(Budget::Fraction(1.0)),
            ..Default::default()
        };
        let ranked = scan_with_plan(&tree, &pipeline, &b, Some(&store_b), None, &plan)
            .await
            .unwrap();

        assert_eq!(streamed.files, ranked.files);
        assert_eq!(streamed.matches, ranked.matches);
        assert_eq!(streamed.errors, ranked.errors);

        let _ = std::fs::remove_dir_all(store_a.parent().unwrap());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn changed_files_outrank_unchanged_ones_on_a_rescan() {
        let (store_dir, tree) = ranked_tree("rescan", 8);
        let pipeline = default_pipeline().unwrap();
        let store = Store::open_findings(&store_dir).await.unwrap();

        // Full first scan, so everything is in the index.
        scan(&tree, &pipeline, &store, Some(&store_dir), None)
            .await
            .unwrap();

        // Touch one doc so it is the only changed file, then rescan with a
        // budget that only allows a couple of files.
        let touched = tree.join("docs/d0.md");
        std::fs::write(&touched, "prose plus AWS_KEY=AKIA0123456789ABCDEF\n").unwrap();

        let plan = ScanPlan {
            model: None,
            budget: Some(Budget::Files(2)),
            ..Default::default()
        };
        let summary = scan_with_plan(&tree, &pipeline, &store, Some(&store_dir), None, &plan)
            .await
            .unwrap();

        // The changed file must be one of the two examined: the stat index
        // outranks any model score.
        assert_eq!(
            summary.matches, 1,
            "the touched file's new secret was found"
        );
        assert_eq!(summary.skipped, 14);

        let _ = std::fs::remove_dir_all(store_dir.parent().unwrap());
    }

    /// The record key of the stored file whose path ends with `suffix`.
    async fn file_key(store: &Store, suffix: &str) -> String {
        let keys = store
            .sql_strings(
                "SELECT key FROM record WHERE tb = 'file' \
                 AND substr(json_extract(data, '$.path'), -length(?)) = ?",
                &[suffix, suffix],
            )
            .await
            .unwrap();
        assert_eq!(
            keys.len(),
            1,
            "one file record ends with {suffix}: {keys:?}"
        );
        keys.into_iter().next().unwrap()
    }

    /// A file whose secret was removed, and a file that was deleted, leave
    /// no findings behind (they'd fail later `--fail-on` gates).
    #[tokio::test(flavor = "multi_thread")]
    async fn fixed_and_deleted_files_drop_their_old_findings() {
        use std::io::Write;
        let base = std::env::temp_dir().join(format!("exfil-engine-stale-{}", std::process::id()));
        let tree = base.join("tree");
        let store_dir = base.join("store");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&tree).unwrap();
        std::fs::write(tree.join("fixed.env"), "AWS_KEY=AKIA0123456789ABCDEF\n").unwrap();
        std::fs::write(tree.join("gone.env"), "AWS_KEY=AKIA0123456789ABCDE1\n").unwrap();
        let mut zip_bytes = Vec::new();
        {
            let mut w = zip::ZipWriter::new(std::io::Cursor::new(&mut zip_bytes));
            let opts: zip::write::FileOptions<()> = zip::write::FileOptions::default();
            w.start_file("app/.env", opts).unwrap();
            w.write_all(b"AWS_KEY=AKIA0123456789ABCDE2\n").unwrap();
            w.finish().unwrap();
        }
        std::fs::write(tree.join("bundle.zip"), &zip_bytes).unwrap();
        let pipeline = default_pipeline().unwrap();
        let store = Store::open_findings(&store_dir).await.unwrap();
        scan(&tree, &pipeline, &store, Some(&store_dir), None)
            .await
            .unwrap();
        assert_eq!(store.search_findings("").await.unwrap().len(), 3);

        std::fs::write(tree.join("fixed.env"), "nothing here any more\n").unwrap();
        std::fs::remove_file(tree.join("gone.env")).unwrap();
        std::fs::write(tree.join("bundle.zip"), b"not a zip now\n").unwrap();
        scan(&tree, &pipeline, &store, Some(&store_dir), None)
            .await
            .unwrap();
        let left = store.search_findings("").await.unwrap();
        assert!(left.is_empty(), "stale findings: {left:?}");
        let mut paths = store
            .sql_strings(
                "SELECT json_extract(data, '$.path') FROM record WHERE tb = 'file'",
                &[],
            )
            .await
            .unwrap();
        paths.sort();
        assert_eq!(paths.len(), 2, "one record per file on disk: {paths:?}");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// The same bytes at two paths are two files: each keeps its findings,
    /// and a rescan finds both unchanged.
    #[tokio::test(flavor = "multi_thread")]
    async fn identical_files_at_two_paths_keep_their_own_findings() {
        let base = std::env::temp_dir().join(format!("exfil-engine-dup-{}", std::process::id()));
        let tree = base.join("tree");
        let store_dir = base.join("store");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(tree.join("a")).unwrap();
        std::fs::create_dir_all(tree.join("b")).unwrap();
        for d in ["a", "b"] {
            std::fs::write(tree.join(d).join("x.env"), "AWS_KEY=AKIA0123456789ABCDEF\n").unwrap();
        }
        let pipeline = default_pipeline().unwrap();
        let store = Store::open_findings(&store_dir).await.unwrap();
        scan(&tree, &pipeline, &store, Some(&store_dir), None)
            .await
            .unwrap();
        let mut paths: Vec<String> = store
            .search_findings("aws-access-key-id")
            .await
            .unwrap()
            .into_iter()
            .map(|m| m.path)
            .collect();
        paths.sort();
        assert_eq!(paths.len(), 2, "{paths:?}");
        assert!(
            Path::new(&paths[0]).ends_with("a/x.env") && Path::new(&paths[1]).ends_with("b/x.env"),
            "{paths:?}"
        );

        let again = scan(&tree, &pipeline, &store, Some(&store_dir), None)
            .await
            .unwrap();
        assert_eq!(again.unchanged, 2, "both files take the stat fast-path");
        assert_eq!(store.search_findings("").await.unwrap().len(), 2);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn scans_a_tree_and_persists_findings() {
        let base = std::env::temp_dir().join(format!("exfil-engine-test-{}", std::process::id()));
        let tree = base.join("tree");
        // The store lives INSIDE the scanned tree: its files must be excluded
        // from the walk (by canonical path, not by name).
        let store_dir = tree.join("store");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(tree.join("sub")).unwrap();

        std::fs::write(tree.join("clean.txt"), "nothing to see here\n").unwrap();
        std::fs::write(tree.join("sub/leak.env"), "AWS_KEY=AKIA0123456789ABCDEF\n").unwrap();
        std::fs::write(tree.join("blob.bin"), [0u8, 159, 146, 150, 65]).unwrap();

        let pipeline = default_pipeline().unwrap();
        let store = Store::open_findings(&store_dir).await.unwrap();

        // With an event channel attached, the scan reports its progress live.
        let (ev_tx, ev_rx) = mpsc::channel();
        let summary = scan(&tree, &pipeline, &store, Some(&store_dir), Some(ev_tx))
            .await
            .unwrap();
        let events: Vec<ScanEvent> = ev_rx.try_iter().collect();
        assert!(
            matches!(events.first(), Some(ScanEvent::Total(3))),
            "Total is sent first: {events:?}"
        );
        let ticks = events
            .iter()
            .filter(|e| matches!(e, ScanEvent::FileDone))
            .count();
        let hits = events
            .iter()
            .filter(|e| matches!(e, ScanEvent::Match(_)))
            .count();
        assert_eq!(ticks, 3);
        assert_eq!(hits, 1);
        assert_eq!(summary.files, 3, "all regular files recorded");
        assert_eq!(summary.matches, 1, "one secret found");
        assert_eq!(summary.errors, 0);

        let found = store.search_findings("aws-access-key-id").await.unwrap();
        assert_eq!(found.len(), 1);
        assert!(found[0].path.ends_with("leak.env"));
        assert_eq!(found[0].line, 1);

        // The file record is retrievable by its record id.
        let hash = file_key(&store, "leak.env").await;
        let rec = store
            .get_record(&format!("file:{hash}"))
            .await
            .unwrap()
            .expect("file record by id");
        assert!(rec["path"].as_str().unwrap().ends_with("leak.env"));

        // Rescan without touching anything: every file takes the stat
        // fast-path and findings do NOT duplicate.
        let second = scan(&tree, &pipeline, &store, Some(&store_dir), None)
            .await
            .unwrap();
        assert_eq!(second.files, 3);
        assert_eq!(second.unchanged, 3, "nothing changed → nothing re-read");
        assert_eq!(second.matches, 0, "no files re-scanned");
        let found = store.search_findings("").await.unwrap();
        assert_eq!(found.len(), 1, "rescan must not duplicate findings");

        // Modify the leaky file: it is re-read and its findings replaced.
        std::fs::write(
            tree.join("sub/leak.env"),
            "AWS_KEY=AKIA0123456789ABCDEF\ntoken = \"ghp_abcdefghijklmnopqrstuvwxyz0123456789\"\n",
        )
        .unwrap();
        let third = scan(&tree, &pipeline, &store, Some(&store_dir), None)
            .await
            .unwrap();
        assert_eq!(third.unchanged, 2, "only the modified file is re-read");
        assert_eq!(third.matches, 2, "both secrets in the new content");
        let found = store.search_findings("").await.unwrap();
        // The new content's two findings replace the old content's one.
        assert_eq!(found.len(), 2, "{found:?}");
        let github = found.iter().filter(|m| m.rule == "github-token").count();
        assert_eq!(github, 1, "{found:?}");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    async fn unreadable_files_are_counted_not_fatal() {
        use std::os::unix::fs::PermissionsExt;

        let base = std::env::temp_dir().join(format!(
            "exfil-engine-test-unreadable-{}",
            std::process::id()
        ));
        let tree = base.join("tree");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&tree).unwrap();

        std::fs::write(tree.join("ok.txt"), "fine\n").unwrap();
        let locked = tree.join("locked.txt");
        std::fs::write(&locked, "secret\n").unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();

        let pipeline = default_pipeline().unwrap();
        let store = Store::open_findings(&base.join("store")).await.unwrap();
        let summary = scan(&tree, &pipeline, &store, None, None).await.unwrap();

        if nix_is_root() {
            // root reads everything; the error branch can't trigger.
            assert_eq!(summary.files, 2);
        } else {
            assert_eq!(summary.files, 1);
            assert_eq!(summary.errors, 1);
        }

        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o644)).unwrap();
        let _ = std::fs::remove_dir_all(&base);
    }

    /// The budgeted walk counts a directory it cannot enter, as the streaming
    /// walk does, so its scan does not report itself complete.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_budgeted_walk_counts_unreadable_directories() {
        use std::os::unix::fs::PermissionsExt;

        let base = std::env::temp_dir().join(format!(
            "exfil-engine-test-lockeddir-{}",
            std::process::id()
        ));
        let tree = base.join("tree");
        let _ = std::fs::remove_dir_all(&base);
        let locked = tree.join("locked");
        std::fs::create_dir_all(&locked).unwrap();
        std::fs::write(tree.join("ok.txt"), "fine\n").unwrap();
        std::fs::write(locked.join("in.txt"), "hidden\n").unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();

        let pipeline = default_pipeline().unwrap();
        let store = Store::open_findings(&base.join("store")).await.unwrap();
        let plan = ScanPlan {
            budget: Some(Budget::Fraction(1.0)),
            ..Default::default()
        };
        let summary = scan_with_plan(&tree, &pipeline, &store, None, None, &plan)
            .await
            .unwrap();

        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
        if !nix_is_root() {
            assert_eq!(summary.errors, 1);
            assert!(!summary.is_complete());
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    /// An in-memory RemoteFs for testing scan_remote without a network.
    struct MemoryFs {
        host: String,
        files: std::collections::HashMap<String, Vec<u8>>,
    }

    #[async_trait::async_trait]
    impl RemoteFs for MemoryFs {
        fn host(&self) -> &str {
            &self.host
        }
        async fn list(&self, root: &str) -> Result<Vec<String>> {
            Ok(self
                .files
                .keys()
                .filter(|p| p.starts_with(root))
                .cloned()
                .collect())
        }
        async fn read(&self, path: &str) -> Result<Vec<u8>> {
            self.files
                .get(path)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("no such remote file {path}"))
        }
    }

    /// A MemoryFs with the image-style hooks switched on.
    struct ImageLikeFs {
        inner: MemoryFs,
        note: Option<String>,
        leak_only: Vec<String>,
        extra: Vec<(String, Match)>,
    }

    #[async_trait::async_trait]
    impl RemoteFs for ImageLikeFs {
        fn host(&self) -> &str {
            self.inner.host()
        }
        async fn list(&self, root: &str) -> Result<Vec<String>> {
            let mut v = self.inner.list(root).await?;
            v.sort();
            Ok(v)
        }
        async fn read(&self, path: &str) -> Result<Vec<u8>> {
            self.inner.read(path).await
        }
        fn annotate(&self, _path: &str) -> Option<String> {
            self.note.clone()
        }
        fn dependency_checks(&self, path: &str) -> bool {
            !self.leak_only.iter().any(|p| p == path)
        }
        fn extra_matches(&self, path: &str, _content: &[u8]) -> Vec<Match> {
            self.extra
                .iter()
                .filter(|(p, _)| p == path)
                .map(|(_, m)| m.clone())
                .collect()
        }
    }

    fn image_fs(host: &str, files: &[(&str, &[u8])]) -> ImageLikeFs {
        ImageLikeFs {
            inner: MemoryFs {
                host: host.into(),
                files: files
                    .iter()
                    .map(|(p, b)| (p.to_string(), b.to_vec()))
                    .collect(),
            },
            note: None,
            leak_only: vec![],
            extra: vec![],
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn identical_files_in_two_images_keep_their_own_findings() {
        let base = tempfile::tempdir().unwrap();
        let pipeline = default_pipeline().unwrap();
        let store = Store::open_findings(base.path()).await.unwrap();
        let env: &[u8] = b"AWS=AKIA0123456789ABCDEF\n";
        let a = image_fs("img-a", &[("a@sha256:1!/app/.env", env)]);
        let b = image_fs("img-b", &[("b@sha256:2!/app/.env", env)]);
        scan_remote(&a, "", &pipeline, &store, None).await.unwrap();
        scan_remote(&b, "", &pipeline, &store, None).await.unwrap();
        let mut paths: Vec<String> = store
            .search_findings("aws-access-key-id")
            .await
            .unwrap()
            .into_iter()
            .map(|m| m.path)
            .collect();
        paths.sort();
        assert_eq!(paths, ["a@sha256:1!/app/.env", "b@sha256:2!/app/.env"]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn image_hooks_annotate_suppress_and_add_findings() {
        let base = tempfile::tempdir().unwrap();
        let empty_osv = tempfile::tempdir().unwrap();
        let (pipeline, _) = exfil_scan::pipeline_with_rules(
            exfil_scan::builtin_rules(),
            "",
            "",
            &[],
            Default::default(),
            Some(exfil_scan::VulnScanner::new(empty_osv.path().to_path_buf())),
        )
        .unwrap();
        let store = Store::open_findings(base.path()).await.unwrap();
        let lock: &[u8] =
            br#"{"lockfileVersion":3,"packages":{"node_modules/x":{"version":"1.0.0"}}}"#;
        let mut fs = image_fs(
            "img",
            &[
                ("i@sha256:1!/app/.env", b"AWS=AKIA0123456789ABCDEF\n"),
                ("i@sha256:1!layer-1!/old/package-lock.json", lock),
                ("i@sha256:1!/var/lib/dpkg/status", b"Package: x\n"),
            ],
        );
        fs.note = Some("layer 2: RUN echo".into());
        fs.leak_only = vec!["i@sha256:1!layer-1!/old/package-lock.json".into()];
        fs.extra = vec![(
            "i@sha256:1!/var/lib/dpkg/status".into(),
            Match {
                rule: "vulnerable-dependency".into(),
                path: "i@sha256:1!/var/lib/dpkg/status".into(),
                line: 1,
                col: 1,
                snippet: exfil_core::Snippet::describe("x 1.0 — CVE-1"),
                severity: Some(exfil_core::Severity::High),
                cve: Some("CVE-1".into()),
                ..Default::default()
            },
        )];
        scan_remote(&fs, "", &pipeline, &store, None).await.unwrap();
        let all = store.search_findings("").await.unwrap();
        assert!(
            all.iter()
                .all(|m| m.snippet.ends_with(" — layer 2: RUN echo")),
            "{all:?}"
        );
        assert!(
            !all.iter().any(|m| m.rule == "vulnerability-data-missing"),
            "dependency rules must not run on earlier-layer files: {all:?}"
        );
        assert!(all
            .iter()
            .any(|m| m.rule == "vulnerable-dependency" && m.cve.as_deref() == Some("CVE-1")));
        assert!(all.iter().any(|m| m.rule == "aws-access-key-id"));
        let s = scan_remote(&fs, "", &pipeline, &store, None).await.unwrap();
        assert!(s.store_time > std::time::Duration::ZERO, "{s:?}");
    }

    /// Two URLs serving the same bytes (a shared bundle, a soft-404 page)
    /// are two findings, one per place.
    #[tokio::test(flavor = "multi_thread")]
    async fn scan_remote_keeps_identical_files_apart() {
        let base = std::env::temp_dir().join(format!("exfil-remote-dup-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let body = b"AWS=AKIA0123456789ABCDEF\n".to_vec();
        let fs = MemoryFs {
            host: "site".into(),
            files: [
                ("/a.js".to_string(), body.clone()),
                ("/b/a.js".to_string(), body),
            ]
            .into_iter()
            .collect(),
        };
        let pipeline = default_pipeline().unwrap();
        let store = Store::open_findings(&base).await.unwrap();
        scan_remote(&fs, "/", &pipeline, &store, None)
            .await
            .unwrap();
        let mut paths: Vec<String> = store
            .search_findings("aws-access-key-id")
            .await
            .unwrap()
            .into_iter()
            .map(|m| m.path)
            .collect();
        paths.sort();
        assert_eq!(paths, ["/a.js", "/b/a.js"]);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn scan_remote_finds_and_tags_host() {
        let base = std::env::temp_dir().join(format!("exfil-remote-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let mut files = std::collections::HashMap::new();
        files.insert(
            "/srv/app/.env".to_string(),
            b"AWS=AKIA0123456789ABCDEF\n".to_vec(),
        );
        files.insert("/srv/app/readme.md".to_string(), b"nothing\n".to_vec());
        let fs = MemoryFs {
            host: "prod-web-1".into(),
            files,
        };

        let pipeline = default_pipeline().unwrap();
        let store = Store::open_findings(&base).await.unwrap();
        let summary = scan_remote(&fs, "/srv", &pipeline, &store, None)
            .await
            .unwrap();
        assert_eq!(summary.files, 2);
        assert_eq!(summary.matches, 1);

        // The finding is recorded, tagged with the remote host on its file.
        let found = store.search_findings("aws-access-key-id").await.unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].path, "/srv/app/.env");
        let hash = file_key(&store, "/srv/app/.env").await;
        let rec = store
            .get_record(&format!("file:{hash}"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rec["host"], "prod-web-1");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn scan_remote_counts_unreadable_files() {
        let base = std::env::temp_dir().join(format!("exfil-remote-err-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        // list() reports a file that read() then fails on.
        struct FlakyFs;
        #[async_trait::async_trait]
        impl RemoteFs for FlakyFs {
            fn host(&self) -> &str {
                "host"
            }
            async fn list(&self, _root: &str) -> Result<Vec<String>> {
                Ok(vec!["/a".into(), "/b".into()])
            }
            async fn read(&self, path: &str) -> Result<Vec<u8>> {
                if path == "/a" {
                    Ok(b"ok\n".to_vec())
                } else {
                    anyhow::bail!("permission denied")
                }
            }
        }
        let store = Store::open_findings(&base).await.unwrap();
        let pipeline = default_pipeline().unwrap();
        let summary = scan_remote(&FlakyFs, "/", &pipeline, &store, None)
            .await
            .unwrap();
        assert_eq!(summary.files, 1);
        assert_eq!(summary.errors, 1);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn yara_still_matches_binary_content_but_regex_does_not() {
        // A "binary" file (starts with a NUL byte) with both a YARA string
        // match and a secret the regex scanner would catch. YARA (binary_safe)
        // must fire; the built-in regex ruleset (not binary_safe) must not.
        let base = std::env::temp_dir().join(format!("exfil-engine-binary-{}", std::process::id()));
        let tree = base.join("tree");
        let store_dir = tree.join("store");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&tree).unwrap();
        let mut content = vec![0u8]; // NUL byte marks this as binary
        content.extend_from_slice(b"EVILMARKER AWS=AKIA0123456789ABCDEF\n");
        std::fs::write(tree.join("blob.bin"), &content).unwrap();

        let yara_rules = r#"
rule Detect_Evil {
    strings:
        $a = "EVILMARKER"
    condition:
        $a
}
"#;
        let (pipeline, skipped) = exfil_scan::pipeline_with_rules(
            exfil_scan::builtin_rules(),
            "",
            yara_rules,
            &[],
            Default::default(),
            None,
        )
        .unwrap();
        assert!(skipped.is_empty());
        let store = Store::open_findings(&store_dir).await.unwrap();
        let summary = scan(&tree, &pipeline, &store, Some(&store_dir), None)
            .await
            .unwrap();
        assert_eq!(summary.files, 1);

        let found = store.search_findings("").await.unwrap();
        let rules: Vec<&str> = found.iter().map(|m| m.rule.as_str()).collect();
        assert!(
            rules.iter().any(|r| r.starts_with("yara:")),
            "YARA must still match binary content: {rules:?}"
        );
        assert!(
            !rules.iter().any(|r| r.contains("aws")),
            "the regex scanner must not run on binary content: {rules:?}"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    /// Regression: the fast path compared mtimes truncated to whole seconds,
    /// so a same-length edit in the same second as the previous scan looked
    /// unchanged (e.g. a live credential written over a same-length
    /// placeholder).
    #[tokio::test(flavor = "multi_thread")]
    async fn a_same_size_edit_within_one_second_is_still_a_change() {
        use std::time::Duration;

        let base = std::env::temp_dir().join(format!("exfil-engine-subsec-{}", std::process::id()));
        let tree = base.join("tree");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&tree).unwrap();
        let file = tree.join("app.conf");

        // Both versions are the same length; only the content differs.
        let before = "TOKEN=aaaaaaaaaaaaaaaaaaaaaaaa\n";
        let after = "k=AKIA0123456789ABCDEF ppppppp\n";
        assert_eq!(before.len(), after.len());

        // Pin the mtime to a whole second so the second write lands in the
        // same second deterministically.
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let set_mtime = |nanos: u32| {
            let f = std::fs::File::options().write(true).open(&file).unwrap();
            f.set_modified(UNIX_EPOCH + Duration::new(secs, nanos))
                .unwrap();
        };

        std::fs::write(&file, before).unwrap();
        set_mtime(0);

        // Some filesystems (HFS+, some network and container filesystems)
        // only store whole-second mtimes. There the scenario can't be built,
        // so skip.
        set_mtime(400_000_000);
        let keeps_subsecond = std::fs::metadata(&file)
            .ok()
            .and_then(|md| exfil_core::mtime_stamp(&md))
            .is_some_and(|s| !s.ends_with(".000000000"));
        set_mtime(0);
        if !keeps_subsecond {
            eprintln!(
                "skipping: {} does not store sub-second mtimes",
                file.display()
            );
            let _ = std::fs::remove_dir_all(&base);
            return;
        }

        let pipeline = default_pipeline().unwrap();
        let store = Store::open_findings(&base.join("store")).await.unwrap();
        let first = scan(&tree, &pipeline, &store, None, None).await.unwrap();
        assert_eq!(first.matches, 0, "the placeholder holds no credential");

        // Same length, same whole second; only the nanoseconds differ.
        std::fs::write(&file, after).unwrap();
        set_mtime(400_000_000);

        let second = scan(&tree, &pipeline, &store, None, None).await.unwrap();
        assert_eq!(
            second.unchanged, 0,
            "a file whose content moved is not unchanged"
        );
        assert_eq!(second.matches, 1, "the key written into it must be found");

        let _ = std::fs::remove_dir_all(&base);
    }

    /// Regression: the stat fast-path returned only the container's own hash,
    /// so an unchanged archive's entries dropped out of the scan's `includes`
    /// and `gc` deleted their findings.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_unchanged_container_keeps_its_contents_in_the_scan() {
        let base = std::env::temp_dir().join(format!("exfil-engine-held-{}", std::process::id()));
        let tree = base.join("tree");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&tree).unwrap();

        // A zip whose entry carries the secret; the archive itself is binary.
        let mut zip = Vec::new();
        {
            use std::io::Write;
            let mut w = zip::ZipWriter::new(std::io::Cursor::new(&mut zip));
            let opts: zip::write::FileOptions<()> = zip::write::FileOptions::default();
            w.start_file("app/.env", opts).unwrap();
            w.write_all(b"AWS=AKIA9999999999ZZZZZZ\n").unwrap();
            w.finish().unwrap();
        }
        std::fs::write(tree.join("bundle.zip"), &zip).unwrap();

        let pipeline = default_pipeline().unwrap();
        let store = Store::open_findings(&base.join("store")).await.unwrap();

        let first = scan(&tree, &pipeline, &store, None, None).await.unwrap();
        assert_eq!(first.files, 2, "the archive and the entry inside it");
        assert_eq!(first.matches, 1);

        // Nothing touched: the fast path fires, and must still vouch for both.
        let second = scan(&tree, &pipeline, &store, None, None).await.unwrap();
        assert_eq!(
            (second.files, second.unchanged),
            (2, 2),
            "an unchanged archive stands for its entries too"
        );

        // gc keeps only what the latest scan references. The entry must be in it.
        let stats = store.gc().await.unwrap();
        assert_eq!(stats.files, 0, "nothing in the tree is stale: {stats:?}");
        assert_eq!(stats.findings, 0, "no finding may be collected: {stats:?}");

        let found = store.search_findings("").await.unwrap();
        assert_eq!(found.len(), 1, "the key inside the archive survives");
        assert!(found[0].path.contains("bundle.zip!"), "{:?}", found[0].path);

        let _ = std::fs::remove_dir_all(&base);
    }

    /// Regression: the walk used the `ignore` crate's gitignore handling, so
    /// `.env` and `*.pem` (usually gitignored) were never scanned.
    /// Writes go to the store in batches; files on both sides of a batch
    /// boundary, and the last partial batch, must all land.
    #[tokio::test]
    async fn every_file_is_stored_across_write_batches() {
        let base = tempfile::tempdir().unwrap();
        let tree = base.path().join("tree");
        std::fs::create_dir_all(&tree).unwrap();
        let n = WRITE_BATCH * 2 + 7;
        for i in 0..n {
            std::fs::write(tree.join(format!("f{i}.env")), format!("AWS=AKIA{i:016}\n")).unwrap();
        }
        let pipeline = default_pipeline().unwrap();
        let store = Store::open_findings(&base.path().join("store"))
            .await
            .unwrap();
        let s = scan(&tree, &pipeline, &store, None, None).await.unwrap();
        assert_eq!((s.files, s.matches), (n as u64, n as u64));
        assert_eq!(store.search_findings("").await.unwrap().len(), n);
        let again = scan(&tree, &pipeline, &store, None, None).await.unwrap();
        assert_eq!(again.unchanged, n as u64, "{again:?}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn gitignored_files_are_scanned_unless_the_policy_says_otherwise() {
        let base = std::env::temp_dir().join(format!("exfil-engine-ignore-{}", std::process::id()));
        let tree = base.join("tree");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(tree.join("node_modules/dep")).unwrap();
        std::fs::write(tree.join(".gitignore"), ".env\n*.pem\n").unwrap();
        std::fs::write(tree.join(".env"), "AWS=AKIA0123456789ABCDEF\n").unwrap();
        std::fs::write(tree.join("key.pem"), "AWS=AKIA1111111111111111\n").unwrap();
        std::fs::write(tree.join("tracked.txt"), "AWS=AKIA2222222222222222\n").unwrap();
        // Vendored code is skipped by the default directory list, not by the
        // ignore rules.
        std::fs::write(
            tree.join("node_modules/dep/leak.env"),
            "AWS=AKIA3333333333333333\n",
        )
        .unwrap();

        let pipeline = default_pipeline().unwrap();

        let store = Store::open_findings(&base.join("s1")).await.unwrap();
        let all = scan(&tree, &pipeline, &store, None, None).await.unwrap();
        assert_eq!(all.matches, 3, "gitignored credentials are scanned");
        let paths: Vec<String> = store
            .search_findings("")
            .await
            .unwrap()
            .into_iter()
            .map(|m| m.path)
            .collect();
        assert!(paths.iter().any(|p| p.ends_with(".env")), "{paths:?}");
        assert!(paths.iter().any(|p| p.ends_with("key.pem")), "{paths:?}");
        assert!(
            !paths.iter().any(|p| p.contains("node_modules")),
            "vendored trees stay skipped: {paths:?}"
        );

        // Opting back in honours .gitignore again.
        let store2 = Store::open_findings(&base.join("s2")).await.unwrap();
        let plan = ScanPlan {
            walk: plan::WalkPolicy {
                respect_gitignore: true,
                ..Default::default()
            },
            ..Default::default()
        };
        let narrowed = scan_with_plan(&tree, &pipeline, &store2, None, None, &plan)
            .await
            .unwrap();
        assert_eq!(narrowed.matches, 1, "only the tracked file");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn the_walk_policy_always_skips_exfils_own_directories() {
        let policy = plan::WalkPolicy::default();
        // Unconditional, whatever the configured list says.
        for name in [".git", ".exfil"] {
            assert!(policy.skips(name), "{name}");
        }
        assert!(policy.skips("node_modules"));
        assert!(!policy.skips("src"));

        // A replaced list drops the build-directory defaults but not these.
        let custom = plan::WalkPolicy {
            skip_dirs: vec!["fixtures".into()],
            ..Default::default()
        };
        assert!(custom.skips(".git") && custom.skips("fixtures"));
        assert!(!custom.skips("node_modules"), "the list was replaced");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn gc_prunes_superseded_scan_and_files() {
        let base = std::env::temp_dir().join(format!("exfil-engine-gc-{}", std::process::id()));
        let tree = base.join("tree");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&tree).unwrap();
        std::fs::write(tree.join("a.env"), "AWS=AKIA0123456789ABCDEF\n").unwrap();

        let pipeline = default_pipeline().unwrap();
        let store = Store::open_findings(&base.join("store")).await.unwrap();
        scan(&tree, &pipeline, &store, None, None).await.unwrap();

        // Change the file's size (defeats the stat fast-path regardless of
        // mtime resolution), then rescan -> a second content version + scan.
        std::fs::write(
            tree.join("a.env"),
            "AWS=AKIA9999999999999999 plus extra bytes to change size\n",
        )
        .unwrap();
        scan(&tree, &pipeline, &store, None, None).await.unwrap();

        // The rescan already replaced the old content's record; two scans
        // exist before gc.
        let (files_before, scans_before) = store.counts().await.unwrap();
        assert_eq!(scans_before, 2);
        assert_eq!(files_before, 1, "the new content replaced the old");

        let stats = store.gc().await.unwrap();
        assert_eq!(stats.scans, 1, "one old scan pruned");
        assert_eq!(stats.files, 0, "no stale file left to prune");

        // The current finding survives; the superseded one is gone.
        let (files_after, scans_after) = store.counts().await.unwrap();
        assert_eq!((files_after, scans_after), (1, 1));
        let found = store.search_findings("").await.unwrap();
        assert_eq!(found.len(), 1);
        // The surviving finding is the new one, identified by its redacted
        // form (the store doesn't keep the raw credential).
        assert!(
            found[0].snippet.contains("AKIA••••••••••••9999"),
            "{}",
            found[0].snippet
        );
        assert!(
            !found[0].snippet.contains("AKIA9999999999999999"),
            "the store must not hold the credential in the clear"
        );

        // gc is idempotent: a second pass removes nothing.
        assert_eq!(store.gc().await.unwrap(), Default::default());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    fn nix_is_root() -> bool {
        std::fs::metadata("/proc/self")
            .map(|m| {
                use std::os::unix::fs::MetadataExt;
                m.uid() == 0
            })
            .unwrap_or(false)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn ast_scanner_flags_dangerous_calls_and_stores_ast() {
        let base =
            std::env::temp_dir().join(format!("exfil-engine-test-ast-{}", std::process::id()));
        let tree = base.join("tree");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&tree).unwrap();
        std::fs::write(
            tree.join("handler.py"),
            "def handle(req):\n    return os.system(req)\n",
        )
        .unwrap();

        let pipeline = default_pipeline().unwrap();
        let store = Store::open_findings(&base.join("store")).await.unwrap();
        scan(&tree, &pipeline, &store, None, None).await.unwrap();

        // The dangerous call is flagged from the parse tree, not by regex.
        let found = store.search_findings("rule=ast-os-command").await.unwrap();
        assert_eq!(found.len(), 1);
        assert!(found[0].path.ends_with("handler.py"));

        // The file's AST was persisted and linked with has_ast.
        let hash = file_key(&store, "handler.py").await;
        let n = store
            .sql_count(
                "SELECT count(*) FROM edge WHERE rel = 'has_ast' AND src = 'file:' || ?",
                &[&hash],
            )
            .await
            .unwrap();
        assert_eq!(n, 1, "file linked to its ast");

        // Navigation: from the file node, neighbors reach its ast and the
        // finding found in it (edge-following, both directions).
        let file_id = format!("file:{hash}");
        let neigh = store.neighbors(&file_id).await.unwrap();
        assert!(
            neigh
                .iter()
                .any(|n| n.kind == "ast" && n.rel == "has_ast" && n.outgoing),
            "{neigh:?}"
        );
        assert!(
            neigh
                .iter()
                .any(|n| n.kind == "finding" && n.rel == "in_file" && !n.outgoing),
            "{neigh:?}"
        );
        // And from that finding, a neighbor hops back to the file.
        let finding = neigh.iter().find(|n| n.kind == "finding").unwrap();
        let back = store.neighbors(&finding.id).await.unwrap();
        assert!(back.iter().any(|n| n.id == file_id), "{back:?}");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn streamed_hash_matches_the_in_memory_hash() {
        // Oversize files are hashed by `hash_file_streaming`, others by
        // `blake3::hash`. They must agree or the fast-path and container links
        // break, so check them, including at the chunk boundary.
        let base = std::env::temp_dir().join(format!("exfil-engine-hash-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();

        for (name, len) in [
            ("empty", 0),
            ("small", 100),
            ("one-chunk-minus-1", HASH_CHUNK - 1),
            ("exactly-one-chunk", HASH_CHUNK),
            ("one-chunk-plus-1", HASH_CHUNK + 1),
            ("several-chunks", HASH_CHUNK * 3 + 7),
        ] {
            // Non-repeating bytes, so out-of-order chunks change the digest.
            let content: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let path = base.join(name);
            std::fs::write(&path, &content).unwrap();
            assert_eq!(
                hash_file_streaming(&path).unwrap(),
                blake3::hash(&content).to_hex().to_string(),
                "{name} ({len} bytes)"
            );
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn oversize_files_are_recorded_and_hashed_but_not_scanned() {
        // A sparse file just over MAX_SCAN_BYTES: no real disk use, but the
        // engine sees the full length and takes the streaming path.
        let base =
            std::env::temp_dir().join(format!("exfil-engine-oversize-{}", std::process::id()));
        let tree = base.join("tree");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&tree).unwrap();

        let big = tree.join("huge.bin");
        let file = std::fs::File::create(&big).unwrap();
        file.set_len(MAX_SCAN_BYTES + 1).unwrap();
        drop(file);
        // A normal-size file alongside it: the cap is per file.
        std::fs::write(tree.join("small.txt"), b"AWS_KEY=AKIA0123456789ABCDEF\n").unwrap();

        let pipeline = default_pipeline().unwrap();
        let store = Store::open_findings(&base.join("store")).await.unwrap();
        let summary = scan(&tree, &pipeline, &store, None, None).await.unwrap();

        // Both files are recorded and neither is an error.
        assert_eq!(summary.files, 2, "oversize file still gets a record");
        assert_eq!(summary.errors, 0, "oversize is not an error");

        // The small file is scanned as usual; the oversize one contributes
        // no findings.
        let found = store.search_findings("aws-access-key-id").await.unwrap();
        assert_eq!(found.len(), 1);
        assert!(found[0].path.contains("small.txt"), "{:?}", found[0].path);

        // The oversize file's stored hash is the real digest (rescans rely on
        // it).
        let expected = hash_file_streaming(&big).unwrap();
        let index = store.file_index().await.unwrap();
        let abs = std::fs::canonicalize(&big).unwrap().display().to_string();
        let stat = index.get(&abs).expect("oversize file is in the index");
        assert_eq!(
            stat.hash,
            record_id(&expected, &abs),
            "oversize file keeps a real hash"
        );
        assert_eq!(stat.size, MAX_SCAN_BYTES + 1);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn text_file_with_a_container_extension_is_still_scanned() {
        // Expanders match on filename, so a text file named `notes.db` looks
        // like a container. It expands to nothing and must still be scanned as
        // text.
        let base =
            std::env::temp_dir().join(format!("exfil-engine-fake-db-{}", std::process::id()));
        let tree = base.join("tree");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&tree).unwrap();
        std::fs::write(tree.join("notes.db"), b"AWS_KEY=AKIA0123456789ABCDEF\n").unwrap();

        let pipeline = default_pipeline().unwrap();
        let store = Store::open_findings(&base.join("store")).await.unwrap();
        let summary = scan(&tree, &pipeline, &store, None, None).await.unwrap();
        assert_eq!(summary.files, 1);

        let found = store.search_findings("aws-access-key-id").await.unwrap();
        assert_eq!(
            found.len(),
            1,
            "a text file named .db must still be content-scanned"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn scans_inside_archives_and_links_container() {
        use std::io::Write;

        let base =
            std::env::temp_dir().join(format!("exfil-engine-test-zip-{}", std::process::id()));
        let tree = base.join("tree");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&tree).unwrap();

        // A zip containing a secret; the secret is not present anywhere on disk.
        let mut zip_bytes = Vec::new();
        {
            let mut w = zip::ZipWriter::new(std::io::Cursor::new(&mut zip_bytes));
            let opts: zip::write::FileOptions<()> = zip::write::FileOptions::default();
            w.start_file("app/.env", opts).unwrap();
            w.write_all(b"AWS_KEY=AKIA0123456789ABCDEF\n").unwrap();
            w.finish().unwrap();
        }
        std::fs::write(tree.join("dist.zip"), &zip_bytes).unwrap();

        let pipeline = default_pipeline().unwrap();
        let store = Store::open_findings(&base.join("store")).await.unwrap();
        let summary = scan(&tree, &pipeline, &store, None, None).await.unwrap();

        // The archive plus its one inner file are both recorded.
        assert_eq!(summary.files, 2, "archive + inner file");
        // The secret inside the archive is found.
        let found = store.search_findings("aws-access-key-id").await.unwrap();
        assert_eq!(found.len(), 1);
        assert!(found[0].path.contains("dist.zip!"), "{:?}", found[0].path);

        // The inner file is linked to its container via contained_in.
        let inner_hash = file_key(&store, "dist.zip!app/.env").await;
        let container_hash = file_key(&store, "dist.zip").await;
        let n = store
            .sql_count(
                "SELECT count(*) FROM edge WHERE rel = 'contained_in' \
                 AND src = 'file:' || ? AND dst = 'file:' || ?",
                &[&inner_hash, &container_hash],
            )
            .await
            .unwrap();
        assert_eq!(n, 1, "inner file linked to container");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_lockfile_inside_an_archive_is_matched_against_the_osv_index() {
        use exfil_scan::vuln::{
            write_index, Advisory, Ecosystem, Event, Index, IndexMeta, Range, RangeKind,
        };
        use std::io::Write;

        let base =
            std::env::temp_dir().join(format!("exfil-engine-test-osv-{}", std::process::id()));
        let tree = base.join("tree");
        let osv = base.join("osv");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&tree).unwrap();

        let index = Index {
            ecosystem: Ecosystem::Npm,
            by_package: std::collections::HashMap::from([(
                "lodash".to_string(),
                vec![Advisory {
                    id: "GHSA-p6mc-m468-83gw".into(),
                    aliases: vec!["CVE-2020-8203".into()],
                    summary: "Prototype Pollution in lodash".into(),
                    severity: Some(exfil_core::Severity::High),
                    cvss: None,
                    cwe: vec![],
                    ranges: vec![Range {
                        kind: RangeKind::Semver,
                        events: vec![
                            Event::Introduced("0".into()),
                            Event::Fixed("4.17.19".into()),
                        ],
                    }],
                    versions: vec![],
                }],
            )]),
        };
        let meta = IndexMeta {
            ecosystem: "npm".into(),
            downloaded_unix: 1,
            advisories: 1,
        };
        write_index(&osv, &index, &meta).unwrap();

        let lock =
            br#"{"lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.17.15"}}}"#;
        let mut zip_bytes = Vec::new();
        {
            let mut w = zip::ZipWriter::new(std::io::Cursor::new(&mut zip_bytes));
            let opts: zip::write::FileOptions<()> = zip::write::FileOptions::default();
            w.start_file("app/package-lock.json", opts).unwrap();
            w.write_all(lock).unwrap();
            w.finish().unwrap();
        }
        std::fs::write(tree.join("dist.zip"), &zip_bytes).unwrap();

        let (pipeline, _) = exfil_scan::pipeline_with_rules(
            exfil_scan::builtin_rules(),
            "",
            "",
            &[],
            Default::default(),
            Some(exfil_scan::VulnScanner::new(osv)),
        )
        .unwrap();
        let store = Store::open_findings(&base.join("store")).await.unwrap();
        scan(&tree, &pipeline, &store, None, None).await.unwrap();

        let found = store
            .search_findings("vulnerable-dependency")
            .await
            .unwrap();
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].path.contains("dist.zip!"), "{:?}", found[0].path);
        assert_eq!(found[0].cve.as_deref(), Some("CVE-2020-8203"));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn scans_inside_sqlite_databases_and_links_container() {
        let base =
            std::env::temp_dir().join(format!("exfil-engine-test-sqlite-{}", std::process::id()));
        let tree = base.join("tree");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&tree).unwrap();

        // A SQLite DB with a secret in a row; not present anywhere else on disk.
        let db_path =
            std::env::temp_dir().join(format!("exfil-engine-fixture-{}.db", std::process::id()));
        {
            let conn = rusqlite::Connection::open(&db_path).unwrap();
            conn.execute("CREATE TABLE users (id INTEGER, note TEXT)", [])
                .unwrap();
            conn.execute(
                "INSERT INTO users VALUES (1, 'AWS_KEY=AKIA0123456789ABCDEF')",
                [],
            )
            .unwrap();
        }
        let db_bytes = std::fs::read(&db_path).unwrap();
        let _ = std::fs::remove_file(&db_path);
        std::fs::write(tree.join("app.db"), &db_bytes).unwrap();

        let pipeline = default_pipeline().unwrap();
        let store = Store::open_findings(&base.join("store")).await.unwrap();
        let summary = scan(&tree, &pipeline, &store, None, None).await.unwrap();

        // The database plus its one expanded table are both recorded.
        assert_eq!(summary.files, 2, "db + expanded table");
        let found = store.search_findings("aws-access-key-id").await.unwrap();
        assert_eq!(found.len(), 1);
        assert!(
            found[0].path.contains("app.db!users"),
            "{:?}",
            found[0].path
        );

        // The expanded table is linked to its container database via contained_in.
        let inner_hash = file_key(&store, "app.db!users").await;
        let container_hash = file_key(&store, "app.db").await;
        let n = store
            .sql_count(
                "SELECT count(*) FROM edge WHERE rel = 'contained_in' \
                 AND src = 'file:' || ? AND dst = 'file:' || ?",
                &[&inner_hash, &container_hash],
            )
            .await
            .unwrap();
        assert_eq!(n, 1, "expanded table linked to its database");

        let _ = std::fs::remove_dir_all(&base);
    }

    /// A source whose listing is whole, so a rescan can drop what's gone.
    struct WholeFs(MemoryFs);

    #[async_trait::async_trait]
    impl RemoteFs for WholeFs {
        fn host(&self) -> &str {
            self.0.host()
        }
        async fn list(&self, root: &str) -> Result<Vec<String>> {
            self.0.list(root).await
        }
        async fn read(&self, path: &str) -> Result<Vec<u8>> {
            self.0.read(path).await
        }
        fn listed_under(&self) -> Option<String> {
            Some(String::new())
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_remote_rescan_replaces_changed_files_and_drops_gone_ones() {
        let base = std::env::temp_dir().join(format!("exfil-remote-rescan-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let store = Store::open_findings(&base).await.unwrap();
        let pipeline = default_pipeline().unwrap();
        let key = |k: &str| format!("AWS_ACCESS_KEY_ID=AKIA{k}\n").into_bytes();
        let source = |files: Vec<(&str, Vec<u8>)>| MemoryFs {
            host: "s3://b".into(),
            files: files.into_iter().map(|(p, b)| (p.to_string(), b)).collect(),
        };
        let keys = || async {
            let mut k: Vec<String> = store
                .search_findings("rule=aws-access-key-id")
                .await
                .unwrap()
                .into_iter()
                .map(|m| m.path)
                .collect();
            k.sort();
            k
        };
        let both = vec![
            ("s3://b!a.env", key("0123456789ABCDEF")),
            ("s3://b!b.env", key("1123456789ABCDEF")),
        ];
        scan_remote(&WholeFs(source(both)), "", &pipeline, &store, None)
            .await
            .unwrap();
        assert_eq!(keys().await, ["s3://b!a.env", "s3://b!b.env"]);
        // A partial listing drops nothing.
        let one = vec![("s3://b!a.env", key("0123456789ABCDEF"))];
        scan_remote(&source(one), "", &pipeline, &store, None)
            .await
            .unwrap();
        assert_eq!(keys().await, ["s3://b!a.env", "s3://b!b.env"]);
        // A whole one drops b.env, and a.env's secret is gone from its new
        // content.
        let clean = vec![("s3://b!a.env", b"clean\n".to_vec())];
        scan_remote(&WholeFs(source(clean)), "", &pipeline, &store, None)
            .await
            .unwrap();
        assert!(keys().await.is_empty(), "{:?}", keys().await);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn scan_remote_streams_events_and_stores_ast_and_indicators() {
        let base = std::env::temp_dir().join(format!("exfil-remote-events-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let py = b"import os\nos.system('curl http://evil.example.com/x')\n".to_vec();
        let mut files = std::collections::HashMap::new();
        files.insert("/srv/app.py".to_string(), py);
        let fs = MemoryFs {
            host: "h".into(),
            files,
        };

        let pipeline = default_pipeline().unwrap();
        let store = Store::open_findings(&base).await.unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let summary = scan_remote(&fs, "/srv", &pipeline, &store, Some(tx))
            .await
            .unwrap();
        assert_eq!(summary.files, 1);
        assert!(summary.matches >= 1, "os.system should be flagged");

        // Progress events were streamed over the channel.
        let events: Vec<_> = rx.into_iter().collect();
        assert!(events.iter().any(|e| matches!(e, ScanEvent::Match(_))));
        assert!(events.iter().any(|e| matches!(e, ScanEvent::FileDone)));

        // The URL's domain was extracted into an indicators node.
        let domains = store.indicator_domains().await.unwrap();
        assert!(
            domains
                .iter()
                .any(|(_, d)| d.iter().any(|x| x.contains("evil.example.com"))),
            "{domains:?}"
        );
        // The python file's AST was stored.
        assert!(!store.list_records("ast", 10).await.unwrap().is_empty());

        let _ = std::fs::remove_dir_all(&base);
    }
    #[tokio::test(flavor = "multi_thread")]
    async fn a_confidence_budget_adapts_to_where_the_risk_is() {
        let (store_dir, tree) = ranked_tree("confidence", 10);
        let pipeline = default_pipeline().unwrap();
        let store = Store::open_findings(&store_dir).await.unwrap();

        let mut samples = Vec::new();
        for i in 0..60 {
            samples.push((format!("/t/secrets/k{i}.env"), true));
            samples.push((format!("/t/docs/d{i}.md"), false));
        }
        let model = exfil_model::train(&samples, &exfil_model::TrainConfig::default());

        let plan = ScanPlan {
            model: Some(Box::new(model)),
            budget: Some(Budget::Confidence(0.9)),
            ..Default::default()
        };
        let summary = scan_with_plan(&tree, &pipeline, &store, Some(&store_dir), None, &plan)
            .await
            .unwrap();

        // Risk sits in secrets/; 90% of the expected findings should be
        // reachable well short of the whole tree.
        assert!(summary.is_partial(), "should have stopped early");
        assert!(
            summary.matches >= 8,
            "found only {} of 10 secrets at 90% confidence",
            summary.matches
        );

        let _ = std::fs::remove_dir_all(store_dir.parent().unwrap());
    }
    /// A scan must rank the same way for a relative or an absolute root: the
    /// model is trained on canonical `abs` paths.
    #[tokio::test(flavor = "multi_thread")]
    async fn ranking_does_not_depend_on_how_the_root_was_typed() {
        let (store_dir, tree) = ranked_tree("relpath", 8);
        let pipeline = default_pipeline().unwrap();

        let mut samples = Vec::new();
        for i in 0..60 {
            samples.push((format!("/t/secrets/k{i}.env"), true));
            samples.push((format!("/t/docs/d{i}.md"), false));
        }
        let model = exfil_model::train(&samples, &exfil_model::TrainConfig::default());

        // Same tree, reached two ways: canonical, and via a `.` indirection
        // that makes the walk yield non-canonical paths.
        let indirect = tree.join(".");
        let run = |root: std::path::PathBuf, dir: std::path::PathBuf| {
            let model = model.clone();
            let pipeline = &pipeline;
            async move {
                let store = Store::open_findings(&dir).await.unwrap();
                let plan = ScanPlan {
                    model: Some(Box::new(model)),
                    budget: Some(Budget::Fraction(0.5)),
                    ..Default::default()
                };
                scan_with_plan(&root, pipeline, &store, Some(&dir), None, &plan)
                    .await
                    .unwrap()
            }
        };
        let base = store_dir.parent().unwrap().to_path_buf();
        let a = run(tree.clone(), base.join("store-a")).await;
        let b = run(indirect, base.join("store-b")).await;

        assert_eq!(
            a.matches, b.matches,
            "a relative/indirect root ranked differently: {} vs {}",
            a.matches, b.matches
        );
        assert_eq!(a.files, b.files);
        assert_eq!(a.skipped, b.skipped);

        let _ = std::fs::remove_dir_all(&base);
    }
}
