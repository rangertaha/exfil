//! What a scan is allowed to spend, and what it should look at first.
//!
//! A [`ScanPlan`] carries an optional path model and an optional [`Budget`].
//! With neither, a scan behaves exactly as it always has: walk everything, in
//! whatever order the filesystem hands it over. With a model it walks
//! worst-first; with a budget it stops early.
//!
//! Ordering and stopping are deliberately separate. Ordering alone changes
//! nothing about the *results* — the same files are scanned, just sooner — so
//! it is safe to turn on by default once a model exists. Stopping early changes
//! what is examined at all, which is a claim about coverage the caller has to
//! opt into and the summary has to state out loud.
//!
//! # Rust notes
//!
//! [`Budget`] parses from a suffixed string (`30s`, `20%`, `500mb`, `2000`)
//! via [`FromStr`], which is what lets clap accept it with a one-line
//! `value_parser` and report a good error for free.

use std::str::FromStr;
use std::time::Duration;

use exfil_model::PathScorer;

/// How much work a scan may do before it stops.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Budget {
    /// Wall-clock time.
    Time(Duration),
    /// A fraction of the files found, in `0.0..=1.0`.
    Fraction(f64),
    /// Bytes read for content scanning.
    Bytes(u64),
    /// A number of files.
    Files(u64),
    /// Stop once the scanned files account for this share of the *expected*
    /// findings, as a fraction in `0.0..=1.0`.
    ///
    /// The other budgets cap cost; this one caps uncertainty. It self-adjusts
    /// to the tree — a repository whose risk is concentrated in a few files
    /// stops early, one where it is spread thin keeps going — which no fixed
    /// percentage can do. Only meaningful with a calibrated model: it sums
    /// probabilities, so if those are not probabilities the target is not
    /// either.
    Confidence(f64),
}

impl Budget {
    /// Whether this budget could stop a scan short of the whole tree. A 100%
    /// fraction is a full scan expressed awkwardly, not a partial one.
    pub fn is_partial(&self) -> bool {
        match self {
            Budget::Fraction(f) => *f < 1.0,
            Budget::Confidence(c) => *c < 1.0,
            _ => true,
        }
    }

    /// How many of `total` files this budget allows, when it can be expressed
    /// as a file count up front. Time and byte budgets can't be, and return
    /// `None` — they are enforced as the scan runs.
    pub fn file_limit(&self, total: u64) -> Option<u64> {
        match self {
            Budget::Fraction(f) => Some((total as f64 * f).ceil() as u64),
            Budget::Files(n) => Some(*n),
            // Confidence depends on the scores, so it is resolved by the
            // engine once candidates are ranked, not from a count alone.
            Budget::Time(_) | Budget::Bytes(_) | Budget::Confidence(_) => None,
        }
    }
}

impl std::fmt::Display for Budget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Budget::Time(d) => write!(f, "{}s", d.as_secs()),
            Budget::Fraction(x) => write!(f, "{:.0}%", x * 100.0),
            Budget::Bytes(b) => write!(f, "{b} bytes"),
            Budget::Files(n) => write!(f, "{n} files"),
            Budget::Confidence(c) => write!(f, "{:.0}% confidence", c * 100.0),
        }
    }
}

impl FromStr for Budget {
    type Err = String;

    /// `30s` / `5m` time · `20%` fraction · `500mb` bytes · bare number files.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let raw = s.trim().to_ascii_lowercase();
        if raw.is_empty() {
            return Err("empty budget".into());
        }
        let num = |v: &str| -> Result<f64, String> {
            v.parse::<f64>()
                .ok()
                .filter(|n| n.is_finite())
                .ok_or_else(|| {
                    format!("{s:?} is not a number with an optional s/m/h/%/kb/mb/gb suffix")
                })
        };

        // `90%c` / `90c` — confidence, distinguished from a plain `90%` file
        // fraction because the two mean very different things.
        if let Some(v) = raw.strip_suffix("%c").or_else(|| raw.strip_suffix('c')) {
            let pct = num(v.trim_end_matches('%'))?;
            if !(0.0..=100.0).contains(&pct) {
                return Err(format!("{pct}% is outside 0–100"));
            }
            return Ok(Budget::Confidence(pct / 100.0));
        }
        if let Some(v) = raw.strip_suffix('%') {
            let pct = num(v)?;
            if !(0.0..=100.0).contains(&pct) {
                return Err(format!("{pct}% is outside 0–100"));
            }
            return Ok(Budget::Fraction(pct / 100.0));
        }
        for (suffix, mult) in [("gb", 1u64 << 30), ("mb", 1 << 20), ("kb", 1 << 10)] {
            if let Some(v) = raw.strip_suffix(suffix) {
                // Multiply before converting, so `0.5gb` is half a gigabyte
                // rather than zero.
                let bytes = num(v)?.max(0.0) * mult as f64;
                if bytes >= u64::MAX as f64 {
                    return Err(format!("{s:?} is too large a size budget"));
                }
                return Ok(Budget::Bytes(bytes as u64));
            }
        }
        for (suffix, secs) in [("h", 3600.0), ("m", 60.0), ("s", 1.0)] {
            if let Some(v) = raw.strip_suffix(suffix) {
                let t = num(v)?;
                if t <= 0.0 {
                    return Err("a time budget must be positive".into());
                }
                return Duration::try_from_secs_f64(t * secs)
                    .map(Budget::Time)
                    .map_err(|_| format!("{s:?} is too long a time budget"));
            }
        }
        let n = num(&raw)?;
        if n < 0.0 {
            return Err("a file budget must not be negative".into());
        }
        Ok(Budget::Files(n as u64))
    }
}

/// Directories never descended into, whatever else the policy says.
///
/// These hold a project's *output* — build products, vendored dependencies,
/// caches — and scanning them means reporting findings in code nobody here
/// wrote, thousands of times over. Skipping them is a cost decision, so it is
/// stated here rather than inferred from ignore files, and
/// [`WalkPolicy::skip_dirs`] can replace the list outright.
///
/// `.git` and `.exfil` are not on it: those are unconditional (see
/// [`WalkPolicy::skips`]), because a scan of exfil's own store finding exfil's
/// own recorded secrets is noise no configuration should be able to opt into.
pub const DEFAULT_SKIP_DIRS: &[&str] = &[
    "node_modules",
    "target",
    "vendor",
    "dist",
    "build",
    ".next",
    ".venv",
    "venv",
    "__pycache__",
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
    ".gradle",
    ".terraform",
];

/// Which files a scan looks at at all.
///
/// Separated from [`Budget`] because the two answer different questions. A
/// budget stops a scan early and says so — [`Summary::is_partial`] exists for
/// exactly that. A walk policy decides what was never a candidate in the first
/// place, and until it was written down that decision was invisible: the walk
/// honoured `.gitignore` by default, so `.env`, `*.pem` and every other
/// credential file a project quite properly keeps out of git was silently
/// unscanned, and the run still reported a clean tree.
///
/// [`Summary::is_partial`]: crate::Summary::is_partial
#[derive(Debug, Clone)]
pub struct WalkPolicy {
    /// Honour `.gitignore`/`.ignore` rules found in the tree.
    ///
    /// Off by default, which inverts the `ignore` crate's own default. What a
    /// project excludes from version control and what a security scanner should
    /// ignore are different questions with, very often, opposite answers — the
    /// files most worth scanning are the ones most carefully kept out of git.
    pub respect_gitignore: bool,
    /// Directory names to skip, replacing [`DEFAULT_SKIP_DIRS`].
    pub skip_dirs: Vec<String>,
}

impl Default for WalkPolicy {
    fn default() -> Self {
        Self {
            respect_gitignore: false,
            skip_dirs: DEFAULT_SKIP_DIRS.iter().map(|s| s.to_string()).collect(),
        }
    }
}

impl WalkPolicy {
    /// Whether a directory with this name is skipped. Applies exfil's own
    /// unconditional exclusions on top of the configured list.
    pub fn skips(&self, name: &str) -> bool {
        name == ".git" || name == ".exfil" || self.skip_dirs.iter().any(|d| d == name)
    }
}

/// The model, budget, and walk policy a scan runs under.
#[derive(Default)]
pub struct ScanPlan {
    /// Which files the walk visits at all.
    pub walk: WalkPolicy,
    /// Path scorer used to rank what to scan first. `None` keeps the
    /// filesystem's own order.
    ///
    /// A trait object rather than the HMM concretely: which model ranks best
    /// is a question about your corpus, not a property of the engine, and
    /// `exfil model eval` exists precisely because the answer is sometimes
    /// "the thirty-line one".
    pub model: Option<Box<dyn PathScorer>>,
    /// Work limit. `None` scans everything.
    pub budget: Option<Budget>,
    /// Fingerprint of the ruleset this scan applies (see
    /// [`setup::ruleset_fingerprint`](crate::setup::ruleset_fingerprint)).
    ///
    /// When it differs from what the last scan recorded, the stat fast-path is
    /// bypassed: an unchanged file has still never been examined by rules that
    /// were pulled since. Empty means "unknown", which never invalidates.
    pub ruleset: String,
    /// What to call this run. Empty means "generate one from the start time",
    /// which [`ScanPlan::run_name`] does — every run stays addressable by
    /// `exfil run` and `search run=…` whether or not `--name` was given.
    pub name: String,
}

impl ScanPlan {
    /// Whether this plan needs the ranked two-phase walk at all. Without a
    /// model *and* without a budget there is nothing to order or stop, so the
    /// plain streaming walk is both simpler and faster.
    pub fn is_ranked(&self) -> bool {
        self.model.is_some() || self.budget.is_some()
    }

    /// The name to record this run under: the caller's, or one derived from
    /// `started_at` (`2026-08-03T14-22-05`).
    ///
    /// Generated rather than left blank because an unnamed run would be
    /// unreachable from `exfil run get` and `search run=…` — the name is how a
    /// run is addressed, so there always has to be one. UTC, and second
    /// resolution, since two scans starting in the same second would collide
    /// and the newest-wins rule in [`Store::get_run`](exfil_store::Store::get_run)
    /// resolves that the way a user would expect.
    pub fn run_name(&self, started_at: u64) -> String {
        if !self.name.trim().is_empty() {
            return self.name.trim().to_string();
        }
        generated_run_name(started_at)
    }
}

/// A run name derived from its start time, `2026-08-03T14-22-05`.
///
/// `started_at` is **milliseconds** since the epoch, matching
/// [`ScanRecord::started_at`](exfil_store::ScanRecord::started_at).
///
/// Used whenever the caller named nothing. An unnamed run would be unreachable
/// from `exfil run get` and `search run=…`, so there always has to be a name;
/// the start time is the one fact every run has. UTC, at second resolution —
/// two scans starting in the same second collide, and the newest-wins rule in
/// [`Store::get_run`](exfil_store::Store::get_run) resolves that the way a
/// reader would expect.
pub fn generated_run_name(started_at: u64) -> String {
    {
        // Days since the epoch → civil date, by Howard Hinnant's algorithm.
        let epoch_secs = started_at / 1_000;
        let (days, secs) = ((epoch_secs / 86_400) as i64, epoch_secs % 86_400);
        let z = days + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z.rem_euclid(146_097);
        let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = doy - (153 * mp + 2) / 5 + 1;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        let y = yoe + era * 400 + i64::from(m <= 2);
        format!(
            "{y:04}-{m:02}-{d:02}T{:02}-{:02}-{:02}",
            secs / 3_600,
            (secs % 3_600) / 60,
            secs % 60
        )
    }
}

impl std::fmt::Debug for ScanPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScanPlan")
            .field("model", &self.model.as_ref().map(|m| m.name()))
            .field("budget", &self.budget)
            .field("ruleset", &self.ruleset)
            .finish()
    }
}

/// How many of the ranked candidates are needed to account for `confidence` of
/// the total expected findings.
///
/// `scores` must already be in scan order. Sums the per-file probabilities
/// until the running total reaches the requested share of the whole, which is
/// where the curve of expected yield flattens.
pub fn confidence_limit(scores: &[f64], confidence: f64) -> usize {
    let total: f64 = scores.iter().sum();
    if total <= 0.0 {
        return scores.len();
    }
    let target = total * confidence.clamp(0.0, 1.0);
    let mut acc = 0.0;
    for (i, s) in scores.iter().enumerate() {
        acc += s;
        if acc >= target {
            return i + 1;
        }
    }
    scores.len()
}

/// The value of scanning one candidate file: how likely it is to yield a
/// finding, per unit of work.
///
/// Ranking by raw probability is the wrong objective — a 2 GB disk image at
/// p=0.9 is worse value than five hundred dotfiles at p=0.3. Dividing by cost
/// makes it a greedy knapsack by ratio. Cost is floored at one filesystem
/// block because reading a 12-byte file is not a thousand times cheaper than
/// reading a 12 KB one.
pub fn value(score: f64, size: u64) -> f64 {
    const BLOCK: f64 = 4096.0;
    score / (size as f64).max(BLOCK)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fractional_size_budget_is_not_rounded_to_zero() {
        assert_eq!("0.5gb".parse(), Ok(Budget::Bytes(1 << 29)));
        assert_eq!("1.5kb".parse(), Ok(Budget::Bytes(1536)));
    }

    #[test]
    fn an_out_of_range_budget_is_an_error_not_a_panic() {
        assert!("1e300h".parse::<Budget>().is_err());
        assert!("infs".parse::<Budget>().is_err());
        assert!("nanm".parse::<Budget>().is_err());
        assert!("nangb".parse::<Budget>().is_err());
        assert!("infgb".parse::<Budget>().is_err());
        assert!("nan".parse::<Budget>().is_err());
    }

    #[test]
    fn parses_every_suffix() {
        assert_eq!("30s".parse(), Ok(Budget::Time(Duration::from_secs(30))));
        assert_eq!("2m".parse(), Ok(Budget::Time(Duration::from_secs(120))));
        assert_eq!("1h".parse(), Ok(Budget::Time(Duration::from_secs(3600))));
        assert_eq!("20%".parse(), Ok(Budget::Fraction(0.2)));
        assert_eq!("500mb".parse(), Ok(Budget::Bytes(500 << 20)));
        assert_eq!("4kb".parse(), Ok(Budget::Bytes(4096)));
        assert_eq!("2000".parse(), Ok(Budget::Files(2000)));
        // Case and surrounding space are not significant.
        assert_eq!(" 20% ".parse(), Ok(Budget::Fraction(0.2)));
        assert_eq!("500MB".parse(), Ok(Budget::Bytes(500 << 20)));
    }

    #[test]
    fn rejects_nonsense_with_a_useful_message() {
        for bad in ["", "abc", "-5", "150%", "0s", "12x"] {
            let err = bad.parse::<Budget>().unwrap_err();
            assert!(!err.is_empty(), "{bad:?} should explain itself");
        }
    }

    #[test]
    fn full_coverage_is_not_a_partial_scan() {
        assert!(!Budget::Fraction(1.0).is_partial());
        assert!(Budget::Fraction(0.2).is_partial());
        assert!(Budget::Files(10).is_partial());
        assert!(Budget::Time(Duration::from_secs(1)).is_partial());
    }

    #[test]
    fn file_limits_round_up_so_a_tiny_percent_still_scans_something() {
        assert_eq!(Budget::Fraction(0.2).file_limit(1000), Some(200));
        // 1% of 10 files is 0.1 — a budget that scans nothing is never useful.
        assert_eq!(Budget::Fraction(0.01).file_limit(10), Some(1));
        assert_eq!(Budget::Files(7).file_limit(1000), Some(7));
        assert_eq!(Budget::Bytes(10).file_limit(1000), None);
    }

    #[test]
    fn value_prefers_cheap_candidates_at_equal_probability() {
        assert!(value(0.5, 1_000) > value(0.5, 10_000_000));
        // …and a high enough probability still beats a cheap long shot.
        assert!(value(0.9, 4096) > value(0.1, 4096));
        // Below one block, size stops mattering.
        assert_eq!(value(0.5, 10), value(0.5, 4096));
    }

    #[test]
    fn a_plan_with_nothing_set_is_not_ranked() {
        assert!(!ScanPlan::default().is_ranked());
        assert!(ScanPlan {
            model: None,
            budget: Some(Budget::Fraction(0.5)),
            ..Default::default()
        }
        .is_ranked());
    }
    #[test]
    fn confidence_parses_and_is_distinct_from_a_file_fraction() {
        assert_eq!("90c".parse(), Ok(Budget::Confidence(0.9)));
        assert_eq!("90%c".parse(), Ok(Budget::Confidence(0.9)));
        // A bare percentage still means a share of *files*, not of findings.
        assert_eq!("90%".parse(), Ok(Budget::Fraction(0.9)));
        assert!("150c".parse::<Budget>().is_err());
        assert!(Budget::Confidence(0.9).is_partial());
        assert!(!Budget::Confidence(1.0).is_partial());
        // It cannot be resolved from a file count alone.
        assert_eq!(Budget::Confidence(0.9).file_limit(100), None);
    }

    #[test]
    fn confidence_stops_where_the_expected_yield_flattens() {
        // Risk concentrated in the first few files: 90% of the expected
        // findings sit in three of ten.
        let scores = vec![0.9, 0.8, 0.7, 0.02, 0.02, 0.02, 0.02, 0.02, 0.02, 0.02];
        let n = confidence_limit(&scores, 0.9);
        assert!(n <= 4, "took {n} of 10 for 90% of the expected findings");

        // Risk spread evenly: 90% needs nearly everything, which is the point —
        // the stop adapts to the tree instead of assuming a shape.
        let flat = vec![0.3; 10];
        assert!(confidence_limit(&flat, 0.9) >= 9);

        // Degenerate inputs must not divide by zero or run off the end.
        assert_eq!(confidence_limit(&[], 0.9), 0);
        assert_eq!(confidence_limit(&[0.0, 0.0], 0.9), 2);
        assert_eq!(confidence_limit(&scores, 1.0), scores.len());
    }

    #[test]
    fn a_generated_run_name_is_the_utc_start_time() {
        // 2026-08-03T14:22:05Z, in milliseconds — the unit ScanRecord stores.
        assert_eq!(generated_run_name(1_785_766_925_000), "2026-08-03T14-22-05");
        // The epoch itself, to pin the civil-date conversion at its boundary.
        assert_eq!(generated_run_name(0), "1970-01-01T00-00-00");
    }

    #[test]
    fn an_explicit_run_name_wins_and_is_trimmed() {
        let named = ScanPlan {
            name: "  nightly  ".into(),
            ..Default::default()
        };
        assert_eq!(named.run_name(0), "nightly");
        // Whitespace only is not a name, so the generated one still applies.
        let blank = ScanPlan {
            name: "   ".into(),
            ..Default::default()
        };
        assert_eq!(blank.run_name(0), "1970-01-01T00-00-00");
    }
}
