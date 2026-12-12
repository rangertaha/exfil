//! The trait every consumer of a path model uses.
//!
//! Ranking only needs `P(finding | path)`, plus whether the score is a
//! probability and why. Two implementations: [`PathModel`](crate::PathModel)
//! (sequence model over path tokens) and [`DirPrior`](crate::DirPrior)
//! (frequency prior over the parent directory). On some corpora the cheap one
//! ties, so users can pick it; [`eval`](crate::eval) measures that.
//!
//! `Send + Sync` because the ranked scan scores candidates from several
//! threads (see [`ScanPlan`](../../exfil_engine/plan/struct.ScanPlan.html)).

/// Something that can say how likely a path is to carry a finding.
pub trait PathScorer: Send + Sync {
    /// Stable identifier, used in reports and to name a stored model.
    fn name(&self) -> &str;

    /// `P(finding | path)`, in `0.0..=1.0`.
    ///
    /// With nothing to say about a path, return the base rate, not 0 or 0.5.
    fn score(&self, path: &str) -> f64;

    /// The unconditional finding rate this scorer was fitted on, which
    /// [`score`](Self::score) falls back to.
    fn base_rate(&self) -> f64;

    /// Fingerprint of the ruleset whose findings labelled the training data, or
    /// empty when nothing was recorded.
    ///
    /// A scorer stops describing a tree once the ruleset changes. Empty means
    /// unknown and never invalidates.
    fn ruleset(&self) -> &str {
        ""
    }

    /// Whether [`score`](Self::score) may be read as a probability, or only as
    /// a rank.
    ///
    /// Ranking doesn't care, but anything that sums scores does. Defaults to
    /// `false` so a new scorer has to opt in.
    fn has_calibration(&self) -> bool {
        false
    }

    /// Per-component evidence for a path, in log-odds: how much each pushed the
    /// score toward (positive) or away from (negative) a finding.
    ///
    /// Empty when the scorer can't decompose its answer.
    fn explain(&self, _path: &str) -> Vec<(String, f64)> {
        Vec::new()
    }
}
