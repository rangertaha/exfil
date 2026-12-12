//! How a fitted scorer is stored.
//!
//! The stored form is tagged with the kind of scorer:
//!
//! ```json
//! { "kind": "path-hmm",  "vocab": {…}, "positive": {…}, … }
//! { "kind": "dir-prior", "rate": {…}, "base": 0.11, … }
//! ```
//!
//! The tag is the string [`PathScorer::name`] returns, so the two can't drift.
//!
//! # Untagged models
//!
//! Older models were a bare [`PathModel`](crate::PathModel) with no tag. Those are still read
//! as `path-hmm` (via a `#[serde(untagged)]` shim that tries the tagged form
//! first) and get rewritten tagged on the next train. This crate defines the
//! format, not the encoding; whoever persists a model picks that.

use serde::{Deserialize, Serialize};

use crate::dir_prior::DirPrior;
use crate::model::{train, PathModel, TrainConfig};
use crate::scorer::PathScorer;

/// Which scorer to fit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ScorerKind {
    /// The sequence model: two Markov chains over path tokens.
    #[default]
    PathHmm,
    /// The frequency prior over the parent directory.
    DirPrior,
}

impl ScorerKind {
    /// Every kind, for listing choices.
    pub const ALL: &'static [ScorerKind] = &[ScorerKind::PathHmm, ScorerKind::DirPrior];

    /// The stable name: the tag in storage and the value on the command line.
    pub fn as_str(&self) -> &'static str {
        match self {
            ScorerKind::PathHmm => "path-hmm",
            ScorerKind::DirPrior => "dir-prior",
        }
    }

    /// One line on what this kind is and when to prefer it.
    pub fn about(&self) -> &'static str {
        match self {
            ScorerKind::PathHmm => {
                "sequence model over path tokens — conditions on what came before, \
                 so `.ssh` under a home directory differs from `.ssh` under /tmp"
            }
            ScorerKind::DirPrior => {
                "finding rate per parent directory — no sequence, no states, \
                 calibrated by construction; worth using when `model eval` says \
                 it ties"
            }
        }
    }
}

impl std::str::FromStr for ScorerKind {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().replace('_', "-").as_str() {
            "path-hmm" | "hmm" | "path" => Ok(ScorerKind::PathHmm),
            "dir-prior" | "dir" | "prior" | "baseline" => Ok(ScorerKind::DirPrior),
            other => Err(format!("unknown model {other:?} (path-hmm|dir-prior)")),
        }
    }
}

impl std::fmt::Display for ScorerKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A fitted scorer in the shape it is stored and loaded in.
///
/// Internally tagged (`#[serde(tag = "kind")]`), so the document stays flat
/// and an old untagged one is just missing the `kind` field.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum StoredScorer {
    /// The sequence model.
    PathHmm(PathModel),
    /// The directory prior.
    DirPrior(DirPrior),
}

impl StoredScorer {
    /// Fit `kind` to `(path, produced_a_finding)` pairs. Both kinds record the
    /// ruleset fingerprint, since both are labelled by what the rules fired on.
    pub fn fit(kind: ScorerKind, samples: &[(String, bool)], cfg: &TrainConfig) -> Self {
        match kind {
            ScorerKind::PathHmm => StoredScorer::PathHmm(train(samples, cfg)),
            ScorerKind::DirPrior => {
                StoredScorer::DirPrior(DirPrior::fit(samples).with_ruleset(&cfg.ruleset))
            }
        }
    }

    /// Which kind this is.
    pub fn kind(&self) -> ScorerKind {
        match self {
            StoredScorer::PathHmm(_) => ScorerKind::PathHmm,
            StoredScorer::DirPrior(_) => ScorerKind::DirPrior,
        }
    }

    /// Borrow it as a scorer.
    pub fn as_scorer(&self) -> &dyn PathScorer {
        match self {
            StoredScorer::PathHmm(m) => m,
            StoredScorer::DirPrior(p) => p,
        }
    }

    /// Take it as an owned scorer, for handing to a scan.
    pub fn into_scorer(self) -> Box<dyn PathScorer> {
        match self {
            StoredScorer::PathHmm(m) => Box::new(m),
            StoredScorer::DirPrior(p) => Box::new(p),
        }
    }

    /// How many paths it was fitted on.
    pub fn observations(&self) -> u64 {
        match self {
            StoredScorer::PathHmm(m) => m.observations,
            StoredScorer::DirPrior(p) => p.observations,
        }
    }
}

impl<'de> Deserialize<'de> for StoredScorer {
    /// Accepts the tagged form, or an untagged document as the one kind that
    /// existed before the tag did.
    ///
    /// `Tagged` mirrors [`StoredScorer`]'s variants because a type can't both
    /// derive `Deserialize` and implement it by hand; the `From` below keeps them
    /// in sync.
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(tag = "kind", rename_all = "kebab-case")]
        enum Tagged {
            PathHmm(PathModel),
            DirPrior(DirPrior),
        }

        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Compat {
            Tagged(Tagged),
            /// No `kind` field: written before there was more than one.
            Legacy(PathModel),
        }

        Ok(match Compat::deserialize(d)? {
            Compat::Tagged(Tagged::PathHmm(m)) | Compat::Legacy(m) => StoredScorer::PathHmm(m),
            Compat::Tagged(Tagged::DirPrior(p)) => StoredScorer::DirPrior(p),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn corpus() -> Vec<(String, bool)> {
        (0..30)
            .flat_map(|i| {
                [
                    (format!("/srv/app/secrets/k{i}.env"), true),
                    (format!("/srv/app/docs/d{i}.md"), false),
                ]
            })
            .collect()
    }

    #[test]
    fn every_kind_round_trips_through_its_tag() {
        let cfg = TrainConfig {
            ruleset: "abc123".into(),
            ..TrainConfig::default()
        };
        for &kind in ScorerKind::ALL {
            let fitted = StoredScorer::fit(kind, &corpus(), &cfg);
            assert_eq!(fitted.kind(), kind);
            assert_eq!(fitted.as_scorer().name(), kind.as_str());
            assert_eq!(fitted.as_scorer().ruleset(), "abc123");

            let json = serde_json::to_value(&fitted).unwrap();
            assert_eq!(json["kind"], kind.as_str(), "the tag is the scorer's name");

            let back: StoredScorer = serde_json::from_value(json).unwrap();
            assert_eq!(back.kind(), kind);
            let p = "/srv/app/secrets/new.env";
            assert!((back.as_scorer().score(p) - fitted.as_scorer().score(p)).abs() < 1e-12);
        }
    }

    #[test]
    fn an_untagged_document_still_loads_as_the_kind_it_was() {
        // What a pre-tag catalog holds: a bare PathModel.
        let model = train(&corpus(), &TrainConfig::default());
        let legacy = serde_json::to_value(&model).unwrap();
        assert!(legacy.get("kind").is_none(), "the old form has no tag");

        let loaded: StoredScorer = serde_json::from_value(legacy).unwrap();
        assert_eq!(loaded.kind(), ScorerKind::PathHmm);
        let p = "/srv/app/secrets/new.env";
        assert!((loaded.as_scorer().score(p) - model.score(p)).abs() < 1e-12);
    }

    #[test]
    fn a_document_that_is_neither_kind_nor_legacy_is_an_error() {
        let junk = serde_json::json!({ "nonsense": true });
        assert!(serde_json::from_value::<StoredScorer>(junk).is_err());
    }

    #[test]
    fn kinds_parse_from_what_a_user_would_type() {
        use std::str::FromStr;
        assert_eq!(ScorerKind::from_str("dir-prior"), Ok(ScorerKind::DirPrior));
        assert_eq!(ScorerKind::from_str("DIR_PRIOR"), Ok(ScorerKind::DirPrior));
        assert_eq!(ScorerKind::from_str("hmm"), Ok(ScorerKind::PathHmm));
        assert!(ScorerKind::from_str("neural-net").is_err());
    }
}
