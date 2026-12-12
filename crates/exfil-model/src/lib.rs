//! A hidden Markov model over filesystem paths, used to rank what a scan
//! should look at first.
//!
//! A path is a sequence: `.ssh` under a user's home means something different
//! from `.ssh` under `/tmp/build-1234`, and only a model that conditions on
//! what came before can tell them apart.
//!
//! Hidden states are learned. Training needs only past scans: a file with a
//! finding is a positive, one without is a negative.
//!
//! Two chains are fitted, one per class, and a path is scored by the ratio
//! between them:
//!
//! ```text
//!   /home/u/proj/secrets/key.pem
//!    └─┬┘ └┬┘ └┬─┘ └──┬──┘ └─┬──┘        observations (path tokens)
//!      │                                 │
//!      ├──► positive chain ──► log P(path | finding)      ┐
//!      └──► negative chain ──► log P(path | no finding)   ┘
//!                                        │
//!                    P(finding | path) = σ(Δ + log-odds of the base rate)
//! ```
//!
//! # Modules
//!
//! Each layer only knows about the one below it.
//!
//! | Module | What it owns |
//! |---|---|
//! | [`tokens`] | A path reduced to tokens, and their vocabulary |
//! | [`hmm`] | A scaled Markov chain: forward-backward, Viterbi, Baum-Welch |
//! | [`calibrate`] | Likelihood ratio to probability |
//! | [`model`] | The classifier (two chains, a prior, a calibration) and its training |
//! | [`scorer`] | The [`PathScorer`] trait consumers use |
//! | [`starter`] | A model for a fresh install, fitted from a fixed path list |
//! | [`dir_prior`] | A simpler scorer: finding rate by parent directory |
//! | [`stored`] | On-disk format for a fitted scorer |
//! | [`eval`] | Out-of-sample recall-at-budget |

pub mod calibrate;
pub mod dir_prior;
pub mod eval;
pub mod hmm;
pub mod model;
pub mod scorer;
pub mod starter;
pub mod stored;
pub mod tokens;

// Re-exported so callers write `exfil_model::PathModel`.
pub use dir_prior::DirPrior;
pub use hmm::Chain;
pub use model::{train, PathModel, TrainConfig};
pub use scorer::PathScorer;
pub use stored::{ScorerKind, StoredScorer};
pub use tokens::{tokenize, UNK};
