//! Shared helpers for the lockfile parser tests.

use super::Parsed;

/// `name@version:line`, sorted, for compact assertions.
pub(super) fn entries(p: &Parsed) -> Vec<String> {
    let mut v: Vec<_> = p
        .packages
        .iter()
        .map(|p| format!("{}@{}:{}", p.name, p.version, p.line))
        .collect();
    v.sort();
    v
}
