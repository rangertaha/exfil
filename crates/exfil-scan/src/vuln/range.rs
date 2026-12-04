//! Whether an advisory affects a version: OSV range evaluation.
//!
//! Follows the OSV schema's evaluation algorithm. Each range's events are
//! sorted by version (`introduced: "0"` first) and walked in order:
//! `introduced` at or below the version turns "vulnerable" on, `fixed` at or
//! below turns it off, `last_affected` strictly below turns it off. A `limit`
//! at or below the version rules the whole range out. An event whose version
//! does not parse is dropped, never guessed at.

use std::cmp::Ordering;

use super::version::compare;
use super::{Advisory, Ecosystem, Event, Range, RangeKind};

/// Whether `adv` affects `version` of a package in `eco`.
pub fn affects(eco: Ecosystem, adv: &Advisory, version: &str) -> bool {
    if !super::version::parses(eco, version) {
        return false;
    }
    if adv
        .versions
        .iter()
        .any(|v| v == version || compare(eco, v, version) == Some(Ordering::Equal))
    {
        return true;
    }
    adv.ranges
        .iter()
        .any(|r| interval_end(eco, r, version).is_some())
}

/// The `fixed` version that ends the affected interval `version` lies in,
/// when the advisory names one.
pub fn fixed_in(eco: Ecosystem, adv: &Advisory, version: &str) -> Option<String> {
    adv.ranges
        .iter()
        .find_map(|r| interval_end(eco, r, version))
        .flatten()
}

/// The point a range's version strings are ordered under: a SEMVER range is
/// SemVer whatever its ecosystem (the Go comparator also accepts the `v`
/// prefix and `+incompatible`); an ECOSYSTEM range uses the ecosystem's own.
fn order(eco: Ecosystem, kind: RangeKind, a: &str, b: &str) -> Option<Ordering> {
    match kind {
        RangeKind::Semver => compare(Ecosystem::Go, a, b),
        RangeKind::Ecosystem => compare(eco, a, b),
    }
}

/// Evaluate one range. `None`: not affected. `Some(fix)`: affected, where
/// `fix` is the `fixed` event that closes the interval, if any.
fn interval_end(eco: Ecosystem, range: &Range, version: &str) -> Option<Option<String>> {
    // Every event version must parse; `introduced: "0"` stands for "the
    // beginning" and sorts first.
    let mut events: Vec<&Event> = range
        .events
        .iter()
        .filter(|e| match e {
            Event::Introduced(v) if v == "0" => true,
            e => order(eco, range.kind, event_version(e), event_version(e)).is_some(),
        })
        .collect();
    events.sort_by(|a, b| {
        let (va, vb) = (event_version(a), event_version(b));
        match (is_zero(a), is_zero(b)) {
            (true, true) => Ordering::Equal,
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
            _ => order(eco, range.kind, va, vb).unwrap_or(Ordering::Equal),
        }
    });

    let cmp = |e: &Event| order(eco, range.kind, version, event_version(e));
    let mut vulnerable = false;
    for e in &events {
        match e {
            Event::Introduced(_) if is_zero(e) => vulnerable = true,
            Event::Introduced(_) => {
                if cmp(e)? != Ordering::Less {
                    vulnerable = true;
                }
            }
            Event::Fixed(_) => {
                if cmp(e)? != Ordering::Less {
                    vulnerable = false;
                }
            }
            Event::LastAffected(_) => {
                if cmp(e)? == Ordering::Greater {
                    vulnerable = false;
                }
            }
            Event::Limit(_) => {
                if cmp(e)? != Ordering::Less {
                    return None;
                }
            }
        }
    }
    if !vulnerable {
        return None;
    }
    // The interval's end is the first `fixed` above the version.
    let fix = events.iter().find_map(|e| match e {
        Event::Fixed(v) if cmp(e) == Some(Ordering::Less) => Some(v.clone()),
        _ => None,
    });
    Some(fix)
}

fn event_version(e: &Event) -> &str {
    match e {
        Event::Introduced(v) | Event::Fixed(v) | Event::LastAffected(v) | Event::Limit(v) => v,
    }
}

fn is_zero(e: &Event) -> bool {
    matches!(e, Event::Introduced(v) if v == "0")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn adv(kind: RangeKind, events: Vec<Event>, versions: &[&str]) -> Advisory {
        Advisory {
            id: "TEST-1".into(),
            aliases: vec![],
            summary: String::new(),
            severity: None,
            cvss: None,
            cwe: vec![],
            ranges: if events.is_empty() {
                vec![]
            } else {
                vec![Range { kind, events }]
            },
            versions: versions.iter().map(|v| v.to_string()).collect(),
        }
    }
    fn i(v: &str) -> Event {
        Event::Introduced(v.into())
    }
    fn f(v: &str) -> Event {
        Event::Fixed(v.into())
    }

    #[test]
    fn fixed_is_exclusive() {
        let a = adv(RangeKind::Semver, vec![i("0"), f("1.2.0")], &[]);
        assert!(affects(Ecosystem::Npm, &a, "1.1.9"));
        assert!(!affects(Ecosystem::Npm, &a, "1.2.0"));
        assert!(!affects(Ecosystem::Npm, &a, "2.0.0"));
    }

    #[test]
    fn last_affected_is_inclusive() {
        let a = adv(
            RangeKind::Semver,
            vec![i("1.0.0"), Event::LastAffected("1.2.0".into())],
            &[],
        );
        assert!(!affects(Ecosystem::Npm, &a, "0.9.0"));
        assert!(affects(Ecosystem::Npm, &a, "1.2.0"));
        assert!(!affects(Ecosystem::Npm, &a, "1.2.1"));
    }

    #[test]
    fn several_intervals_leave_gaps() {
        let a = adv(
            RangeKind::Semver,
            vec![f("2.1.0"), i("1.0.0"), i("2.0.0"), f("1.1.0")],
            &[],
        );
        assert!(!affects(Ecosystem::Npm, &a, "1.5.0"));
        assert!(affects(Ecosystem::Npm, &a, "2.0.5"));
        assert!(affects(Ecosystem::Npm, &a, "1.0.0"));
        assert_eq!(
            fixed_in(Ecosystem::Npm, &a, "2.0.5").as_deref(),
            Some("2.1.0")
        );
        assert_eq!(
            fixed_in(Ecosystem::Npm, &a, "1.0.3").as_deref(),
            Some("1.1.0")
        );
    }

    #[test]
    fn limit_rules_out_versions_at_or_above() {
        let a = adv(
            RangeKind::Semver,
            vec![i("0"), Event::Limit("1.5.0".into())],
            &[],
        );
        assert!(affects(Ecosystem::Npm, &a, "1.4.0"));
        assert!(!affects(Ecosystem::Npm, &a, "1.5.0"));
    }

    #[test]
    fn explicit_versions_match_exactly() {
        let a = adv(RangeKind::Ecosystem, vec![], &["3.0.0"]);
        assert!(affects(Ecosystem::Npm, &a, "3.0.0"));
        assert!(!affects(Ecosystem::Npm, &a, "3.0.1"));
        assert_eq!(fixed_in(Ecosystem::Npm, &a, "3.0.0"), None);
    }

    #[test]
    fn ecosystem_ranges_use_the_ecosystem_order() {
        let a = adv(RangeKind::Ecosystem, vec![i("0"), f("2.0")], &[]);
        assert!(affects(Ecosystem::PyPI, &a, "2.0rc1"));
        assert!(!affects(Ecosystem::PyPI, &a, "2.0"));
        assert_eq!(fixed_in(Ecosystem::PyPI, &a, "1.5").as_deref(), Some("2.0"));
    }

    #[test]
    fn no_fix_means_none() {
        let a = adv(RangeKind::Semver, vec![i("1.0.0")], &[]);
        assert!(affects(Ecosystem::Npm, &a, "9.9.9"));
        assert_eq!(fixed_in(Ecosystem::Npm, &a, "9.9.9"), None);
    }

    #[test]
    fn unparseable_versions_never_match() {
        let a = adv(RangeKind::Semver, vec![i("0"), f("1.2.0")], &[]);
        assert!(!affects(Ecosystem::Npm, &a, "file:../x"));
        let b = adv(RangeKind::Semver, vec![i("garbage"), f("1.2.0")], &[]);
        assert!(!affects(Ecosystem::Npm, &b, "1.0.0"));
    }

    #[test]
    fn go_semver_ranges_accept_v_prefixed_versions() {
        let a = adv(RangeKind::Semver, vec![i("0"), f("0.3.8")], &[]);
        assert!(affects(Ecosystem::Go, &a, "v0.3.7"));
        assert!(!affects(Ecosystem::Go, &a, "v0.3.8"));
    }
}
