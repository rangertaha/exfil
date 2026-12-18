//! Whether an advisory affects a version: OSV range evaluation.
//!
//! Follows the OSV schema's evaluation algorithm. Each range's events are
//! sorted by version (`introduced: "0"` first) and walked in order:
//! `introduced` at or below the version turns "vulnerable" on, `fixed` at or
//! below turns it off, `last_affected` strictly below turns it off. A `limit`
//! at or below the version rules the whole range out. A range with an event
//! whose version does not parse is not evaluated at all: dropping that one
//! event would widen the range (a lost `fixed`) or switch it off (a lost
//! `introduced`).

use std::cmp::Ordering;

use super::version::Version;
use super::{Advisory, Ecosystem, Event, Range, RangeKind};

/// A package version parsed once, under its ecosystem and as SemVer, since a
/// SEMVER range is SemVer whatever the ecosystem.
struct Target {
    eco: Ecosystem,
    native: Version,
    semver: Option<Version>,
}

impl Target {
    fn new(eco: Ecosystem, version: &str) -> Option<Self> {
        Some(Self {
            eco,
            native: Version::parse(eco, version)?,
            semver: Version::parse(Ecosystem::Go, version),
        })
    }

    fn eco_for(&self, kind: RangeKind) -> Ecosystem {
        match kind {
            RangeKind::Semver => Ecosystem::Go,
            RangeKind::Ecosystem => self.eco,
        }
    }

    fn version(&self, kind: RangeKind) -> Option<&Version> {
        match kind {
            RangeKind::Semver => self.semver.as_ref(),
            RangeKind::Ecosystem => Some(&self.native),
        }
    }
}

/// Whether `adv` affects `version` of a package in `eco`.
pub fn affects(eco: Ecosystem, adv: &Advisory, version: &str) -> bool {
    let Some(t) = Target::new(eco, version) else {
        return false;
    };
    if adv
        .versions
        .iter()
        .any(|v| v == version || Version::parse(eco, v).is_some_and(|v| v.order(&t.native).is_eq()))
    {
        return true;
    }
    adv.ranges.iter().any(|r| interval_end(&t, r).is_some())
}

/// The `fixed` version that ends the affected interval `version` lies in,
/// when the advisory names one.
///
/// Every affecting range is consulted, since one may say only
/// `last_affected` while another names the release that fixed it. The highest
/// fix wins: when ranges overlap, a lower one can still be inside another.
pub fn fixed_in(eco: Ecosystem, adv: &Advisory, version: &str) -> Option<String> {
    let t = Target::new(eco, version)?;
    adv.ranges
        .iter()
        .filter_map(|r| interval_end(&t, r).flatten())
        .map(|v| (Version::parse(eco, &v), v))
        .max_by(|a, b| match (&a.0, &b.0) {
            (Some(x), Some(y)) => x.order(y),
            (Some(_), None) => Ordering::Greater,
            (None, Some(_)) => Ordering::Less,
            (None, None) => Ordering::Equal,
        })
        .map(|(_, v)| v)
}

/// Evaluate one range. `None`: not affected. `Some(fix)`: affected, where
/// `fix` is the `fixed` event that closes the interval, if any.
fn interval_end(t: &Target, range: &Range) -> Option<Option<String>> {
    let version = t.version(range.kind)?;
    let eco = t.eco_for(range.kind);
    // Every event version must parse, or the range is not evaluated;
    // `introduced: "0"` stands for "the beginning" and sorts first (`None`).
    let mut events = Vec::with_capacity(range.events.len());
    for e in &range.events {
        let parsed = if is_zero(e) {
            None
        } else {
            Some(Version::parse(eco, event_version(e))?)
        };
        events.push((e, parsed));
    }
    events.sort_by(|(_, a), (_, b)| match (a, b) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Less,
        (Some(_), None) => Ordering::Greater,
        (Some(a), Some(b)) => a.order(b),
    });

    // How the package version orders against an event; the zero event is
    // below everything.
    let cmp = |p: &Option<Version>| p.as_ref().map_or(Ordering::Greater, |p| version.order(p));
    let mut vulnerable = false;
    for (e, p) in &events {
        match e {
            Event::Introduced(_) => {
                if cmp(p) != Ordering::Less {
                    vulnerable = true;
                }
            }
            Event::Fixed(_) => {
                if cmp(p) != Ordering::Less {
                    vulnerable = false;
                }
            }
            Event::LastAffected(_) => {
                if cmp(p) == Ordering::Greater {
                    vulnerable = false;
                }
            }
            Event::Limit(_) => {
                if cmp(p) != Ordering::Less {
                    return None;
                }
            }
        }
    }
    if !vulnerable {
        return None;
    }
    // The interval ends at the first `fixed` or `last_affected` at or above
    // the version. Only a `fixed` end is a fix; a later interval's fix isn't.
    let fix = events
        .iter()
        .find_map(|(e, p)| match e {
            Event::Fixed(v) if cmp(p) == Ordering::Less => Some(Some(v.clone())),
            Event::LastAffected(_) if cmp(p) != Ordering::Greater => Some(None),
            _ => None,
        })
        .flatten();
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

    /// A local build (`2.0.0+cu118`) is the release it was built from.
    #[test]
    fn overlapping_ranges_recommend_a_fix_outside_both() {
        let r = |a: &str, f: &str| Range {
            kind: RangeKind::Semver,
            events: vec![Event::Introduced(a.into()), Event::Fixed(f.into())],
        };
        let adv = Advisory {
            id: "X".into(),
            aliases: vec![],
            summary: String::new(),
            severity: None,
            cvss: None,
            cwe: vec![],
            ranges: vec![r("0", "1.5.0"), r("1.0.0", "2.0.0")],
            versions: vec![],
        };
        assert_eq!(
            fixed_in(Ecosystem::Npm, &adv, "1.2.0").as_deref(),
            Some("2.0.0")
        );
    }

    #[test]
    fn a_pypi_local_label_is_the_release() {
        let last = adv(
            RangeKind::Ecosystem,
            vec![i("0"), Event::LastAffected("2.0.0".into())],
            &[],
        );
        assert!(affects(Ecosystem::PyPI, &last, "2.0.0+cu118"));
        let listed = adv(RangeKind::Ecosystem, vec![], &["2.0.0"]);
        assert!(affects(Ecosystem::PyPI, &listed, "2.0.0+cpu"));
    }

    /// One event that does not parse makes the range unevaluable: dropping it
    /// alone widened `[0, 1.2)` to everything, or turned `[1.2, 1.3.0)` off.
    #[test]
    fn a_range_with_an_unparseable_event_is_not_evaluated() {
        let wide = adv(RangeKind::Semver, vec![i("0"), f("1.2")], &[]);
        assert!(!affects(Ecosystem::Npm, &wide, "9.9.9"));
    }

    /// The fix comes from whichever affecting range names one.
    #[test]
    fn fixed_in_looks_past_a_range_without_a_fix() {
        let mut a = adv(
            RangeKind::Ecosystem,
            vec![i("0"), Event::LastAffected("1.4.9".into())],
            &[],
        );
        a.ranges.push(Range {
            kind: RangeKind::Semver,
            events: vec![i("0"), f("1.5.0")],
        });
        assert_eq!(
            fixed_in(Ecosystem::Npm, &a, "1.4.0").as_deref(),
            Some("1.5.0")
        );
    }

    /// A fix for a later interval isn't a fix for this one.
    #[test]
    fn fixed_in_stops_at_its_own_interval() {
        let a = adv(
            RangeKind::Semver,
            vec![
                i("0"),
                Event::LastAffected("1.4.9".into()),
                i("2.0.0"),
                f("2.1.0"),
            ],
            &[],
        );
        assert_eq!(fixed_in(Ecosystem::Npm, &a, "1.4.0"), None);
        assert_eq!(
            fixed_in(Ecosystem::Npm, &a, "2.0.5").as_deref(),
            Some("2.1.0")
        );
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
