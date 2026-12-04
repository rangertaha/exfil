//! Version ordering per ecosystem.
//!
//! OSV ranges are only meaningful under the ordering of the ecosystem they
//! were published for: `1.0a1 < 1.0` in Python, `1.0.0-alpha < 1.0.0` in
//! npm, `1.0.0.pre < 1.0.0` in Ruby. A wrong comparator silently turns a
//! vulnerable version into a clean one (or the reverse), so every comparator
//! here refuses — returns `None` — on input it does not understand, and the
//! caller then does not match at all rather than guess.

use std::cmp::Ordering;

use super::Ecosystem;

/// Compare two versions under `eco`'s rules; `None` when either does not
/// parse as a version of that ecosystem.
pub fn compare(eco: Ecosystem, a: &str, b: &str) -> Option<Ordering> {
    match eco {
        Ecosystem::Npm | Ecosystem::CratesIo => Some(semver_of(a)?.cmp_precedence(&semver_of(b)?)),
        Ecosystem::Go => Some(go_of(a)?.cmp_precedence(&go_of(b)?)),
        Ecosystem::PyPI => Some(pep440_of(a)?.cmp(&pep440_of(b)?)),
        Ecosystem::RubyGems => Some(compare_gem(&gem_of(a)?, &gem_of(b)?)),
        Ecosystem::Packagist => Some(composer_of(a)?.cmp(&composer_of(b)?)),
    }
}

/// Whether `v` parses as a version of `eco`.
pub fn parses(eco: Ecosystem, v: &str) -> bool {
    compare(eco, v, v).is_some()
}

/// SemVer, tolerating the `v`/`=` prefixes npm accepts.
fn semver_of(v: &str) -> Option<semver::Version> {
    let v = v.trim();
    let v = v.strip_prefix('=').unwrap_or(v);
    let v = v.strip_prefix('v').unwrap_or(v);
    semver::Version::parse(v).ok()
}

/// Go module versions: SemVer with a `v`, where `+incompatible` marks a
/// pre-modules major and carries no ordering. Pseudo-versions
/// (`v0.0.0-20210101000000-abcdef123456`) are SemVer prereleases and order
/// correctly as such.
fn go_of(v: &str) -> Option<semver::Version> {
    let v = v.trim();
    semver_of(v.strip_suffix("+incompatible").unwrap_or(v))
}

fn pep440_of(v: &str) -> Option<pep440_rs::Version> {
    v.trim().parse().ok()
}

/// One segment of a RubyGems version.
#[derive(Debug, Clone, PartialEq, Eq)]
enum GemSeg {
    Num(u64),
    Str(String),
}

/// Split a gem version into segments the way `Gem::Version` does: on `.`,
/// and between runs of digits and letters (`1.0.rc1` → `1 0 rc 1`). A `-`
/// means a prerelease (`1.0-rc1` is `1.0.pre.rc1`).
fn gem_of(v: &str) -> Option<Vec<GemSeg>> {
    let v = v.trim();
    if !v.starts_with(|c: char| c.is_ascii_digit())
        || !v
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    {
        return None;
    }
    let v = v.replace('-', ".pre.");
    let mut segs = Vec::new();
    for part in v.split('.') {
        if part.is_empty() {
            return None;
        }
        let mut rest = part;
        while !rest.is_empty() {
            let digit = rest.starts_with(|c: char| c.is_ascii_digit());
            let end = rest
                .find(|c: char| c.is_ascii_digit() != digit)
                .unwrap_or(rest.len());
            let (run, tail) = rest.split_at(end);
            segs.push(if digit {
                GemSeg::Num(run.parse().ok()?)
            } else {
                GemSeg::Str(run.to_string())
            });
            rest = tail;
        }
    }
    Some(segs)
}

/// `Gem::Version#<=>`: missing segments count as 0, and a string segment
/// (a prerelease marker) sorts before any number.
fn compare_gem(a: &[GemSeg], b: &[GemSeg]) -> Ordering {
    let zero = GemSeg::Num(0);
    for i in 0..a.len().max(b.len()) {
        let (x, y) = (a.get(i).unwrap_or(&zero), b.get(i).unwrap_or(&zero));
        let o = match (x, y) {
            (GemSeg::Num(x), GemSeg::Num(y)) => x.cmp(y),
            (GemSeg::Str(x), GemSeg::Str(y)) => x.cmp(y),
            (GemSeg::Str(_), GemSeg::Num(_)) => Ordering::Less,
            (GemSeg::Num(_), GemSeg::Str(_)) => Ordering::Greater,
        };
        if o != Ordering::Equal {
            return o;
        }
    }
    Ordering::Equal
}

/// A Composer version normalized for ordering: four numeric parts, then a
/// stability rank (`dev < alpha < beta < RC < stable < patch`) and its
/// number. Branch versions (`dev-main`) are not versions and do not parse.
fn composer_of(v: &str) -> Option<([u64; 4], u8, u64)> {
    let v = v.trim();
    let v = v.strip_prefix(['v', 'V']).unwrap_or(v);
    let split = v
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(v.len());
    let (nums, suffix) = v.split_at(split);
    let nums = nums.strip_suffix('.').unwrap_or(nums);
    let mut parts = [0u64; 4];
    let mut count = 0;
    for p in nums.split('.') {
        if count == 4 {
            return None;
        }
        parts[count] = p.parse().ok()?;
        count += 1;
    }
    let suffix = suffix
        .trim_start_matches(['-', '_', '.', '+'])
        .to_ascii_lowercase();
    if suffix.is_empty() {
        return Some((parts, 4, 0));
    }
    let (label_end, rank) = [
        ("stable", 4),
        ("patch", 5),
        ("alpha", 1),
        ("beta", 2),
        ("dev", 0),
        ("rc", 3),
        ("pl", 5),
        ("a", 1),
        ("b", 2),
        ("p", 5),
    ]
    .into_iter()
    .find_map(|(label, rank)| suffix.starts_with(label).then_some((label.len(), rank)))?;
    let n = suffix[label_end..].trim_start_matches('.');
    let n = if n.is_empty() { 0 } else { n.parse().ok()? };
    Some((parts, rank, n))
}

#[cfg(test)]
mod tests {
    use super::*;
    use Ordering::*;

    fn cmp(eco: Ecosystem, a: &str, b: &str) -> Option<Ordering> {
        compare(eco, a, b)
    }

    #[test]
    fn npm_orders_semver_with_prereleases() {
        assert_eq!(cmp(Ecosystem::Npm, "1.2.3-beta.1", "1.2.3"), Some(Less));
        assert_eq!(cmp(Ecosystem::Npm, "v1.0.0", "1.0.0"), Some(Equal));
        assert_eq!(cmp(Ecosystem::Npm, "=1.0.0", "1.0.0"), Some(Equal));
        assert_eq!(cmp(Ecosystem::Npm, "1.2.3+build.5", "1.2.3"), Some(Equal));
        assert_eq!(cmp(Ecosystem::Npm, "latest", "1.0.0"), None);
        assert!(!parses(Ecosystem::Npm, "file:../local"));
    }

    #[test]
    fn crates_orders_numerically() {
        assert_eq!(cmp(Ecosystem::CratesIo, "0.10.0", "0.9.9"), Some(Greater));
    }

    #[test]
    fn go_handles_pseudo_versions_and_incompatible() {
        assert_eq!(
            cmp(
                Ecosystem::Go,
                "v0.0.0-20210101000000-abcdef123456",
                "v0.1.0"
            ),
            Some(Less)
        );
        assert_eq!(
            cmp(Ecosystem::Go, "v2.0.0+incompatible", "2.0.0"),
            Some(Equal)
        );
    }

    #[test]
    fn pypi_follows_pep440() {
        assert_eq!(cmp(Ecosystem::PyPI, "1.0.dev1", "1.0a1"), Some(Less));
        assert_eq!(cmp(Ecosystem::PyPI, "1.0a1", "1.0"), Some(Less));
        assert_eq!(cmp(Ecosystem::PyPI, "1.0", "1.0.post1"), Some(Less));
        assert_eq!(cmp(Ecosystem::PyPI, "1!0.1", "2.0"), Some(Greater));
        assert_eq!(cmp(Ecosystem::PyPI, "1.0", "1.0.0"), Some(Equal));
        assert_eq!(cmp(Ecosystem::PyPI, "not a version", "1.0"), None);
    }

    #[test]
    fn rubygems_prereleases_sort_first() {
        assert_eq!(cmp(Ecosystem::RubyGems, "1.0.0.pre", "1.0.0"), Some(Less));
        assert_eq!(cmp(Ecosystem::RubyGems, "1.10", "1.9"), Some(Greater));
        assert_eq!(
            cmp(Ecosystem::RubyGems, "1.0.0.rc1", "1.0.0.beta2"),
            Some(Greater)
        );
        assert_eq!(cmp(Ecosystem::RubyGems, "1.0", "1.0.0"), Some(Equal));
        assert_eq!(cmp(Ecosystem::RubyGems, "0", "0.0.1"), Some(Less));
    }

    #[test]
    fn packagist_orders_stability_suffixes() {
        assert_eq!(cmp(Ecosystem::Packagist, "v2.0.0-RC1", "2.0.0"), Some(Less));
        assert_eq!(
            cmp(Ecosystem::Packagist, "2.0.0-beta", "2.0.0-RC1"),
            Some(Less)
        );
        assert_eq!(
            cmp(Ecosystem::Packagist, "2.0.0-alpha2", "2.0.0-beta1"),
            Some(Less)
        );
        assert_eq!(
            cmp(Ecosystem::Packagist, "2.0.0", "2.0.0-patch1"),
            Some(Less)
        );
        assert_eq!(cmp(Ecosystem::Packagist, "2.0", "2.0.0.0"), Some(Equal));
        assert_eq!(cmp(Ecosystem::Packagist, "dev-main", "2.0.0"), None);
    }
}
