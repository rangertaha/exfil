//! Version ordering per ecosystem.
//!
//! OSV ranges are only meaningful under the ordering of the ecosystem they
//! were published for: `1.0a1 < 1.0` in Python, `1.0.0-alpha < 1.0.0` in
//! npm, `1.0.0.pre < 1.0.0` in Ruby. A wrong comparator turns a vulnerable
//! version into a clean one (or the reverse), so every comparator here
//! returns `None` on input it does not understand and the caller skips the
//! match instead of guessing.

use std::cmp::Ordering;

use super::Ecosystem;

/// Compare two versions under `eco`'s rules; `None` when either does not
/// parse as a version of that ecosystem.
pub fn compare(eco: Ecosystem, a: &str, b: &str) -> Option<Ordering> {
    Some(Version::parse(eco, a)?.order(&Version::parse(eco, b)?))
}

/// A version parsed under one ecosystem's rules, so a package's version is
/// parsed once and then compared against every advisory event.
#[derive(Debug, Clone)]
pub(crate) enum Version {
    Semver(semver::Version),
    /// pub's SemVer, where build metadata takes part in ordering.
    Pub(semver::Version),
    Pep440(pep440_rs::Version),
    Gem(Vec<GemSeg>),
    Composer(([u64; 4], u8, u64)),
    NuGet(([u64; 4], Vec<NuGetPre>)),
    Maven(MvnItem),
    Dpkg(String),
    Apk(String),
    Rpm(String),
}

impl Version {
    /// Parse `v` as a version of `eco`; `None` when it isn't one.
    pub fn parse(eco: Ecosystem, v: &str) -> Option<Self> {
        Some(match eco {
            Ecosystem::Npm | Ecosystem::CratesIo => Self::Semver(semver_of(v)?),
            Ecosystem::Go => Self::Semver(go_of(v)?),
            Ecosystem::Hex => Self::Semver(semver_of(v)?),
            Ecosystem::Pub => Self::Pub(semver_of(v)?),
            Ecosystem::PyPI => Self::Pep440(pep440_of(v)?),
            Ecosystem::RubyGems => Self::Gem(gem_canonical(&gem_of(v)?)),
            Ecosystem::Packagist => Self::Composer(composer_of(v)?),
            Ecosystem::NuGet => Self::NuGet(nuget_of(v)?),
            Ecosystem::Maven => Self::Maven(parse_maven(nonempty(v)?)),
            Ecosystem::Debian | Ecosystem::Ubuntu => Self::Dpkg(nonempty(v)?.to_string()),
            Ecosystem::Alpine => Self::Apk(nonempty(v)?.to_string()),
            Ecosystem::RockyLinux | Ecosystem::AlmaLinux | Ecosystem::RedHat => {
                Self::Rpm(nonempty(v)?.to_string())
            }
        })
    }

    /// Order two versions parsed under the same ecosystem. Versions from
    /// different ecosystems never compare equal.
    pub fn order(&self, other: &Self) -> Ordering {
        use Version::*;
        match (self, other) {
            (Semver(a), Semver(b)) => a.cmp_precedence(b),
            (Pub(a), Pub(b)) => a.cmp(b),
            (Pep440(a), Pep440(b)) => a.cmp(b),
            (Gem(a), Gem(b)) => compare_gem(a, b),
            (Composer(a), Composer(b)) => a.cmp(b),
            (NuGet(a), NuGet(b)) => compare_nuget(a, b),
            (Maven(a), Maven(b)) => mvn_item_cmp(a, Some(b)),
            (Dpkg(a), Dpkg(b)) => compare_dpkg(a, b),
            (Apk(a), Apk(b)) => compare_apk(a, b),
            (Rpm(a), Rpm(b)) => compare_rpm(a, b),
            _ => Ordering::Less,
        }
    }
}

/// OS package versions are free-form strings their own rules always order;
/// only an empty one is meaningless.
fn nonempty(v: &str) -> Option<&str> {
    let v = v.trim();
    (!v.is_empty()).then_some(v)
}

/// dpkg ordering (Debian Policy 5.6.12): `[epoch:]upstream[-revision]`,
/// compared epoch, then upstream, then revision.
fn compare_dpkg(a: &str, b: &str) -> Ordering {
    fn split(v: &str) -> (u64, &str, &str) {
        let (epoch, rest) = match v.split_once(':') {
            Some((e, r)) if e.chars().all(|c| c.is_ascii_digit()) => (e.parse().unwrap_or(0), r),
            _ => (0, v),
        };
        match rest.rsplit_once('-') {
            Some((up, rev)) => (epoch, up, rev),
            None => (epoch, rest, ""),
        }
    }
    let (ea, ua, ra) = split(a);
    let (eb, ub, rb) = split(b);
    ea.cmp(&eb)
        .then_with(|| dpkg_part(ua, ub))
        .then_with(|| dpkg_part(ra, rb))
}

/// One dpkg version part: alternating non-digit and digit runs. In the
/// non-digit runs `~` sorts before everything (even the end), then the end,
/// then letters, then other characters; digit runs compare numerically.
fn dpkg_part(a: &str, b: &str) -> Ordering {
    fn order(c: Option<u8>) -> i32 {
        match c {
            Some(b'~') => -1,
            None => 0,
            Some(c) if c.is_ascii_digit() => 0,
            Some(c) if c.is_ascii_alphabetic() => c as i32,
            Some(c) => c as i32 + 256,
        }
    }
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let (mut i, mut j) = (0, 0);
    while i < a.len() || j < b.len() {
        // Non-digit prefix.
        while (i < a.len() && !a[i].is_ascii_digit()) || (j < b.len() && !b[j].is_ascii_digit()) {
            let ca = order(a.get(i).copied().filter(|c| !c.is_ascii_digit()));
            let cb = order(b.get(j).copied().filter(|c| !c.is_ascii_digit()));
            if ca != cb {
                return ca.cmp(&cb);
            }
            if i < a.len() && !a[i].is_ascii_digit() {
                i += 1;
            }
            if j < b.len() && !b[j].is_ascii_digit() {
                j += 1;
            }
        }
        // Digit run.
        let si = i;
        while i < a.len() && a[i].is_ascii_digit() {
            i += 1;
        }
        let sj = j;
        while j < b.len() && b[j].is_ascii_digit() {
            j += 1;
        }
        let o = cmp_digits(&a[si..i], &b[sj..j]);
        if o != Ordering::Equal {
            return o;
        }
    }
    Ordering::Equal
}

/// Compare two ASCII digit runs numerically, without overflow (an empty run
/// is zero).
fn cmp_digits(a: &[u8], b: &[u8]) -> Ordering {
    let trim = |d: &[u8]| {
        let k = d.iter().position(|c| *c != b'0').unwrap_or(d.len());
        d[k..].to_vec()
    };
    let (a, b) = (trim(a), trim(b));
    a.len().cmp(&b.len()).then_with(|| a.cmp(&b))
}

/// apk ordering (apk-tools `version.c`): dot-separated numbers, an optional
/// letter, `_suffix[N]` tokens, then `-rN`.
fn compare_apk(a: &str, b: &str) -> Ordering {
    #[derive(PartialEq, Eq, PartialOrd, Ord, Debug)]
    enum Tok {
        // Ordered so `derive(Ord)` gives apk's precedence at a token boundary.
        // apk-tools: when token kinds differ, a pre-release suffix is lowest,
        // then the end, `-rN`, a post-release suffix, a letter, a number.
        PreSuffix(u8, Vec<u8>), // _alpha/_beta/_pre/_rc
        End,
        Revision(Vec<u8>),
        PostSuffix(u8, Vec<u8>), // _cvs/_svn/_git/_hg/_p
        Letter(u8),
        // A number after a dot that starts with zeros, which apk reads as a
        // fraction: `05` is -1 (one zero) then 5, so `1.05` < `1.1`.
        Zeros(usize),
        Num(Vec<u8>),
    }
    fn digits(s: &[u8], i: &mut usize) -> Vec<u8> {
        let st = *i;
        while *i < s.len() && s[*i].is_ascii_digit() {
            *i += 1;
        }
        let d = &s[st..*i];
        let k = d.iter().position(|c| *c != b'0').unwrap_or(d.len());
        d[k..].to_vec()
    }
    fn toks(v: &str) -> Vec<Tok> {
        let s = v.as_bytes();
        let mut out = Vec::new();
        let mut i = 0;
        let mut after_dot = false;
        while i < s.len() {
            let c = s[i];
            if c.is_ascii_digit() {
                if after_dot && c == b'0' {
                    let st = i;
                    while i < s.len() && s[i] == b'0' {
                        i += 1;
                    }
                    out.push(Tok::Zeros(i - st));
                    if i < s.len() && s[i].is_ascii_digit() {
                        out.push(Tok::Num(digits(s, &mut i)));
                    }
                } else {
                    out.push(Tok::Num(digits(s, &mut i)));
                }
                after_dot = false;
                continue;
            }
            after_dot = c == b'.';
            if c == b'.' {
                i += 1;
            } else if c.is_ascii_alphabetic() {
                out.push(Tok::Letter(c));
                i += 1;
            } else if c == b'_' {
                i += 1;
                let st = i;
                while i < s.len() && s[i].is_ascii_alphabetic() {
                    i += 1;
                }
                let name = &v[st..i];
                let n = digits(s, &mut i);
                let pre = ["alpha", "beta", "pre", "rc"]
                    .iter()
                    .position(|x| *x == name);
                let post = ["cvs", "svn", "git", "hg", "p"]
                    .iter()
                    .position(|x| *x == name);
                match (pre, post) {
                    (Some(p), _) => out.push(Tok::PreSuffix(p as u8, n)),
                    (_, Some(p)) => out.push(Tok::PostSuffix(p as u8, n)),
                    _ => out.push(Tok::PostSuffix(9, n)),
                }
            } else if c == b'-' && s.get(i + 1) == Some(&b'r') {
                i += 2;
                out.push(Tok::Revision(digits(s, &mut i)));
            } else {
                i += 1;
            }
        }
        out
    }
    fn cmp_tok(a: &Tok, b: &Tok) -> Ordering {
        match (a, b) {
            (Tok::Num(x), Tok::Num(y)) | (Tok::Revision(x), Tok::Revision(y)) => cmp_digits(x, y),
            // -x against -y: more zeros is the smaller number.
            (Tok::Zeros(x), Tok::Zeros(y)) => y.cmp(x),
            (Tok::Zeros(_), Tok::Num(_)) => Ordering::Less,
            (Tok::Num(_), Tok::Zeros(_)) => Ordering::Greater,
            (Tok::PreSuffix(p, x), Tok::PreSuffix(q, y))
            | (Tok::PostSuffix(p, x), Tok::PostSuffix(q, y)) => {
                p.cmp(q).then_with(|| cmp_digits(x, y))
            }
            _ => a.cmp(b),
        }
    }
    let (ta, tb) = (toks(a), toks(b));
    for k in 0..ta.len().max(tb.len()) {
        let x = ta.get(k).unwrap_or(&Tok::End);
        let y = tb.get(k).unwrap_or(&Tok::End);
        let o = cmp_tok(x, y);
        if o != Ordering::Equal {
            return o;
        }
    }
    Ordering::Equal
}

/// rpm EVR ordering: a missing epoch is 0, then `rpmvercmp` on version and
/// on release.
fn compare_rpm(a: &str, b: &str) -> Ordering {
    fn split(v: &str) -> (u64, &str, &str) {
        let (epoch, rest) = match v.split_once(':') {
            Some((e, r)) if e.chars().all(|c| c.is_ascii_digit()) => (e.parse().unwrap_or(0), r),
            _ => (0, v),
        };
        match rest.rsplit_once('-') {
            Some((ver, rel)) => (epoch, ver, rel),
            None => (epoch, rest, ""),
        }
    }
    let (ea, va, ra) = split(a);
    let (eb, vb, rb) = split(b);
    ea.cmp(&eb)
        .then_with(|| rpmvercmp(va, vb))
        .then_with(|| rpmvercmp(ra, rb))
}

/// rpm's `rpmvercmp`: alphanumeric segments; `~` sorts below everything
/// including the end, `^` above the end but below any other segment;
/// numeric segments beat alphabetic ones.
fn rpmvercmp(a: &str, b: &str) -> Ordering {
    if a == b {
        return Ordering::Equal;
    }
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let (mut i, mut j) = (0, 0);
    loop {
        while i < a.len() && !a[i].is_ascii_alphanumeric() && a[i] != b'~' && a[i] != b'^' {
            i += 1;
        }
        while j < b.len() && !b[j].is_ascii_alphanumeric() && b[j] != b'~' && b[j] != b'^' {
            j += 1;
        }
        // Tilde: sorts before anything, even the end.
        let (ta, tb) = (a.get(i) == Some(&b'~'), b.get(j) == Some(&b'~'));
        if ta || tb {
            if !ta {
                return Ordering::Greater;
            }
            if !tb {
                return Ordering::Less;
            }
            i += 1;
            j += 1;
            continue;
        }
        // Caret: sorts after the end, before any other segment.
        let (ca, cb) = (a.get(i) == Some(&b'^'), b.get(j) == Some(&b'^'));
        if ca || cb {
            if i >= a.len() {
                return Ordering::Less;
            }
            if j >= b.len() {
                return Ordering::Greater;
            }
            if !ca {
                return Ordering::Greater;
            }
            if !cb {
                return Ordering::Less;
            }
            i += 1;
            j += 1;
            continue;
        }
        if i >= a.len() || j >= b.len() {
            break;
        }
        let numeric = a[i].is_ascii_digit();
        let take = |s: &[u8], k: &mut usize| {
            let st = *k;
            while *k < s.len()
                && if numeric {
                    s[*k].is_ascii_digit()
                } else {
                    s[*k].is_ascii_alphabetic()
                }
            {
                *k += 1;
            }
            st
        };
        let si = take(a, &mut i);
        let sj = take(b, &mut j);
        if sj == j {
            // b's segment is of the other kind: numeric beats alphabetic.
            return if numeric {
                Ordering::Greater
            } else {
                Ordering::Less
            };
        }
        let o = if numeric {
            cmp_digits(&a[si..i], &b[sj..j])
        } else {
            a[si..i].cmp(&b[sj..j])
        };
        if o != Ordering::Equal {
            return o;
        }
    }
    match (i >= a.len(), j >= b.len()) {
        (true, true) => Ordering::Equal,
        (true, false) => Ordering::Less,
        _ => Ordering::Greater,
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

/// A PEP 440 version without its local label: `2.0.0+cu118` is a build of
/// `2.0.0`, and is affected exactly when `2.0.0` is.
fn pep440_of(v: &str) -> Option<pep440_rs::Version> {
    v.trim()
        .parse::<pep440_rs::Version>()
        .ok()
        .map(|v| v.without_local())
}

/// One segment of a RubyGems version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum GemSeg {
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

/// `Gem::Version#canonical_segments`: the release part (before the first
/// string segment) and the prerelease part, each without trailing zeros, so
/// `3.0.0.rc1` and `3.0.rc1` are the same version.
fn gem_canonical(v: &[GemSeg]) -> Vec<GemSeg> {
    let split = v
        .iter()
        .position(|s| matches!(s, GemSeg::Str(_)))
        .unwrap_or(v.len());
    let trim = |part: &[GemSeg]| {
        let keep = part
            .iter()
            .rposition(|s| !matches!(s, GemSeg::Num(0)))
            .map_or(0, |i| i + 1);
        part[..keep].to_vec()
    };
    let mut out = trim(&v[..split]);
    out.extend(trim(&v[split..]));
    out
}

/// `Gem::Version#<=>`: missing segments count as 0, and a string segment
/// (a prerelease marker) sorts before any number.
/// Both sides must already be canonical (see [`gem_canonical`]).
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
    for (i, p) in nums.split('.').enumerate() {
        *parts.get_mut(i)? = p.parse().ok()?;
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

/// One dot-separated identifier of a NuGet prerelease label.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum NuGetPre {
    Num(u64),
    Str(String),
}

/// A NuGet version normalized for ordering (`NuGetVersion` semantics): up to
/// four numeric release parts (missing ones count as 0), then a prerelease
/// label as dot-separated identifiers. Build metadata (`+sha`) carries no
/// ordering and is dropped. Prerelease identifiers compare case-insensitively,
/// numeric ones numerically, and a numeric identifier sorts before an
/// alphanumeric one (SemVer).
fn nuget_of(v: &str) -> Option<([u64; 4], Vec<NuGetPre>)> {
    let v = v.trim();
    let v = v.strip_prefix(['v', 'V']).unwrap_or(v);
    let v = v.split('+').next().unwrap_or(v); // drop build metadata
    let (release, pre) = match v.split_once('-') {
        Some((r, p)) => (r, Some(p)),
        None => (v, None),
    };
    let mut parts = [0u64; 4];
    let mut count = 0;
    for (i, p) in release.split('.').enumerate() {
        *parts.get_mut(i)? = p.parse().ok()?; // >4 parts → None
        count = i + 1;
    }
    if count == 0 {
        return None;
    }
    let pre = match pre {
        None => Vec::new(),
        Some(p) => {
            let mut out = Vec::new();
            for id in p.split('.') {
                // `1.0.0-*` floats to the newest prerelease; it isn't one.
                if id.is_empty() || !id.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-') {
                    return None;
                }
                out.push(if id.bytes().all(|c| c.is_ascii_digit()) {
                    NuGetPre::Num(id.parse().ok()?)
                } else {
                    NuGetPre::Str(id.to_ascii_lowercase())
                });
            }
            out
        }
    };
    Some((parts, pre))
}

/// `NuGetVersion` ordering: release parts first, then a version with no
/// prerelease outranks one with a prerelease, then identifier by identifier.
fn compare_nuget(a: &([u64; 4], Vec<NuGetPre>), b: &([u64; 4], Vec<NuGetPre>)) -> Ordering {
    a.0.cmp(&b.0).then_with(|| compare_nuget_pre(&a.1, &b.1))
}

fn compare_nuget_pre(a: &[NuGetPre], b: &[NuGetPre]) -> Ordering {
    match (a.is_empty(), b.is_empty()) {
        (true, true) => return Ordering::Equal,
        (true, false) => return Ordering::Greater, // release > prerelease
        (false, true) => return Ordering::Less,
        (false, false) => {}
    }
    for (x, y) in a.iter().zip(b) {
        let o = match (x, y) {
            (NuGetPre::Num(x), NuGetPre::Num(y)) => x.cmp(y),
            (NuGetPre::Str(x), NuGetPre::Str(y)) => x.cmp(y),
            (NuGetPre::Num(_), NuGetPre::Str(_)) => Ordering::Less,
            (NuGetPre::Str(_), NuGetPre::Num(_)) => Ordering::Greater,
        };
        if o != Ordering::Equal {
            return o;
        }
    }
    a.len().cmp(&b.len())
}

/// One token of a Maven version, as Apache Maven's `ComparableVersion` models
/// it: a non-negative integer, a qualifier string, or a nested list. `-`, and
/// any digit↔letter transition, begins a nested list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum MvnItem {
    /// Digits, leading zeros stripped; `""` is zero.
    Int(String),
    /// The qualifier after alias folding; `""` is the release qualifier.
    Str(String),
    List(Vec<MvnItem>),
}

impl MvnItem {
    /// Maven's `isNull`: a zero integer, the release qualifier, or an empty
    /// list. A shorter version is padded with it, so `1 == 1.0`.
    fn is_null(&self) -> bool {
        match self {
            MvnItem::Int(d) => d.is_empty(),
            MvnItem::Str(q) => q.is_empty(),
            MvnItem::List(l) => l.is_empty(),
        }
    }
}

/// Fold Maven's qualifier aliases and short forms. A single `a`/`b`/`m` that
/// was followed by a digit means alpha/beta/milestone; `ga`/`final`/`release`
/// are the release qualifier (`""`); `cr` is `rc`.
fn mvn_qualifier(value: &str, followed_by_digit: bool) -> String {
    let value = if followed_by_digit && value.len() == 1 {
        match value {
            "a" => "alpha",
            "b" => "beta",
            "m" => "milestone",
            other => other,
        }
    } else {
        value
    };
    match value {
        "ga" | "final" | "release" => "",
        "cr" => "rc",
        other => other,
    }
    .to_string()
}

/// A qualifier's sort key: its index among the known qualifiers (so
/// `alpha < beta < milestone < rc < snapshot < release < sp`), or, for an
/// unknown one, a key that sorts after them all and lexicographically among
/// themselves.
fn mvn_comparable_qualifier(q: &str) -> String {
    const QUALIFIERS: [&str; 7] = ["alpha", "beta", "milestone", "rc", "snapshot", "", "sp"];
    match QUALIFIERS.iter().position(|&x| x == q) {
        Some(i) => i.to_string(),
        None => format!("{}-{}", QUALIFIERS.len(), q),
    }
}

/// Parse a Maven version into its (already normalized) item list.
fn parse_maven(version: &str) -> MvnItem {
    let v = version.trim().to_ascii_lowercase();
    let b = v.as_bytes();
    // A stack of open lists; a nest pushes a new one that later collapses into
    // its parent as the parent's last item (nothing is added to a parent after
    // it nests, so collapsing at the end reproduces the structure).
    let mut stack: Vec<Vec<MvnItem>> = vec![Vec::new()];
    let mut start = 0usize;
    let mut is_digit = false;
    for i in 0..b.len() {
        let c = b[i];
        if c == b'.' || c == b'-' {
            if i == start {
                stack.last_mut().unwrap().push(MvnItem::Int(String::new()));
            } else {
                stack
                    .last_mut()
                    .unwrap()
                    .push(parse_maven_item(is_digit, &v[start..i]));
            }
            start = i + 1;
            if c == b'-' {
                stack.push(Vec::new());
            }
        } else if c.is_ascii_digit() {
            if !is_digit && i > start {
                // letter → digit: close the qualifier, then nest.
                stack
                    .last_mut()
                    .unwrap()
                    .push(MvnItem::Str(mvn_qualifier(&v[start..i], true)));
                start = i;
                stack.push(Vec::new());
            }
            is_digit = true;
        } else {
            if is_digit && i > start {
                // digit → letter: close the integer, then nest.
                stack
                    .last_mut()
                    .unwrap()
                    .push(parse_maven_item(true, &v[start..i]));
                start = i;
                stack.push(Vec::new());
            }
            is_digit = false;
        }
    }
    if b.len() > start {
        stack
            .last_mut()
            .unwrap()
            .push(parse_maven_item(is_digit, &v[start..]));
    }
    while stack.len() > 1 {
        let mut child = stack.pop().unwrap();
        mvn_normalize(&mut child);
        stack.last_mut().unwrap().push(MvnItem::List(child));
    }
    let mut root = stack.pop().unwrap();
    mvn_normalize(&mut root);
    MvnItem::List(root)
}

fn parse_maven_item(is_digit: bool, s: &str) -> MvnItem {
    if is_digit {
        MvnItem::Int(s.trim_start_matches('0').to_string())
    } else {
        MvnItem::Str(mvn_qualifier(s, false))
    }
}

/// Drop trailing null items (so `1.0.0` == `1`), skipping over a trailing
/// non-null nested list (so `1.0-alpha` == `1-alpha`).
fn mvn_normalize(items: &mut Vec<MvnItem>) {
    let mut i = items.len();
    while i > 0 {
        i -= 1;
        if items[i].is_null() {
            items.remove(i);
        } else if !matches!(items[i], MvnItem::List(_)) {
            break;
        }
    }
}

/// Compare one item to another (or to an absent item, `None`, which a shorter
/// list is padded with). Across kinds: integer > list > string.
fn mvn_item_cmp(a: &MvnItem, b: Option<&MvnItem>) -> Ordering {
    match a {
        MvnItem::Int(x) => match b {
            None => {
                if x.is_empty() {
                    Ordering::Equal
                } else {
                    Ordering::Greater
                }
            }
            Some(MvnItem::Int(y)) => mvn_int_cmp(x, y),
            Some(_) => Ordering::Greater,
        },
        MvnItem::Str(x) => match b {
            None => mvn_comparable_qualifier(x).cmp(&mvn_comparable_qualifier("")),
            Some(MvnItem::Str(y)) => mvn_comparable_qualifier(x).cmp(&mvn_comparable_qualifier(y)),
            Some(_) => Ordering::Less,
        },
        MvnItem::List(x) => match b {
            None => x.first().map_or(Ordering::Equal, |f| mvn_item_cmp(f, None)),
            Some(MvnItem::List(y)) => mvn_list_cmp(x, y),
            Some(MvnItem::Int(_)) => Ordering::Less,
            Some(MvnItem::Str(_)) => Ordering::Greater,
        },
    }
}

/// Compare two canonical (no leading zeros) decimal integers.
fn mvn_int_cmp(a: &str, b: &str) -> Ordering {
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

fn mvn_list_cmp(a: &[MvnItem], b: &[MvnItem]) -> Ordering {
    for i in 0..a.len().max(b.len()) {
        let o = match a.get(i) {
            Some(l) => mvn_item_cmp(l, b.get(i)),
            // Left absent: compare the right item to null and invert.
            None => mvn_item_cmp(b.get(i).unwrap(), None).reverse(),
        };
        if o != Ordering::Equal {
            return o;
        }
    }
    Ordering::Equal
}

#[cfg(test)]
mod tests {
    use super::*;
    use Ordering::*;

    fn cmp(eco: Ecosystem, a: &str, b: &str) -> Option<Ordering> {
        compare(eco, a, b)
    }

    #[test]
    fn pub_orders_build_metadata_and_hex_ignores_it() {
        use Ordering::*;
        assert_eq!(cmp(Ecosystem::Pub, "1.0.0", "1.0.0+1"), Some(Less));
        assert_eq!(cmp(Ecosystem::Pub, "1.0.0-dev", "1.0.0"), Some(Less));
        assert_eq!(cmp(Ecosystem::Hex, "1.0.0", "1.0.0+build"), Some(Equal));
        assert_eq!(cmp(Ecosystem::Hex, "1.10.0", "1.9.0"), Some(Greater));
        assert_eq!(cmp(Ecosystem::Hex, "1.0", "1.0.0"), None);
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
        // Ruby compares canonical segments: trailing zeros drop from the
        // release part before a prerelease is compared.
        assert_eq!(cmp(Ecosystem::RubyGems, "3.0.0.rc1", "3.0.rc2"), Some(Less));
        assert_eq!(
            cmp(Ecosystem::RubyGems, "3.0.rc1", "3.0.0.rc1"),
            Some(Equal)
        );
        assert_eq!(cmp(Ecosystem::RubyGems, "1.0.a.0", "1.0.a"), Some(Equal));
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

    #[test]
    fn nuget_orders_four_parts_and_prereleases() {
        let c = |a, b| cmp(Ecosystem::NuGet, a, b);
        // Prerelease sorts before its release; build metadata is ignored.
        assert_eq!(c("1.0.0-alpha", "1.0.0"), Some(Less));
        assert_eq!(c("1.0.0+sha.abc", "1.0.0"), Some(Equal));
        assert_eq!(c("1.0.0-beta+build", "1.0.0-beta"), Some(Equal));
        // Missing release parts count as zero (fourth part is NuGet-only).
        assert_eq!(c("1.0", "1.0.0.0"), Some(Equal));
        assert_eq!(c("1.0.0.1", "1.0.0"), Some(Greater));
        // Numeric release parts compare numerically, not lexically.
        assert_eq!(c("1.10.0", "1.9.0"), Some(Greater));
        // Prerelease identifiers: numeric < alphanumeric, numeric numerically,
        // fewer identifiers sort first, and comparison is case-insensitive.
        assert_eq!(c("1.0.0-alpha", "1.0.0-alpha.1"), Some(Less));
        assert_eq!(c("1.0.0-alpha.1", "1.0.0-alpha.beta"), Some(Less));
        assert_eq!(c("1.0.0-rc.2", "1.0.0-rc.10"), Some(Less));
        assert_eq!(c("1.0.0-RC.1", "1.0.0-rc.1"), Some(Equal));
        // AutoMapper 10.0.0 vs the first fixed 10.1.1.
        assert_eq!(c("10.0.0", "10.1.1"), Some(Less));
        // Floats/ranges are not versions.
        assert_eq!(c("1.0.*", "1.0.0"), None);
        assert_eq!(c("[1.0,2.0)", "1.0.0"), None);
        assert!(!parses(Ecosystem::NuGet, ""));
        assert!(!parses(Ecosystem::NuGet, "1.0.0-*"));
        assert!(parses(Ecosystem::NuGet, "1.0.0-beta-2.1"));
    }

    #[test]
    fn maven_comparable_version() {
        let c = |a, b| cmp(Ecosystem::Maven, a, b);
        // Trailing zeros and the release qualifier are not significant.
        assert_eq!(c("1", "1.0"), Some(Equal));
        assert_eq!(c("1.0", "1.0.0"), Some(Equal));
        assert_eq!(c("1.0-ga", "1.0"), Some(Equal));
        assert_eq!(c("1.0-final", "1.0"), Some(Equal));
        // Ordinary numeric ordering, big-integer safe.
        assert_eq!(c("1.0", "1.1"), Some(Less));
        assert_eq!(c("1.9", "1.10"), Some(Less));
        assert_eq!(c("1.0.1", "1.0"), Some(Greater));
        // Qualifiers sort before the release, in Maven's known order.
        assert_eq!(c("1.0-alpha-1", "1.0"), Some(Less));
        assert_eq!(c("1.0-alpha-1", "1.0-alpha-2"), Some(Less));
        assert_eq!(c("1.0-alpha-1", "1.0-beta-1"), Some(Less));
        assert_eq!(c("1.0-beta-1", "1.0-milestone-1"), Some(Less));
        assert_eq!(c("1.0-rc1", "1.0"), Some(Less));
        assert_eq!(c("1.0-cr1", "1.0-rc1"), Some(Equal));
        assert_eq!(c("1.0-snapshot", "1.0"), Some(Less));
        assert_eq!(c("1.0", "1.0-sp"), Some(Less));
        // digit/letter transitions: alpha1 == alpha-1, and numbers compare
        // numerically, not lexically.
        assert_eq!(c("1.0-alpha1", "1.0-alpha-1"), Some(Equal));
        assert_eq!(c("1-alpha2", "1-alpha10"), Some(Less));
        // A single a/b/m is the short alpha/beta/milestone only before a digit.
        assert_eq!(c("1.0a1", "1.0-alpha-1"), Some(Equal));
        assert_eq!(c("1-b2", "1-beta2"), Some(Equal));
        assert_eq!(c("1-m1", "1-milestone1"), Some(Equal));
        // A real advisory boundary: log4j-core affected < 2.17.0 fix.
        assert_eq!(c("2.14.1", "2.17.0"), Some(Less));
        assert_eq!(c("2.17.0", "2.17.0"), Some(Equal));
        // An unknown qualifier sorts after every known one.
        assert_eq!(c("1.0-sp", "1.0-foo"), Some(Less));
        assert!(!parses(Ecosystem::Maven, ""));
    }

    #[test]
    fn dpkg_ordering() {
        use std::cmp::Ordering::*;
        let c = |a, b| compare(Ecosystem::Debian, a, b);
        assert_eq!(c("1.0~rc1", "1.0"), Some(Less));
        assert_eq!(c("1:0.9", "2.0"), Some(Greater));
        assert_eq!(c("3.0.11-1~deb12u2", "3.0.13-1~deb12u1"), Some(Less));
        assert_eq!(c("1.0-1", "1.0-1"), Some(Equal));
        assert_eq!(c("1.0a", "1.0"), Some(Greater));
        assert_eq!(c("2.36-9+deb12u4", "2.36-9+deb12u10"), Some(Less));
        assert_eq!(
            compare(Ecosystem::Ubuntu, "1.0.2g-1ubuntu4.20", "1.0.2g-1ubuntu4.9"),
            Some(Greater)
        );
    }

    #[test]
    fn apk_ordering() {
        use std::cmp::Ordering::*;
        let c = |a, b| compare(Ecosystem::Alpine, a, b);
        assert_eq!(c("3.0.12-r1", "3.0.12-r2"), Some(Less));
        assert_eq!(c("1.2.3_rc1-r0", "1.2.3-r0"), Some(Less));
        assert_eq!(c("1.2.3_p1-r0", "1.2.3-r0"), Some(Greater));
        assert_eq!(c("1.1.1w-r1", "1.1.1v-r0"), Some(Greater));
        assert_eq!(c("1.10-r0", "1.9-r0"), Some(Greater));
        // A part after a dot that starts with zero is a fraction to apk.
        assert_eq!(c("1.05-r0", "1.1-r0"), Some(Less));
        assert_eq!(c("2.06", "2.1"), Some(Less));
        assert_eq!(c("1.05", "1.06"), Some(Less));
        assert_eq!(c("1.005", "1.05"), Some(Less));
        assert_eq!(c("10.03.1", "10.02.0"), Some(Greater));
        assert_eq!(c("9.1.0414-r0", "9.1.0413-r0"), Some(Greater));
        assert_eq!(c("2.0.1", "2.1.0"), Some(Less));
    }

    #[test]
    fn rpm_ordering() {
        use std::cmp::Ordering::*;
        let c = |a, b| compare(Ecosystem::RedHat, a, b);
        assert_eq!(c("3.0.7-24.el9", "1:3.0.7-25.el9_3"), Some(Less));
        assert_eq!(c("1:3.0.7-25.el9_3", "1:3.0.7-25.el9_3"), Some(Equal));
        assert_eq!(c("1.0~rc1-1", "1.0-1"), Some(Less));
        assert_eq!(c("1.0^git1-1", "1.0-1"), Some(Greater));
        assert_eq!(c("2.10-1", "2.9-1"), Some(Greater));
        assert_eq!(
            compare(Ecosystem::RockyLinux, "1.0-1.el9", "1.0-1.el9_1"),
            Some(Less)
        );
    }
}
