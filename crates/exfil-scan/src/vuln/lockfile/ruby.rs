//! Ruby: `Gemfile.lock`.

use super::Parsed;
use crate::vuln::Ecosystem;

/// `Gemfile.lock`: the `GEM` section's `specs:` entries (four spaces in).
/// `GIT` and `PATH` sections are not rubygems.org versions.
pub(super) fn gemfile_lock(content: &str) -> Parsed {
    let mut out = Parsed::default();
    let mut in_gem = false;
    for (i, raw) in content.lines().enumerate() {
        if !raw.starts_with(' ') {
            in_gem = raw.trim_end() == "GEM";
            continue;
        }
        // Specs are exactly four spaces in; their own dependencies are six.
        if !in_gem || !raw.starts_with("    ") || raw.starts_with("     ") {
            continue;
        }
        let Some((name, rest)) = raw.trim().split_once(" (") else {
            continue;
        };
        let version = rest.trim_end_matches(')');
        // A platform-specific gem appends its platform: `1.15.0-x86_64-linux`.
        let version = match version.split_once('-') {
            Some((v, platform)) if platform.starts_with(|c: char| c.is_ascii_alphabetic()) => v,
            _ => version,
        };
        out.push(Ecosystem::RubyGems, name, version, i as u32 + 1);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::super::testutil::entries;
    use super::*;

    #[test]
    fn gem_specs_with_platforms() {
        let lock = "GIT\n  remote: https://github.com/x/y.git\n  specs:\n    y (0.1.0)\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.2.3)\n    nokogiri (1.15.0-x86_64-linux)\n      racc (~> 1.4)\n    rails (7.0.0)\n\nPLATFORMS\n  x86_64-linux\n\nDEPENDENCIES\n  rails\n";
        let p = gemfile_lock(lock);
        assert_eq!(
            entries(&p),
            vec!["nokogiri@1.15.0:10", "rack@2.2.3:9", "rails@7.0.0:12"]
        );
    }
}
