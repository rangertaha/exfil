//! Erlang and Elixir: `mix.lock`.

use std::sync::LazyLock;

use regex::Regex;

use super::Parsed;
use crate::vuln::Ecosystem;

/// `mix.lock`: one `"key": {:hex, :name, "version", …}` entry per line.
/// Git and path dependencies are skipped, and so are packages from a private
/// Hex organization or repository, since hex.pm advisories don't cover them.
pub(super) fn mix_lock(content: &str) -> Parsed {
    static ENTRY: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"^\s*"[^"]+"\s*:\s*\{\s*:(\w+)\s*,\s*:"?([\w.-]+)"?\s*,\s*"([^"]+)""#).unwrap()
    });
    // The repository follows the dependency list: `[...], "hexpm", "hash"}`.
    static REPO: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"\]\s*,\s*"([^"]*)"\s*,\s*"[^"]*"\s*\}"#).unwrap());
    let mut out = Parsed::default();
    for (i, line) in content.lines().enumerate() {
        let Some(c) = ENTRY.captures(line) else {
            if line.trim_start().starts_with('"') {
                out.skipped += 1;
            }
            continue;
        };
        if &c[1] != "hex" {
            out.skipped += 1;
            continue;
        }
        // Locks from before Mix 1.6 have no repository; those are hex.pm.
        let repo = REPO.captures(line).map(|r| r[1].to_string());
        if repo.is_some_and(|r| r != "hexpm") {
            out.skipped += 1;
            continue;
        }
        out.push(Ecosystem::Hex, &c[2], &c[3], i as u32 + 1);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_pm_packages_only() {
        let lock = r#"%{
  "cowboy": {:hex, :cowboy, "2.10.0", "ff9f", [:make, :rebar3], [{:cowlib, "2.12.1", [hex: :cowlib, repo: "hexpm", optional: false]}], "hexpm", "3afd"},
  "jason": {:hex, :jason, "1.4.1", "af1c", [:mix], [], "hexpm", "fbb0"},
  "plug_crypto": {:hex, :plug_crypto, "1.2.5", "918", [:mix], [], "hexpm:acme", "26"},
  "old": {:hex, :old, "0.1.0", "abc"},
  "phoenix": {:git, "https://github.com/phoenixframework/phoenix.git", "abc123", []},
}
"#;
        let p = mix_lock(lock);
        let got: Vec<_> = p
            .packages
            .iter()
            .map(|p| (p.name.as_str(), p.version.as_str(), p.line))
            .collect();
        assert_eq!(
            got,
            [
                ("cowboy", "2.10.0", 2),
                ("jason", "1.4.1", 3),
                ("old", "0.1.0", 5)
            ]
        );
        assert_eq!(p.skipped, 2);
    }
}
