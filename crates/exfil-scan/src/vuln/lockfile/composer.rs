//! PHP: `composer.lock`.

use anyhow::{Context, Result};

use super::{Lines, Parsed};
use crate::vuln::Ecosystem;

/// `composer.lock`: `packages` and `packages-dev`. Branch versions
/// (`dev-main`) are not releases and are skipped.
pub(super) fn composer_lock(content: &str) -> Result<Parsed> {
    let json: serde_json::Value =
        serde_json::from_str(content).context("composer.lock is not valid JSON")?;
    let mut out = Parsed::default();
    let lines = Lines::new(content);
    let mut cursor = 0;
    for section in ["packages", "packages-dev"] {
        for pkg in json
            .get(section)
            .and_then(|s| s.as_array())
            .into_iter()
            .flatten()
        {
            let name = pkg.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let version = pkg.get("version").and_then(|v| v.as_str()).unwrap_or("");
            cursor = lines.after(&format!("\"name\": \"{name}\""), cursor);
            // Branch checkouts (`dev-main`, `2.x-dev`) are not releases.
            if version.starts_with("dev-") || version.ends_with("-dev") {
                out.skipped += 1;
            } else {
                out.push(Ecosystem::Packagist, name, version, cursor);
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::super::testutil::entries;
    use super::*;

    #[test]
    fn packages_and_dev_packages() {
        let lock = r#"{
    "packages": [
        {
            "name": "symfony/http-kernel",
            "version": "v5.4.0"
        },
        {
            "name": "acme/fork",
            "version": "dev-main"
        }
    ],
    "packages-dev": [
        {
            "name": "phpunit/phpunit",
            "version": "9.5.0"
        }
    ]
}"#;
        let p = composer_lock(lock).unwrap();
        assert_eq!(
            entries(&p),
            vec!["phpunit/phpunit@9.5.0:14", "symfony/http-kernel@v5.4.0:4"]
        );
        assert_eq!(p.skipped, 1);
    }
}
