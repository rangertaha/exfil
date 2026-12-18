//! Package licenses from deps.dev, for lockfiles that don't record them
//! (Cargo, Go, Python, Ruby and others). API:
//! <https://docs.deps.dev/api/v3/#getversion>.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use exfil_core::PackageRef;
use exfil_scan::license::Cache;
use serde::Deserialize;

use crate::http;

/// The API's address. `EXFIL_DEPSDEV_URL` points it elsewhere, for tests.
pub const DEFAULT_BASE: &str = "https://api.deps.dev/v3";

/// Lookups at once. deps.dev asks clients to keep it modest.
const PARALLEL: usize = 8;

/// What [`fill`] did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Looked {
    /// Packages asked about.
    pub asked: usize,
    /// Of those, how many came back with a license.
    pub found: usize,
    /// Lookups that failed. They aren't cached, so they're asked again.
    pub failed: usize,
}

/// Ask deps.dev at `base` about each of `packages` that `cache` hasn't seen
/// and has a deps.dev system, and record the answers in `cache`.
pub async fn fill(cache: &mut Cache, packages: Vec<PackageRef>, base: &str) -> Looked {
    let todo: Vec<_> = packages
        .into_iter()
        .filter(|p| !p.version.is_empty() && !cache.has(&p.purl))
        .filter_map(|p| system(&p.purl).map(|s| (s, p)))
        .collect();
    let client = http::client(Duration::from_secs(30));
    let gate = Arc::new(tokio::sync::Semaphore::new(PARALLEL));
    let mut tasks = tokio::task::JoinSet::new();
    for (system, pkg) in todo {
        let (client, base, gate) = (client.clone(), base.to_string(), gate.clone());
        tasks.spawn(async move {
            let _permit = gate.acquire_owned().await;
            let got = license(&client, &base, system, &pkg.name, &pkg.version).await;
            (pkg.purl, got)
        });
    }
    let mut looked = Looked::default();
    while let Some(done) = tasks.join_next().await {
        looked.asked += 1;
        match done {
            Ok((purl, Ok(found))) => {
                looked.found += usize::from(found.is_some());
                cache.insert(purl, found);
            }
            Ok((purl, Err(e))) => {
                looked.failed += 1;
                eprintln!("license lookup for {purl}: {e:#}");
            }
            Err(_) => looked.failed += 1,
        }
    }
    looked
}

/// The deps.dev system for a purl, or None for a type it doesn't cover (OS
/// packages, Composer, Pub, Hex).
pub fn system(purl: &str) -> Option<&'static str> {
    let ty = purl.strip_prefix("pkg:")?.split('/').next()?;
    Some(match ty {
        "npm" => "npm",
        "pypi" => "pypi",
        "cargo" => "cargo",
        "golang" => "go",
        "gem" => "rubygems",
        "maven" => "maven",
        "nuget" => "nuget",
        _ => return None,
    })
}

#[derive(Deserialize)]
struct Version {
    #[serde(default)]
    licenses: Vec<String>,
}

/// The license deps.dev has for `name` at `version` in `system`, as one SPDX
/// expression. None when it doesn't know the version or has no license for
/// it.
pub async fn license(
    client: &reqwest::Client,
    base: &str,
    system: &str,
    name: &str,
    version: &str,
) -> Result<Option<String>> {
    let url = format!(
        "{}/systems/{system}/packages/{}/versions/{}",
        base.trim_end_matches('/'),
        encode(name),
        encode(version)
    );
    let resp = client
        .get(&url)
        .send()
        .await
        .with_context(|| format!("GET {url}"))?;
    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    let resp = resp
        .error_for_status()
        .with_context(|| format!("fetch {url}"))?;
    let body = http::read_capped(resp, http::MAX_SMALL, "deps.dev version").await?;
    let v: Version = serde_json::from_slice(&body).context("decode deps.dev version")?;
    Ok(combine(&v.licenses))
}

/// deps.dev lists each license that applies; all of them do, so they join
/// with AND. "non-standard" means it found one it couldn't name.
fn combine(licenses: &[String]) -> Option<String> {
    let known: Vec<&str> = licenses
        .iter()
        .map(String::as_str)
        .filter(|l| !l.is_empty() && *l != "non-standard")
        .collect();
    match known.as_slice() {
        [] => None,
        [one] => Some(one.to_string()),
        many => Some(
            many.iter()
                .map(|l| {
                    if l.contains(' ') {
                        format!("({l})")
                    } else {
                        l.to_string()
                    }
                })
                .collect::<Vec<_>>()
                .join(" AND "),
        ),
    }
}

/// Percent-encode a path segment: package names hold `/`, `@` and `:`.
fn encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn purl_types_map_to_systems() {
        assert_eq!(system("pkg:cargo/serde@1.0.0"), Some("cargo"));
        assert_eq!(system("pkg:golang/github.com/a/b@v1.2.3"), Some("go"));
        assert_eq!(system("pkg:gem/rails@7.0.0"), Some("rubygems"));
        assert_eq!(system("pkg:deb/debian/curl@7.88.1"), None);
    }

    #[test]
    fn several_licenses_all_apply() {
        let l = |v: &[&str]| combine(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert_eq!(
            l(&["MIT OR Apache-2.0"]).as_deref(),
            Some("MIT OR Apache-2.0")
        );
        assert_eq!(
            l(&["MIT", "Apache-2.0 OR BSD-3-Clause"]).as_deref(),
            Some("MIT AND (Apache-2.0 OR BSD-3-Clause)")
        );
        assert_eq!(l(&["non-standard"]), None);
        assert_eq!(l(&[]), None);
    }

    #[test]
    fn names_are_one_path_segment() {
        assert_eq!(encode("@babel/core"), "%40babel%2Fcore");
        assert_eq!(encode("org.yaml:snakeyaml"), "org.yaml%3Asnakeyaml");
    }

    #[tokio::test]
    async fn a_version_is_looked_up_and_a_missing_one_is_none() {
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let base = format!("http://{}", server.server_addr());
        std::thread::spawn(move || {
            for req in server.incoming_requests().take(2) {
                let resp = if req.url() == "/systems/cargo/packages/serde/versions/1.0.0" {
                    tiny_http::Response::from_string(r#"{"licenses":["MIT OR Apache-2.0"]}"#)
                } else {
                    tiny_http::Response::from_string("{}").with_status_code(404)
                };
                let _ = req.respond(resp);
            }
        });
        let c = reqwest::Client::new();
        assert_eq!(
            license(&c, &base, "cargo", "serde", "1.0.0")
                .await
                .unwrap()
                .as_deref(),
            Some("MIT OR Apache-2.0")
        );
        assert_eq!(
            license(&c, &base, "cargo", "nope", "1.0.0").await.unwrap(),
            None
        );
    }
}
