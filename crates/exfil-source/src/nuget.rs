//! The versions nuget.org lists for a package, for `.csproj` requirements a
//! restore would resolve against the feed (`1.0.*`, `(1.0,2.0)`). API:
//! <https://learn.microsoft.com/nuget/api/package-base-address-resource>.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use exfil_core::Requirement;
use exfil_scan::versions::Cache;
use exfil_scan::vuln::Ecosystem;
use serde::Deserialize;

use crate::depsdev::Looked;
use crate::http;

/// nuget.org's package base address. `EXFIL_NUGET_URL` points it elsewhere.
pub const DEFAULT_BASE: &str = "https://api.nuget.org/v3-flatcontainer";

/// Lookups at once.
const PARALLEL: usize = 8;

#[derive(Deserialize)]
struct Index {
    #[serde(default)]
    versions: Vec<String>,
}

/// The versions the feed at `base` lists for `id`; empty when it has none.
pub async fn versions(client: &reqwest::Client, base: &str, id: &str) -> Result<Vec<String>> {
    // NuGet ids are letters, digits, `.`, `_` and `-`; anything else isn't
    // one, and mustn't reach the URL's path.
    if id.is_empty()
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
    {
        return Ok(Vec::new());
    }
    // The base address wants the id lowercased.
    let url = format!(
        "{}/{}/index.json",
        base.trim_end_matches('/'),
        id.to_ascii_lowercase()
    );
    let resp = client
        .get(&url)
        .send()
        .await
        .map_err(|e| anyhow::Error::new(e.without_url()))
        .with_context(|| format!("GET versions of {id}"))?;
    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(Vec::new());
    }
    let resp = resp
        .error_for_status()
        .map_err(|e| anyhow::Error::new(e.without_url()))
        .with_context(|| format!("versions of {id}"))?;
    let body = http::read_capped(resp, http::MAX_SMALL, "NuGet version list").await?;
    let index: Index = serde_json::from_slice(&body).context("decode NuGet version list")?;
    Ok(index.versions)
}

/// Look up each NuGet package in `requirements` that `cache` hasn't seen,
/// and record what the feed lists.
pub async fn fill(cache: &mut Cache, requirements: Vec<Requirement>, base: &str) -> Looked {
    let mut names: Vec<String> = requirements
        .into_iter()
        .filter(|r| r.ecosystem == Ecosystem::NuGet.osv_name())
        .map(|r| r.name)
        .filter(|n| !cache.has(Ecosystem::NuGet, n))
        .collect();
    names.sort_by_key(|n| n.to_ascii_lowercase());
    names.dedup_by_key(|n| n.to_ascii_lowercase());
    let client = http::client(Duration::from_secs(30));
    let gate = Arc::new(tokio::sync::Semaphore::new(PARALLEL));
    let mut tasks = tokio::task::JoinSet::new();
    for name in names {
        let (client, base, gate) = (client.clone(), base.to_string(), gate.clone());
        tasks.spawn(async move {
            let _permit = gate.acquire_owned().await;
            let got = versions(&client, &base, &name).await;
            (name, got)
        });
    }
    let mut looked = Looked::default();
    while let Some(done) = tasks.join_next().await {
        looked.asked += 1;
        match done {
            Ok((name, Ok(listed))) => {
                looked.found += usize::from(!listed.is_empty());
                cache.insert(Ecosystem::NuGet, &name, listed);
            }
            Ok((name, Err(e))) => {
                looked.failed += 1;
                eprintln!("version lookup for {name}: {e:#}");
            }
            Err(_) => looked.failed += 1,
        }
    }
    looked
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_package_s_versions_are_listed_and_a_missing_one_is_empty() {
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let base = format!("http://{}", server.server_addr());
        std::thread::spawn(move || {
            for req in server.incoming_requests().take(2) {
                let resp = if req.url() == "/newtonsoft.json/index.json" {
                    tiny_http::Response::from_string(r#"{"versions":["12.0.3","13.0.1"]}"#)
                } else {
                    tiny_http::Response::from_string("").with_status_code(404)
                };
                let _ = req.respond(resp);
            }
        });
        let c = reqwest::Client::new();
        assert_eq!(
            versions(&c, &base, "Newtonsoft.Json").await.unwrap(),
            ["12.0.3", "13.0.1"]
        );
        assert!(versions(&c, &base, "Nope").await.unwrap().is_empty());
    }
}
