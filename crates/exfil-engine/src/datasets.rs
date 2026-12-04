//! Updating the datasets exfil ships with: OSV vulnerability indexes, the
//! MITRE CWE catalog, CISA KEV and FIRST EPSS. The CLI's `dataset update` and
//! `init` and the MCP server's `pull` all come here, so the three can't drift.

use std::path::Path;

use anyhow::Result;
use exfil_source::{exploit, mitre, osv};
use exfil_store::Store;

/// Where a dataset comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// The signed files the `datasets` workflow publishes (the default).
    Published,
    /// Built here from OSV.dev, MITRE, CISA or FIRST (`--from-source`).
    Source,
}

/// What happened to one dataset: one line for the user, and whether it
/// worked. A failure is an outcome, not an error, so one feed being down
/// costs that dataset rather than the whole update.
#[derive(Debug, Clone)]
pub struct Outcome {
    /// The reference, e.g. `osv://npm`.
    pub reference: String,
    /// Whether it was updated.
    pub ok: bool,
    /// What to tell the user.
    pub line: String,
}

impl Outcome {
    fn ok(reference: &str, line: String) -> Self {
        Self {
            reference: reference.to_string(),
            ok: true,
            line,
        }
    }

    fn failed(reference: &str, error: &anyhow::Error) -> Self {
        Self {
            reference: reference.to_string(),
            ok: false,
            line: format!("failed to update {reference}: {error:#}"),
        }
    }
}

/// Whether `reference` names one of the datasets this module updates (rather
/// than a rule source or the browser).
pub fn is_builtin_dataset(reference: &str) -> bool {
    ["osv://", "mitre://", "cisa://", "first://"]
        .iter()
        .any(|scheme| reference.starts_with(scheme))
}

/// The upstream sources `--from-source` builds from.
#[derive(Debug, Clone)]
pub struct SourceUrls {
    /// OSV's export bucket (`<base>/<Ecosystem>/all.zip`).
    pub osv_base: String,
    /// MITRE's CWE XML zip.
    pub cwe: String,
    /// CISA's KEV JSON.
    pub kev: String,
    /// FIRST's EPSS CSV.
    pub epss: String,
}

impl Default for SourceUrls {
    fn default() -> Self {
        Self {
            osv_base: osv::BASE_URL.to_string(),
            cwe: mitre::CWE_URL.to_string(),
            kev: exploit::KEV_URL.to_string(),
            epss: exploit::EPSS_URL.to_string(),
        }
    }
}

/// Update the dataset `reference` names (`osv://all`, `osv://npm`,
/// `mitre://cwe`, `cisa://kev`, `first://epss`) into the catalog directory
/// and `catalog`. An error means the reference names nothing; a dataset that
/// could not be fetched is a failed [`Outcome`].
pub async fn update(
    reference: &str,
    origin: Origin,
    catalog: &Store,
    _config: Option<&Path>,
) -> Result<Vec<Outcome>> {
    let dir = exfil_config::catalog_dir()?;
    update_with(reference, origin, catalog, &dir, &SourceUrls::default()).await
}

pub(crate) async fn update_with(
    reference: &str,
    origin: Origin,
    catalog: &Store,
    catalog_dir: &Path,
    urls: &SourceUrls,
) -> Result<Vec<Outcome>> {
    let wanted = resolve(reference)?;
    if origin == Origin::Published {
        let e = anyhow::anyhow!("published datasets are not available yet; use --from-source");
        return Ok(wanted.iter().map(|w| Outcome::failed(w, &e)).collect());
    }
    let mut out = Vec::new();
    for one in wanted {
        let result = from_source(&one, catalog, catalog_dir, urls).await;
        out.push(match result {
            Ok(line) => Outcome::ok(&one, line),
            Err(e) => Outcome::failed(&one, &e),
        });
    }
    Ok(out)
}

/// Expand a reference into the single datasets it covers (`osv://all` is
/// eleven ecosystems), or fail if it names nothing.
fn resolve(reference: &str) -> Result<Vec<String>> {
    if let Some(which) = reference.strip_prefix("osv://") {
        return Ok(osv::ecosystems_for(which)?
            .into_iter()
            .map(|eco| eco.update_ref())
            .collect());
    }
    let known = match reference {
        "mitre://cwe" | "cisa://kev" | "first://epss" => true,
        _ if reference.starts_with("mitre://") => {
            anyhow::bail!("unknown MITRE catalog {reference:?} (known: mitre://cwe)")
        }
        _ if reference.starts_with("cisa://") => {
            anyhow::bail!("unknown CISA dataset {reference:?} (known: cisa://kev)")
        }
        _ if reference.starts_with("first://") => {
            anyhow::bail!("unknown FIRST dataset {reference:?} (known: first://epss)")
        }
        _ => false,
    };
    anyhow::ensure!(known, "{reference:?} is not a dataset exfil builds");
    Ok(vec![reference.to_string()])
}

/// Build one dataset from its upstream source.
async fn from_source(
    one: &str,
    catalog: &Store,
    catalog_dir: &Path,
    urls: &SourceUrls,
) -> Result<String> {
    let threat = exfil_scan::vuln::threat::threat_dir(catalog_dir);
    match one {
        "mitre://cwe" => {
            eprintln!("downloading CWE catalog from {}\u{2026}", urls.cwe);
            let entries = mitre::fetch_cwe(&urls.cwe).await?;
            let n = catalog.upsert_cwe(&entries).await?;
            Ok(format!("updated MITRE CWE catalog ({n} weaknesses)"))
        }
        "cisa://kev" => {
            eprintln!("downloading CISA KEV from {}\u{2026}", urls.kev);
            let meta = exploit::update_kev_from(&urls.kev, &threat).await?;
            Ok(format!(
                "updated CISA KEV {} ({} known exploited vulnerabilities)",
                meta.version, meta.records
            ))
        }
        "first://epss" => {
            eprintln!("downloading FIRST EPSS from {}\u{2026}", urls.epss);
            let meta = exploit::update_epss_from(&urls.epss, &threat).await?;
            Ok(format!(
                "updated FIRST EPSS {} ({} scored CVEs)",
                meta.version, meta.records
            ))
        }
        osv_ref => {
            let which = osv_ref.strip_prefix("osv://").unwrap_or(osv_ref);
            let eco = osv::ecosystems_for(which)?[0];
            eprintln!("downloading OSV {} advisories\u{2026}", eco.osv_name());
            let meta = osv::update_from(&urls.osv_base, eco, &catalog_dir.join("osv")).await?;
            Ok(format!(
                "updated OSV {} ({} advisories)",
                eco.osv_name(),
                meta.advisories
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEV: &str = r#"{"catalogVersion":"2026.12.04","vulnerabilities":[
        {"cveID":"CVE-2021-44228","vulnerabilityName":"Log4Shell","dateAdded":"2021-12-10",
         "dueDate":"2021-12-24","knownRansomwareCampaignUse":"Known"}]}"#;

    /// Serve `body` for every request, in a thread, and return the base URL.
    fn serve(body: &'static str) -> String {
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let url = format!("http://{}", server.server_addr().to_ip().unwrap());
        std::thread::spawn(move || {
            for request in server.incoming_requests() {
                let _ = request.respond(tiny_http::Response::from_string(body));
            }
        });
        url
    }

    async fn catalog_store(dir: &Path) -> Store {
        Store::open_catalog(&dir.join("db")).await.unwrap()
    }

    #[tokio::test]
    async fn unknown_references_are_errors() {
        let dir = tempfile::tempdir().unwrap();
        let store = catalog_store(dir.path()).await;
        for r in ["cisa://nope", "first://nope", "osv://nope", "mitre://capec"] {
            let urls = SourceUrls::default();
            let got = update_with(r, Origin::Source, &store, dir.path(), &urls).await;
            assert!(got.is_err(), "{r} should be an error");
        }
    }

    #[tokio::test]
    async fn from_source_builds_kev_from_a_local_server() {
        let dir = tempfile::tempdir().unwrap();
        let store = catalog_store(dir.path()).await;
        let urls = SourceUrls {
            kev: format!("{}/kev.json", serve(KEV)),
            ..SourceUrls::default()
        };
        let out = update_with("cisa://kev", Origin::Source, &store, dir.path(), &urls)
            .await
            .unwrap();
        assert_eq!(out.len(), 1);
        assert!(out[0].ok, "{}", out[0].line);
        assert!(out[0].line.contains("1 known exploited"), "{}", out[0].line);
        let intel =
            exfil_scan::vuln::threat::ThreatIntel::load(&dir.path().join("threat")).unwrap();
        assert!(intel.kev("CVE-2021-44228").is_some());
    }

    #[tokio::test]
    async fn a_source_that_fails_is_an_outcome_not_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let store = catalog_store(dir.path()).await;
        let urls = SourceUrls {
            kev: format!("{}/kev.json", serve("<html>down for maintenance</html>")),
            ..SourceUrls::default()
        };
        let out = update_with("cisa://kev", Origin::Source, &store, dir.path(), &urls)
            .await
            .unwrap();
        assert!(!out[0].ok);
        assert!(
            out[0].line.starts_with("failed to update cisa://kev"),
            "{}",
            out[0].line
        );
    }

    #[test]
    fn builtin_datasets_are_recognised() {
        assert!(is_builtin_dataset("osv://all"));
        assert!(is_builtin_dataset("mitre://cwe"));
        assert!(is_builtin_dataset("cisa://kev"));
        assert!(is_builtin_dataset("first://epss"));
        assert!(!is_builtin_dataset("builtin://security"));
        assert!(!is_builtin_dataset("browser://chrome"));
    }
}
