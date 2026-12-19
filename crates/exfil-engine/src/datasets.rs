//! Updating the datasets exfil ships with: OSV vulnerability indexes, the
//! MITRE CWE catalog, CISA KEV and FIRST EPSS. The CLI's `dataset update` and
//! `init` and the MCP server's `pull` all come here, so the three can't drift.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use exfil_scan::vuln::tracker;
use exfil_source::{debian, exploit, mitre, osv, published, redhat};
use exfil_store::Store;

/// Where a dataset comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// The signed files the `datasets` workflow publishes (the default).
    Published,
    /// Built here from OSV.dev, MITRE, CISA or FIRST (`--from-source`).
    Source,
}

/// Result for one dataset: a line for the user and whether it worked. A
/// failure is an outcome, not an error, so one feed being down doesn't fail
/// the whole update.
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
    [
        "osv://",
        "mitre://",
        "cisa://",
        "first://",
        "redhat://",
        "debian://",
    ]
    .iter()
    .any(|scheme| reference.starts_with(scheme))
}

/// One dataset exfil builds or installs itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dataset {
    /// One ecosystem's OSV advisories.
    Osv(exfil_scan::vuln::Ecosystem),
    /// MITRE's CWE catalog.
    Cwe,
    /// CISA's Known Exploited Vulnerabilities.
    Kev,
    /// FIRST's exploit prediction scores.
    Epss,
    /// A distribution's own tracker data: Red Hat's VEX, Debian's tracker.
    Tracker(exfil_scan::vuln::Ecosystem),
}

impl Dataset {
    /// The datasets a reference covers (`osv://all` is every default-update
    /// ecosystem), or an error naming the ones that exist.
    pub fn resolve(reference: &str) -> Result<Vec<Self>> {
        if let Some(which) = reference.strip_prefix("osv://") {
            return Ok(osv::ecosystems_for(which)?
                .into_iter()
                .map(Dataset::Osv)
                .collect());
        }
        Ok(vec![match reference {
            "mitre://cwe" => Dataset::Cwe,
            "cisa://kev" => Dataset::Kev,
            "first://epss" => Dataset::Epss,
            "redhat://vex" => Dataset::Tracker(exfil_scan::vuln::Ecosystem::RedHat),
            "debian://tracker" => Dataset::Tracker(exfil_scan::vuln::Ecosystem::Debian),
            _ if reference.starts_with("redhat://") => {
                anyhow::bail!("unknown Red Hat dataset {reference:?} (known: redhat://vex)")
            }
            _ if reference.starts_with("debian://") => {
                anyhow::bail!("unknown Debian dataset {reference:?} (known: debian://tracker)")
            }
            _ if reference.starts_with("mitre://") => {
                anyhow::bail!("unknown MITRE catalog {reference:?} (known: mitre://cwe)")
            }
            _ if reference.starts_with("cisa://") => {
                anyhow::bail!("unknown CISA dataset {reference:?} (known: cisa://kev)")
            }
            _ if reference.starts_with("first://") => {
                anyhow::bail!("unknown FIRST dataset {reference:?} (known: first://epss)")
            }
            _ => anyhow::bail!("{reference:?} is not a dataset exfil builds"),
        }])
    }

    /// The reference that updates just this dataset.
    pub fn reference(self) -> String {
        match self {
            Dataset::Osv(eco) => eco.update_ref(),
            Dataset::Cwe => "mitre://cwe".into(),
            Dataset::Kev => "cisa://kev".into(),
            Dataset::Epss => "first://epss".into(),
            Dataset::Tracker(eco) => tracker::reference(eco).unwrap_or_default().into(),
        }
    }

    /// Its name in a published manifest: `osv/npm`, `cwe`, `kev`, `epss`.
    pub fn published_name(self) -> String {
        match self {
            Dataset::Osv(eco) => format!("osv/{}", eco.file_stem()),
            Dataset::Cwe => "cwe".into(),
            Dataset::Kev => "kev".into(),
            Dataset::Epss => "epss".into(),
            Dataset::Tracker(eco) => format!("tracker/{}", eco.file_stem()),
        }
    }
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
    /// Red Hat's VEX directory.
    pub redhat_vex: String,
    /// Debian's security tracker JSON.
    pub debian_tracker: String,
}

impl Default for SourceUrls {
    fn default() -> Self {
        Self {
            osv_base: osv::BASE_URL.to_string(),
            cwe: mitre::CWE_URL.to_string(),
            kev: exploit::KEV_URL.to_string(),
            epss: exploit::EPSS_URL.to_string(),
            redhat_vex: redhat::VEX_BASE.to_string(),
            debian_tracker: debian::TRACKER_URL.to_string(),
        }
    }
}

/// Where datasets come from and go to, for one run.
#[derive(Debug, Clone)]
pub(crate) struct Env {
    /// The catalog directory (`osv/`, `threat/`, `published/` live here).
    pub catalog_dir: PathBuf,
    /// Upstreams for `--from-source`.
    pub urls: SourceUrls,
    /// The published datasets' base URL (ends in `/`).
    pub base: String,
    /// Public keys a published manifest may be signed with.
    pub keys: Vec<String>,
}

impl Env {
    fn from_config(config: Option<&Path>) -> Result<Self> {
        Ok(Self {
            catalog_dir: exfil_config::catalog_dir()?,
            urls: SourceUrls::default(),
            base: base_url(config),
            keys: trusted_keys(),
        })
    }

    #[cfg(test)]
    pub(crate) fn local(catalog_dir: &Path, urls: SourceUrls) -> Self {
        Self {
            catalog_dir: catalog_dir.to_path_buf(),
            urls,
            base: published::DEFAULT_BASE.to_string(),
            keys: Vec::new(),
        }
    }
}

/// The published datasets' base URL: `$EXFIL_DATASETS_URL`, else
/// `[datasets] url` in config, else exfil's GitHub release. Empty counts as
/// unset.
pub fn base_url(config: Option<&Path>) -> String {
    let configured = exfil_config::load(config)
        .ok()
        .and_then(|c| c.datasets)
        .map(|d| d.url);
    pick_base(std::env::var("EXFIL_DATASETS_URL").ok(), configured)
}

fn pick_base(env: Option<String>, configured: Option<String>) -> String {
    let chosen = [env, configured]
        .into_iter()
        .flatten()
        .map(|u| u.trim().to_string())
        .find(|u| !u.is_empty());
    match chosen {
        Some(u) if u.ends_with('/') => u,
        Some(u) => format!("{u}/"),
        None => published::DEFAULT_BASE.to_string(),
    }
}

/// The public keys a manifest may be signed with: those compiled in, plus,
/// in debug builds only (tests), `$EXFIL_DATASETS_TEST_KEY`. A release build
/// trusts nothing it was not built with.
fn trusted_keys() -> Vec<String> {
    let mut keys: Vec<String> = published::PUBLIC_KEYS
        .iter()
        .map(|k| k.to_string())
        .collect();
    if cfg!(debug_assertions) {
        if let Ok(k) = std::env::var("EXFIL_DATASETS_TEST_KEY") {
            keys.push(k);
        }
    }
    keys
}

/// Update the dataset `reference` names (`osv://all`, `osv://npm`,
/// `mitre://cwe`, `cisa://kev`, `first://epss`) into the catalog directory
/// and `catalog`. An error means the reference names nothing; a dataset that
/// could not be fetched is a failed [`Outcome`].
pub async fn update(
    reference: &str,
    origin: Origin,
    catalog: &Store,
    config: Option<&Path>,
) -> Result<Vec<Outcome>> {
    let env = Env::from_config(config)?;
    update_with(reference, origin, catalog, &env).await
}

pub(crate) async fn update_with(
    reference: &str,
    origin: Origin,
    catalog: &Store,
    env: &Env,
) -> Result<Vec<Outcome>> {
    let wanted = Dataset::resolve(reference)?;
    if origin == Origin::Published {
        return Ok(from_published(&wanted, catalog, env).await.0);
    }
    let mut out = Vec::new();
    for one in wanted {
        let result = from_source(one, catalog, &env.catalog_dir, &env.urls).await;
        out.push(match result {
            Ok(line) => Outcome::ok(&one.reference(), line),
            Err(e) => Outcome::failed(&one.reference(), &e),
        });
    }
    Ok(out)
}

/// What `exfil init` installs.
#[derive(Debug, Clone, Copy, Default)]
pub struct InitOpts {
    /// Also Ubuntu's OSV data (large, so opt-in, as for `osv://all`).
    pub ubuntu: bool,
}

/// Install every published dataset (`osv://all`, plus `osv://ubuntu` when
/// asked, `mitre://cwe`, `cisa://kev`, `first://epss`) from one manifest.
/// The last outcome says when the data was built.
pub async fn init(opts: InitOpts, catalog: &Store, config: Option<&Path>) -> Result<Vec<Outcome>> {
    let env = Env::from_config(config)?;
    let mut sets = Dataset::resolve("osv://all")?;
    if opts.ubuntu {
        sets.extend(Dataset::resolve("osv://ubuntu")?);
    }
    sets.extend([Dataset::Cwe, Dataset::Kev, Dataset::Epss]);
    sets.extend(tracker::SOURCES.map(Dataset::Tracker));
    let (mut out, manifest) = from_published(&sets, catalog, &env).await;
    if let Some(m) = manifest {
        let day = m.built.get(..10).unwrap_or(&m.built);
        out.push(Outcome::ok(
            "manifest",
            format!("datasets built {day} (exfil {})", m.exfil),
        ));
    }
    Ok(out)
}

#[cfg(test)]
fn published_names(sets: &[Dataset]) -> Vec<String> {
    sets.iter().map(|d| d.published_name()).collect()
}

/// Install `sets` from the published, signed build.
async fn from_published(
    sets: &[Dataset],
    catalog: &Store,
    env: &Env,
) -> (Vec<Outcome>, Option<published::Manifest>) {
    let refs: Vec<String> = sets.iter().map(|d| d.reference()).collect();
    let hint =
        |r: &str| format!(" (to build it here instead: exfil dataset update --from-source {r})");
    let keys: Vec<&str> = env.keys.iter().map(String::as_str).collect();
    let manifest = match published::fetch_manifest(&env.base, &keys).await {
        Ok(m) => m,
        Err(e) => {
            let out = refs
                .iter()
                .map(|r| Outcome {
                    reference: r.clone(),
                    ok: false,
                    line: format!(
                        "failed to update {r}: published datasets at {}: {e:#}{}",
                        env.base,
                        hint(r)
                    ),
                })
                .collect();
            return (out, None);
        }
    };
    let names: Vec<String> = sets.iter().map(|d| d.published_name()).collect();
    let installed = published::install(&env.base, &manifest, &names, &env.catalog_dir).await;
    let mut out = Vec::new();
    for (r, got) in refs.iter().zip(installed) {
        out.push(match got.status {
            published::Status::Installed => {
                let cwe = if got.name == "cwe" {
                    load_cwe(&env.catalog_dir, catalog).await
                } else {
                    Ok(())
                };
                match cwe {
                    Ok(()) => Outcome::ok(
                        r,
                        format!("installed {} ({} records)", got.name, got.records),
                    ),
                    Err(e) => Outcome::failed(r, &e),
                }
            }
            // The CWE file being current says nothing about the store (it may
            // be new, or `[database]` may point elsewhere now): load it again.
            published::Status::UpToDate if got.name == "cwe" => {
                match load_cwe(&env.catalog_dir, catalog).await {
                    Ok(()) => Outcome::ok(r, format!("{} is up to date", got.name)),
                    Err(e) => Outcome::failed(r, &e),
                }
            }
            published::Status::UpToDate => Outcome::ok(r, format!("{} is up to date", got.name)),
            published::Status::Failed(why) => Outcome {
                reference: r.clone(),
                ok: false,
                line: format!("failed to update {r}: {why}{}", hint(r)),
            },
        });
    }
    (out, Some(manifest))
}

/// Put the installed CWE file's entries into the catalog store.
async fn load_cwe(catalog_dir: &Path, catalog: &Store) -> Result<()> {
    use std::io::Read;
    let path = published::destination(catalog_dir, "cwe", "data")
        .ok_or_else(|| anyhow::anyhow!("no CWE destination"))?;
    let mut json = Vec::new();
    flate2::read::GzDecoder::new(std::fs::File::open(&path)?)
        .read_to_end(&mut json)
        .with_context(|| format!("read {}", path.display()))?;
    let entries: Vec<exfil_core::CweEntry> =
        serde_json::from_slice(&json).with_context(|| format!("parse {}", path.display()))?;
    catalog.upsert_cwe(&entries).await?;
    Ok(())
}

/// A build stamp for file names: `YYYYMMDD`, or `YYYYMMDDHHMM` so that two
/// builds on one day never share a file name.
fn valid_stamp(date: &str) -> bool {
    matches!(date.len(), 8 | 12) && date.bytes().all(|b| b.is_ascii_digit())
}

/// Publish this catalog's datasets into `out` for the `datasets` release:
/// every OSV ecosystem, KEV, EPSS and CWE, as dated files (`date` is
/// `YYYYMMDD` or `YYYYMMDDHHMM`), plus `manifest-v<N>.json` signed with the hex `secret` key.
/// Anything missing is an error, so a half-built catalog is never published.
pub async fn publish(
    catalog: &Store,
    catalog_dir: &Path,
    out: &Path,
    date: &str,
    secret: &str,
) -> Result<published::Manifest> {
    use exfil_scan::vuln::threat::{read_epss_meta, read_kev_meta, threat_dir};
    use exfil_scan::vuln::{read_meta, Ecosystem};
    use sha2::Digest;
    use std::io::Write;

    anyhow::ensure!(
        valid_stamp(date),
        "--date must be YYYYMMDD or YYYYMMDDHHMM, not {date:?}"
    );
    std::fs::create_dir_all(out).with_context(|| format!("create {}", out.display()))?;
    let osv_dir = catalog_dir.join("osv");
    let threat = threat_dir(catalog_dir);

    /// A dataset to publish: name, record count, and its (role, source path).
    type Set = (String, usize, Vec<(&'static str, PathBuf)>);
    let mut sets: Vec<Set> = Vec::new();
    for eco in Ecosystem::ALL {
        let stem = eco.file_stem();
        let meta = read_meta(&osv_dir, eco).with_context(|| {
            format!(
                "no OSV {} data in {}: build it first (exfil dataset update --from-source {})",
                eco.osv_name(),
                osv_dir.display(),
                eco.update_ref()
            )
        })?;
        sets.push((
            format!("osv/{stem}"),
            meta.advisories,
            vec![
                ("data", osv_dir.join(format!("{stem}.json.gz"))),
                ("meta", osv_dir.join(format!("{stem}.meta.json"))),
            ],
        ));
    }
    let trackers = tracker::tracker_dir(catalog_dir);
    for eco in tracker::SOURCES {
        let stem = eco.file_stem();
        let meta = read_meta(&trackers, eco).with_context(|| {
            format!(
                "no {} tracker data in {}: build it first (exfil dataset update --from-source {})",
                eco.osv_name(),
                trackers.display(),
                tracker::reference(eco).unwrap_or_default()
            )
        })?;
        sets.push((
            format!("tracker/{stem}"),
            meta.advisories,
            vec![
                ("data", trackers.join(format!("{stem}.json.gz"))),
                ("meta", trackers.join(format!("{stem}.meta.json"))),
            ],
        ));
    }
    for (name, meta, reference) in [
        ("kev", read_kev_meta(&threat), "cisa://kev"),
        ("epss", read_epss_meta(&threat), "first://epss"),
    ] {
        let meta = meta.with_context(|| {
            format!(
                "no {name} data: build it first (exfil dataset update --from-source {reference})"
            )
        })?;
        sets.push((
            name.to_string(),
            meta.records,
            vec![
                ("data", threat.join(format!("{name}.json.gz"))),
                ("meta", threat.join(format!("{name}.meta.json"))),
            ],
        ));
    }
    let mut cwe: Vec<exfil_core::CweEntry> = catalog.cwe_catalog().await?.into_values().collect();
    anyhow::ensure!(
        !cwe.is_empty(),
        "no CWE catalog: build it first (exfil dataset update --from-source mitre://cwe)"
    );
    cwe.sort_by(|a, b| a.id.cmp(&b.id));
    let cwe_file = out.join(format!(".cwe-{date}.json.gz"));
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    serde_json::to_writer(&mut gz, &cwe)?;
    gz.flush()?;
    std::fs::write(&cwe_file, gz.finish()?)?;
    sets.push(("cwe".into(), cwe.len(), vec![("data", cwe_file.clone())]));

    let mut datasets = Vec::new();
    for (name, records, files) in sets {
        let mut entry = published::DatasetEntry {
            name: name.clone(),
            records,
            files: Vec::new(),
        };
        for (role, src) in files {
            let ext = if role == "data" {
                "json.gz"
            } else {
                "meta.json"
            };
            let file = format!("{}-{date}.{ext}", name.replace('/', "-"));
            let bytes = std::fs::read(&src).with_context(|| format!("read {}", src.display()))?;
            std::fs::write(out.join(&file), &bytes)?;
            entry.files.push(published::FileEntry {
                role: role.into(),
                file,
                sha256: hex::encode(sha2::Sha256::digest(&bytes)),
                size: bytes.len() as u64,
            });
        }
        datasets.push(entry);
    }
    let _ = std::fs::remove_file(&cwe_file);

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let manifest = published::Manifest {
        format: published::FORMAT,
        exfil: env!("CARGO_PKG_VERSION").to_string(),
        built: published::rfc3339(now),
        datasets,
    };
    let bytes = serde_json::to_vec_pretty(&manifest)?;
    let signature = published::sign(&bytes, secret)?;
    std::fs::write(out.join(published::manifest_name()), &bytes)?;
    std::fs::write(out.join(published::signature_name()), signature)?;
    Ok(manifest)
}

/// Build one dataset from its upstream source.
async fn from_source(
    one: Dataset,
    catalog: &Store,
    catalog_dir: &Path,
    urls: &SourceUrls,
) -> Result<String> {
    let threat = exfil_scan::vuln::threat::threat_dir(catalog_dir);
    match one {
        Dataset::Cwe => {
            eprintln!("downloading CWE catalog from {}\u{2026}", urls.cwe);
            let entries = mitre::fetch_cwe(&urls.cwe).await?;
            let n = catalog.upsert_cwe(&entries).await?;
            Ok(format!("updated MITRE CWE catalog ({n} weaknesses)"))
        }
        Dataset::Kev => {
            eprintln!("downloading CISA KEV from {}\u{2026}", urls.kev);
            let meta = exploit::update_kev_from(&urls.kev, &threat).await?;
            Ok(format!(
                "updated CISA KEV {} ({} known exploited vulnerabilities)",
                meta.version, meta.records
            ))
        }
        Dataset::Epss => {
            eprintln!("downloading FIRST EPSS from {}\u{2026}", urls.epss);
            let meta = exploit::update_epss_from(&urls.epss, &threat).await?;
            Ok(format!(
                "updated FIRST EPSS {} ({} scored CVEs)",
                meta.version, meta.records
            ))
        }
        Dataset::Tracker(eco) => {
            let dir = tracker::tracker_dir(catalog_dir);
            let meta = match eco {
                exfil_scan::vuln::Ecosystem::RedHat => {
                    eprintln!("downloading Red Hat VEX from {}\u{2026}", urls.redhat_vex);
                    redhat::update_from(&urls.redhat_vex, &dir).await?
                }
                exfil_scan::vuln::Ecosystem::Debian => {
                    eprintln!(
                        "downloading Debian's security tracker from {}\u{2026}",
                        urls.debian_tracker
                    );
                    debian::update_from(&urls.debian_tracker, &dir).await?
                }
                other => anyhow::bail!("no tracker data for {}", other.osv_name()),
            };
            Ok(format!(
                "updated {} tracker data ({} package entries)",
                eco.osv_name(),
                meta.advisories
            ))
        }
        Dataset::Osv(eco) => {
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
        for r in [
            "cisa://nope",
            "first://nope",
            "osv://nope",
            "mitre://capec",
            "redhat://oval",
            "debian://dsa",
        ] {
            let env = Env::local(dir.path(), SourceUrls::default());
            let got = update_with(r, Origin::Source, &store, &env).await;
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
        let env = Env::local(dir.path(), urls);
        let out = update_with("cisa://kev", Origin::Source, &store, &env)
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
        let env = Env::local(dir.path(), urls);
        let out = update_with("cisa://kev", Origin::Source, &store, &env)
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
    fn a_build_stamp_may_carry_the_time() {
        // Two builds on one day must not share file names: the second would
        // overwrite files the first's manifest still points at.
        assert!(valid_stamp("20261206"));
        assert!(valid_stamp("202612060315"));
        assert!(!valid_stamp("2026-12-06"));
        assert!(!valid_stamp("2026120"));
        assert!(!valid_stamp("2026120603"));
        assert!(!valid_stamp("20261206031500"));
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

    #[test]
    fn the_environment_beats_the_config_for_the_base_url() {
        let env = Some("https://mirror/a".to_string());
        let cfg = Some("file:///srv/exfil".to_string());
        assert_eq!(pick_base(env.clone(), cfg.clone()), "https://mirror/a/");
        assert_eq!(pick_base(None, cfg.clone()), "file:///srv/exfil/");
        assert_eq!(pick_base(Some(String::new()), cfg), "file:///srv/exfil/");
        assert_eq!(pick_base(None, None), exfil_source::published::DEFAULT_BASE);
    }

    #[test]
    fn published_osv_all_installs_the_default_ecosystems_not_ubuntu() {
        let names = published_names(&Dataset::resolve("osv://all").unwrap());
        // Every default-update ecosystem (13), not Ubuntu.
        assert_eq!(
            names.len(),
            exfil_scan::vuln::Ecosystem::DEFAULT_UPDATE.len()
        );
        for eco in ["osv/npm", "osv/nuget", "osv/maven"] {
            assert!(names.contains(&eco.to_string()), "missing {eco}");
        }
        assert!(!names.iter().any(|n| n == "osv/ubuntu"));
        assert_eq!(
            published_names(&Dataset::resolve("osv://ubuntu").unwrap()),
            ["osv/ubuntu"]
        );
        assert_eq!(
            published_names(&Dataset::resolve("mitre://cwe").unwrap()),
            ["cwe"]
        );
        assert_eq!(
            published_names(&Dataset::resolve("cisa://kev").unwrap()),
            ["kev"]
        );
        assert_eq!(
            published_names(&Dataset::resolve("first://epss").unwrap()),
            ["epss"]
        );
    }

    /// A signed `file://` site publishing only `cwe`; returns (base, public key).
    fn cwe_site(dir: &Path) -> (String, String) {
        use sha2::Digest;
        use std::io::Write;
        let site = dir.join("site");
        std::fs::create_dir_all(&site).unwrap();
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(br#"[{"id":"CWE-1321","name":"Prototype Pollution"}]"#)
            .unwrap();
        let bytes = gz.finish().unwrap();
        std::fs::write(site.join("cwe-20261205.json.gz"), &bytes).unwrap();
        let manifest = published::Manifest {
            format: published::FORMAT,
            exfil: "0.0.2".into(),
            built: "2026-12-05T03:00:00Z".into(),
            datasets: vec![published::DatasetEntry {
                name: "cwe".into(),
                records: 1,
                files: vec![published::FileEntry {
                    role: "data".into(),
                    file: "cwe-20261205.json.gz".into(),
                    sha256: hex::encode(sha2::Sha256::digest(&bytes)),
                    size: bytes.len() as u64,
                }],
            }],
        };
        let json = serde_json::to_vec(&manifest).unwrap();
        let (secret, public) = published::generate_keypair().unwrap();
        std::fs::write(site.join(published::manifest_name()), &json).unwrap();
        std::fs::write(
            site.join(published::signature_name()),
            published::sign(&json, &secret).unwrap(),
        )
        .unwrap();
        let base = url::Url::from_directory_path(&site).unwrap().to_string();
        (base, public)
    }

    #[tokio::test]
    async fn cwe_already_installed_still_reaches_a_fresh_store() {
        let dir = tempfile::tempdir().unwrap();
        let (base, public) = cwe_site(dir.path());
        let mut env = Env::local(&dir.path().join("catalog"), SourceUrls::default());
        env.base = base;
        env.keys = vec![public];

        let first = Store::open_catalog(&dir.path().join("db1")).await.unwrap();
        let out = update_with("mitre://cwe", Origin::Published, &first, &env)
            .await
            .unwrap();
        assert!(out[0].ok, "{}", out[0].line);
        assert!(first.cwe_get("CWE-1321").await.unwrap().is_some());

        // The store is recreated (or `[database]` now points elsewhere): the
        // file is already installed, but its entries must still be loaded.
        let fresh = Store::open_catalog(&dir.path().join("db2")).await.unwrap();
        let out = update_with("mitre://cwe", Origin::Published, &fresh, &env)
            .await
            .unwrap();
        assert!(out[0].ok, "{}", out[0].line);
        assert!(
            fresh.cwe_get("CWE-1321").await.unwrap().is_some(),
            "{}",
            out[0].line
        );
    }

    #[tokio::test]
    async fn an_unreachable_publisher_fails_each_entry_and_names_from_source() {
        let dir = tempfile::tempdir().unwrap();
        let store = catalog_store(dir.path()).await;
        let mut env = Env::local(dir.path(), SourceUrls::default());
        env.base = "http://127.0.0.1:9/".into();
        let out = update_with("cisa://kev", Origin::Published, &store, &env)
            .await
            .unwrap();
        assert!(!out[0].ok);
        assert!(
            out[0]
                .line
                .contains("exfil dataset update --from-source cisa://kev"),
            "{}",
            out[0].line
        );
    }
}
