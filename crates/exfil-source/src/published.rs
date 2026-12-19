//! exfil's published datasets: a signed manifest and the files it lists, as
//! the `datasets` workflow uploads them to the rolling `datasets` release.
//!
//! Nothing is installed unless the manifest's ed25519 signature verifies
//! against a public key compiled into exfil and each file's sha256 matches
//! the manifest. Each dataset installs or fails on its own; where its files
//! go is decided here from its name, never by the manifest.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use exfil_scan::vuln::Ecosystem;

/// The data format this exfil reads. Bumped whenever the published files'
/// shape changes; older binaries keep reading their own `manifest-v<N>.json`.
pub const FORMAT: u32 = 1;

/// The ed25519 public keys (hex) whose signatures exfil accepts. More than
/// one lets a new key ship in a release before the workflow switches to it.
pub const PUBLIC_KEYS: &[&str] = &[];

/// Where exfil's datasets are published.
pub const DEFAULT_BASE: &str = "https://github.com/rangertaha/exfil/releases/download/datasets/";

/// `manifest-v<FORMAT>.json`.
pub fn manifest_name() -> String {
    format!("manifest-v{FORMAT}.json")
}

/// `manifest-v<FORMAT>.json.sig`: the hex ed25519 signature of the manifest.
pub fn signature_name() -> String {
    format!("{}.sig", manifest_name())
}

/// What one build published.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    /// The data format ([`FORMAT`]).
    pub format: u32,
    /// The exfil version that built it.
    pub exfil: String,
    /// When it was built (RFC 3339, UTC).
    pub built: String,
    /// What it holds.
    pub datasets: Vec<DatasetEntry>,
}

/// One dataset: `osv/<ecosystem>`, `cwe`, `kev` or `epss`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DatasetEntry {
    /// Its name.
    pub name: String,
    /// How many records (advisories, weaknesses, CVEs) it holds.
    pub records: usize,
    /// Its files.
    pub files: Vec<FileEntry>,
}

/// One published file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileEntry {
    /// `data` or `meta`.
    pub role: String,
    /// Its asset name: a plain file name.
    pub file: String,
    /// Hex sha256 of its bytes.
    pub sha256: String,
    /// Its size in bytes.
    pub size: u64,
}

/// A fresh ed25519 key pair, as (secret, public) hex.
pub fn generate_keypair() -> Result<(String, String)> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|e| anyhow::anyhow!("no randomness: {e}"))?;
    let key = SigningKey::from_bytes(&seed);
    Ok((
        hex::encode(key.to_bytes()),
        hex::encode(key.verifying_key().to_bytes()),
    ))
}

/// Sign `bytes` with the hex secret key, giving a hex signature.
pub fn sign(bytes: &[u8], secret_hex: &str) -> Result<String> {
    let secret: [u8; 32] = hex::decode(secret_hex.trim())
        .ok()
        .and_then(|b| b.try_into().ok())
        .context("the signing key is not 32 bytes of hex")?;
    Ok(hex::encode(
        SigningKey::from_bytes(&secret).sign(bytes).to_bytes(),
    ))
}

/// Check a hex signature of `bytes` against any of the hex public `keys`.
pub fn verify(bytes: &[u8], sig_hex: &str, keys: &[&str]) -> Result<()> {
    let sig: [u8; 64] = hex::decode(sig_hex.trim())
        .ok()
        .and_then(|b| b.try_into().ok())
        .context("the manifest signature is not 64 bytes of hex")?;
    let sig = Signature::from_bytes(&sig);
    for key in keys {
        let Some(key) = hex::decode(key)
            .ok()
            .and_then(|b| <[u8; 32]>::try_from(b).ok())
            .and_then(|b| VerifyingKey::from_bytes(&b).ok())
        else {
            continue;
        };
        if key.verify(bytes, &sig).is_ok() {
            return Ok(());
        }
    }
    bail!("the manifest signature does not match any key this exfil trusts")
}

/// The URL of `name` under `base` (which ends in `/`).
fn join(base: &str, name: &str) -> String {
    if base.ends_with('/') {
        format!("{base}{name}")
    } else {
        format!("{base}/{name}")
    }
}

/// Where `url` points on disk, if it is a `file://` URL.
fn file_path(url: &str) -> Result<Option<PathBuf>> {
    if !url.starts_with("file:") {
        return Ok(None);
    }
    let parsed = url::Url::parse(url).with_context(|| format!("bad URL {url}"))?;
    let path = parsed
        .to_file_path()
        .map_err(|()| anyhow::anyhow!("not a local path: {url}"))?;
    Ok(Some(path))
}

fn client() -> Result<reqwest::Client> {
    crate::http::client_with_deadline(std::time::Duration::from_secs(60 * 60))
}

/// `unix` seconds as an RFC 3339 UTC time (`2026-12-05T03:00:00Z`).
pub fn rfc3339(unix: u64) -> String {
    let days = (unix / 86_400) as i64;
    let secs = unix % 86_400;
    // Days since 1970-01-01 to a civil date (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        secs % 3600 / 60,
        secs % 60
    )
}

/// Fetch a small file whole.
async fn fetch_small(url: &str) -> Result<Vec<u8>> {
    if let Some(path) = file_path(url)? {
        return std::fs::read(&path).with_context(|| format!("read {}", path.display()));
    }
    let resp = crate::http::get(&client()?, url).await?;
    crate::http::read_capped(resp, crate::http::MAX_SMALL, url).await
}

/// Fetch and verify the manifest at `base`. Fails unless its signature
/// verifies against one of `keys` and it is format [`FORMAT`].
pub async fn fetch_manifest(base: &str, keys: &[&str]) -> Result<Manifest> {
    if keys.is_empty() {
        bail!("this exfil was built with no dataset signing keys, so it trusts no published build");
    }
    // A release swaps the manifest and then its signature, so a client can land
    // between the two (a 404, or a new manifest beside the old signature). One
    // retry a moment later gets the finished pair.
    match fetch_manifest_once(base, keys).await {
        Ok(m) => Ok(m),
        Err(_) => {
            tokio::time::sleep(RETRY_DELAY).await;
            fetch_manifest_once(base, keys).await
        }
    }
}

/// How long to wait before fetching the manifest again.
const RETRY_DELAY: std::time::Duration = if cfg!(test) {
    std::time::Duration::from_millis(600)
} else {
    std::time::Duration::from_secs(3)
};

async fn fetch_manifest_once(base: &str, keys: &[&str]) -> Result<Manifest> {
    let bytes = fetch_small(&join(base, &manifest_name())).await?;
    let sig = fetch_small(&join(base, &signature_name()))
        .await
        .with_context(|| format!("no signature ({}) beside the manifest", signature_name()))?;
    let sig = String::from_utf8(sig).context("the manifest signature is not text")?;
    verify(&bytes, &sig, keys)?;
    let manifest: Manifest = serde_json::from_slice(&bytes).context("parse the manifest")?;
    if manifest.format != FORMAT {
        bail!(
            "the manifest is format {}, this exfil reads format {FORMAT}",
            manifest.format
        );
    }
    Ok(manifest)
}

/// What became of one dataset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    /// Downloaded, verified and installed.
    Installed,
    /// Already installed; nothing downloaded.
    UpToDate,
    /// Not installed, for this reason; its previous data is untouched.
    Failed(String),
}

/// One dataset's result.
#[derive(Debug, Clone)]
pub struct Installed {
    /// The dataset's name.
    pub name: String,
    /// What happened.
    pub status: Status,
    /// Its record count, from the manifest (0 when it is not there).
    pub records: usize,
}

/// Where dataset `name`'s file of `role` is installed under `catalog`, or
/// `None` for a name or role exfil does not know.
pub fn destination(catalog: &Path, name: &str, role: &str) -> Option<PathBuf> {
    let ext = match role {
        "data" => "json.gz",
        "meta" => "meta.json",
        _ => return None,
    };
    if let Some(stem) = name.strip_prefix("osv/") {
        let eco = Ecosystem::ALL.into_iter().find(|e| e.file_stem() == stem)?;
        return Some(
            catalog
                .join("osv")
                .join(format!("{}.{ext}", eco.file_stem())),
        );
    }
    if let Some(stem) = name.strip_prefix("tracker/") {
        let eco = exfil_scan::vuln::tracker::SOURCES
            .into_iter()
            .find(|e| e.file_stem() == stem)?;
        return Some(
            exfil_scan::vuln::tracker::tracker_dir(catalog)
                .join(format!("{}.{ext}", eco.file_stem())),
        );
    }
    match (name, role) {
        ("kev" | "epss", _) => Some(catalog.join("threat").join(format!("{name}.{ext}"))),
        ("cwe", "data") => Some(catalog.join("published").join("cwe.json.gz")),
        _ => None,
    }
}

/// One installed dataset: the build it came from and its role -> sha256.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Recorded {
    /// The manifest's `built` (RFC 3339, UTC), so an older build is refused.
    #[serde(default)]
    built: String,
    files: HashMap<String, String>,
}

/// The record of what is installed: dataset -> what was installed.
type Record = HashMap<String, Recorded>;

fn record_path(catalog: &Path) -> PathBuf {
    catalog.join("published.json")
}

fn read_record(catalog: &Path) -> Record {
    std::fs::read(record_path(catalog))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn write_record(catalog: &Path, record: &Record) -> Result<()> {
    let mut tmp = tempfile::NamedTempFile::new_in(catalog).context("create a temp file")?;
    tmp.write_all(&serde_json::to_vec_pretty(record)?)?;
    tmp.persist(record_path(catalog))
        .context("save the install record")?;
    Ok(())
}

/// Install the datasets `names` from `manifest` (fetched from `base`) into
/// `catalog`. Each installs or fails on its own: every one of its files is
/// downloaded and checked before any is put in place, data before meta, so a
/// failure leaves its previous data exactly as it was.
pub async fn install(
    base: &str,
    manifest: &Manifest,
    names: &[String],
    catalog: &Path,
) -> Vec<Installed> {
    let mut record = read_record(catalog);
    let mut out = Vec::new();
    for name in names {
        let Some(entry) = manifest.datasets.iter().find(|d| &d.name == name) else {
            out.push(Installed {
                name: name.clone(),
                status: Status::Failed("not published in this build".into()),
                records: 0,
            });
            continue;
        };
        let status = match install_one(base, manifest, entry, catalog, &record).await {
            Ok(Some(installed)) => {
                record.insert(name.clone(), installed);
                match write_record(catalog, &record) {
                    Ok(()) => Status::Installed,
                    Err(e) => Status::Failed(format!("{e:#}")),
                }
            }
            Ok(None) => Status::UpToDate,
            Err(e) => Status::Failed(format!("{e:#}")),
        };
        out.push(Installed {
            name: name.clone(),
            status,
            records: entry.records,
        });
    }
    out
}

/// Install one dataset: `Ok(None)` when it is already installed, else the
/// record of what was put in place.
async fn install_one(
    base: &str,
    manifest: &Manifest,
    entry: &DatasetEntry,
    catalog: &Path,
    record: &Record,
) -> Result<Option<Recorded>> {
    let mut plan = Vec::new();
    for f in &entry.files {
        if f.file.is_empty() || f.file.contains(['/', '\\']) || f.file == "." || f.file == ".." {
            bail!("refusing file name {:?}: not a plain file name", f.file);
        }
        let dest = destination(catalog, &entry.name, &f.role)
            .with_context(|| format!("exfil does not install {} {}", entry.name, f.role))?;
        plan.push((f, dest));
    }
    let wanted: HashMap<String, String> = entry
        .files
        .iter()
        .map(|f| (f.role.clone(), f.sha256.to_lowercase()))
        .collect();
    let had = record.get(&entry.name);
    if had.map(|r| &r.files) == Some(&wanted) && plan.iter().all(|(_, d)| d.exists()) {
        return Ok(None);
    }
    // A validly signed but older build (a stale mirror, a replayed release)
    // would silently roll the data back.
    if let Some(had) = had.filter(|r| manifest.built < r.built) {
        bail!(
            "the published build ({}) is older than the one installed ({}); \
             refusing to roll back (to install it anyway, delete {})",
            manifest.built,
            had.built,
            record_path(catalog).display()
        );
    }

    // Download and check every file before placing any.
    let mut ready = Vec::new();
    for (f, dest) in &plan {
        let dir = dest.parent().context("destination has no directory")?;
        std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
        let tmp = download_checked(&join(base, &f.file), f, dir).await?;
        ready.push((f.role.as_str(), tmp, dest));
    }
    // Data first: a meta file present means the data beside it is complete.
    ready.sort_by_key(|(role, _, _)| *role != "data");
    for (_, tmp, dest) in ready {
        tmp.persist(dest)
            .with_context(|| format!("install {}", dest.display()))?;
    }
    Ok(Some(Recorded {
        built: manifest.built.clone(),
        files: wanted,
    }))
}

/// Download `url` into a temp file in `dir`, checking its size and sha256
/// against `f` as it streams.
async fn download_checked(url: &str, f: &FileEntry, dir: &Path) -> Result<tempfile::NamedTempFile> {
    let mut tmp = tempfile::NamedTempFile::new_in(dir).context("create a temp file")?;
    let mut hasher = Sha256::new();
    let mut size: u64 = 0;
    let mut take = |chunk: &[u8], tmp: &mut tempfile::NamedTempFile| -> Result<()> {
        size += chunk.len() as u64;
        if size > f.size {
            bail!(
                "{} is larger than the manifest says ({} bytes)",
                f.file,
                f.size
            );
        }
        hasher.update(chunk);
        tmp.write_all(chunk).context("write download")
    };
    if let Some(path) = file_path(url)? {
        let mut src =
            std::fs::File::open(&path).with_context(|| format!("open {}", path.display()))?;
        let mut buf = vec![0u8; 1 << 16];
        loop {
            let n = src
                .read(&mut buf)
                .with_context(|| format!("read {}", path.display()))?;
            if n == 0 {
                break;
            }
            take(&buf[..n], &mut tmp)?;
        }
    } else {
        let mut response = client()?
            .get(url)
            .send()
            .await
            .with_context(|| format!("GET {url}"))?
            .error_for_status()
            .with_context(|| format!("fetch {url}"))?;
        while let Some(chunk) = response
            .chunk()
            .await
            .with_context(|| format!("read {url}"))?
        {
            take(&chunk, &mut tmp)?;
        }
    }
    let got = hex::encode(hasher.finalize());
    if size != f.size || !got.eq_ignore_ascii_case(&f.sha256) {
        bail!(
            "{} does not match the manifest (sha256 {got}, {size} bytes)",
            f.file
        );
    }
    tmp.flush().context("flush download")?;
    Ok(tmp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    /// A served directory: file name -> bytes, with a count of requests.
    #[derive(Clone, Default)]
    struct Site {
        files: Arc<Mutex<HashMap<String, Vec<u8>>>>,
        hits: Arc<Mutex<HashMap<String, usize>>>,
    }

    impl Site {
        fn put(&self, name: &str, bytes: &[u8]) {
            self.files
                .lock()
                .unwrap()
                .insert(name.into(), bytes.to_vec());
        }
        fn remove(&self, name: &str) {
            self.files.lock().unwrap().remove(name);
        }
        fn hits(&self, name: &str) -> usize {
            *self.hits.lock().unwrap().get(name).unwrap_or(&0)
        }
        fn serve(&self) -> String {
            let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
            let url = format!("http://{}/", server.server_addr().to_ip().unwrap());
            let site = self.clone();
            std::thread::spawn(move || {
                for request in server.incoming_requests() {
                    let name = request.url().trim_start_matches('/').to_string();
                    *site.hits.lock().unwrap().entry(name.clone()).or_default() += 1;
                    let body = site.files.lock().unwrap().get(&name).cloned();
                    let _ = match body {
                        Some(b) => request.respond(tiny_http::Response::from_data(b)),
                        None => request.respond(tiny_http::Response::empty(404)),
                    };
                }
            });
            url
        }
    }

    fn file(role: &str, name: &str, bytes: &[u8]) -> FileEntry {
        FileEntry {
            role: role.into(),
            file: name.into(),
            sha256: hex::encode(sha2::Sha256::digest(bytes)),
            size: bytes.len() as u64,
        }
    }

    /// A dataset to publish: its name and its (role, file name, bytes).
    type Fixture<'a> = (&'a str, Vec<(&'a str, &'a str, &'a [u8])>);

    fn publish(site: &Site, key: &str, datasets: &[Fixture<'_>]) {
        publish_built(site, key, "2026-12-05T03:00:00Z", datasets)
    }

    fn publish_built(site: &Site, key: &str, built: &str, datasets: &[Fixture<'_>]) {
        let mut manifest = Manifest {
            format: FORMAT,
            exfil: "0.0.2".into(),
            built: built.into(),
            datasets: Vec::new(),
        };
        for (name, files) in datasets {
            let mut entry = DatasetEntry {
                name: (*name).into(),
                records: 7,
                files: Vec::new(),
            };
            for (role, fname, bytes) in files {
                site.put(fname, bytes);
                entry.files.push(file(role, fname, bytes));
            }
            manifest.datasets.push(entry);
        }
        let bytes = serde_json::to_vec_pretty(&manifest).unwrap();
        site.put(&manifest_name(), &bytes);
        site.put(&signature_name(), sign(&bytes, key).unwrap().as_bytes());
    }

    const NPM: &[u8] = b"npm index v1";
    const NPM_META: &[u8] = b"{\"downloaded_unix\":1764900000}";
    const KEV: &[u8] = b"kev v1";
    const KEV_META: &[u8] = b"{\"downloaded_unix\":1764900001}";

    fn standard(site: &Site, key: &str) {
        publish(
            site,
            key,
            &[
                (
                    "osv/npm",
                    vec![
                        ("data", "osv-npm-20261205.json.gz", NPM),
                        ("meta", "osv-npm-20261205.meta.json", NPM_META),
                    ],
                ),
                (
                    "kev",
                    vec![
                        ("data", "kev-20261205.json.gz", KEV),
                        ("meta", "kev-20261205.meta.json", KEV_META),
                    ],
                ),
            ],
        );
    }

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    fn status(got: &[Installed], name: &str) -> Status {
        got.iter().find(|i| i.name == name).unwrap().status.clone()
    }

    async fn run(base: &str, public: &str, catalog: &Path, want: &[&str]) -> Vec<Installed> {
        let manifest = fetch_manifest(base, &[public]).await.unwrap();
        install(base, &manifest, &names(want), catalog).await
    }

    #[tokio::test]
    async fn a_good_set_installs_and_a_second_run_downloads_nothing() {
        let (secret, public) = generate_keypair().unwrap();
        let site = Site::default();
        standard(&site, &secret);
        let base = site.serve();
        let catalog = tempfile::tempdir().unwrap();

        let got = run(&base, &public, catalog.path(), &["osv/npm", "kev"]).await;
        assert_eq!(status(&got, "osv/npm"), Status::Installed, "{got:?}");
        assert_eq!(status(&got, "kev"), Status::Installed);
        assert_eq!(
            std::fs::read(catalog.path().join("osv/npm.json.gz")).unwrap(),
            NPM
        );
        assert_eq!(
            std::fs::read(catalog.path().join("threat/kev.json.gz")).unwrap(),
            KEV
        );

        let got = run(&base, &public, catalog.path(), &["osv/npm", "kev"]).await;
        assert_eq!(status(&got, "osv/npm"), Status::UpToDate);
        assert_eq!(status(&got, "kev"), Status::UpToDate);
        assert_eq!(site.hits("osv-npm-20261205.json.gz"), 1);
        assert_eq!(site.hits("kev-20261205.json.gz"), 1);
    }

    #[tokio::test]
    async fn an_older_build_is_refused_and_the_newer_data_kept() {
        let (secret, public) = generate_keypair().unwrap();
        let site = Site::default();
        standard(&site, &secret);
        let base = site.serve();
        let catalog = tempfile::tempdir().unwrap();
        run(&base, &public, catalog.path(), &["osv/npm"]).await;

        // A validly signed but older build is served (a stale mirror, or a
        // replayed release): installing it would silently roll back.
        publish_built(
            &site,
            &secret,
            "2026-12-04T03:00:00Z",
            &[(
                "osv/npm",
                vec![
                    ("data", "osv-npm-20261204.json.gz", b"npm index v0"),
                    ("meta", "osv-npm-20261204.meta.json", NPM_META),
                ],
            )],
        );
        let got = run(&base, &public, catalog.path(), &["osv/npm"]).await;
        assert!(
            matches!(status(&got, "osv/npm"), Status::Failed(ref e) if e.contains("older")),
            "{got:?}"
        );
        assert_eq!(
            std::fs::read(catalog.path().join("osv/npm.json.gz")).unwrap(),
            NPM
        );

        // The same build again is fine (nothing to do).
        standard(&site, &secret);
        let got = run(&base, &public, catalog.path(), &["osv/npm"]).await;
        assert_eq!(status(&got, "osv/npm"), Status::UpToDate, "{got:?}");
    }

    #[tokio::test]
    async fn install_keeps_the_build_time() {
        let (secret, public) = generate_keypair().unwrap();
        let site = Site::default();
        standard(&site, &secret);
        let base = site.serve();
        let catalog = tempfile::tempdir().unwrap();
        run(&base, &public, catalog.path(), &["osv/npm"]).await;
        assert_eq!(
            std::fs::read(catalog.path().join("osv/npm.meta.json")).unwrap(),
            NPM_META
        );
    }

    #[tokio::test]
    async fn a_bad_signature_installs_nothing() {
        let (secret, _) = generate_keypair().unwrap();
        let (_, other_public) = generate_keypair().unwrap();
        let site = Site::default();
        standard(&site, &secret);
        let base = site.serve();
        let err = fetch_manifest(&base, &[&other_public]).await.unwrap_err();
        assert!(format!("{err:#}").contains("signature"), "{err:#}");

        // A manifest edited after signing fails too.
        let (secret, public) = generate_keypair().unwrap();
        standard(&site, &secret);
        let mut bytes = site.files.lock().unwrap()[&manifest_name()].clone();
        bytes.extend_from_slice(b" ");
        site.put(&manifest_name(), &bytes);
        assert!(fetch_manifest(&base, &[&public]).await.is_err());
    }

    #[tokio::test]
    async fn no_keys_trusts_nothing() {
        let (secret, _) = generate_keypair().unwrap();
        let site = Site::default();
        standard(&site, &secret);
        let e = fetch_manifest(&site.serve(), &[]).await.unwrap_err();
        // Said plainly, not as a signature mismatch that reads like tampering.
        assert!(
            format!("{e:#}").contains("no dataset signing keys"),
            "{e:#}"
        );
    }

    #[tokio::test]
    async fn a_manifest_caught_mid_swap_is_fetched_again() {
        // The release replaces the manifest, then its signature: a client in
        // between sees a new manifest beside the old signature.
        let (secret, public) = generate_keypair().unwrap();
        let site = Site::default();
        standard(&site, &secret);
        let good_sig = site.files.lock().unwrap()[&signature_name()].clone();
        site.put(&signature_name(), b"00");
        let later = site.clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(300));
            later.put(&signature_name(), &good_sig);
        });
        let got = fetch_manifest(&site.serve(), &[public.as_str()]).await;
        assert!(got.is_ok(), "{:#}", got.unwrap_err());
    }

    #[tokio::test]
    async fn a_mirror_without_the_signature_is_refused() {
        let (secret, public) = generate_keypair().unwrap();
        let site = Site::default();
        standard(&site, &secret);
        site.remove(&signature_name());
        let err = fetch_manifest(&site.serve(), &[&public]).await.unwrap_err();
        assert!(
            format!("{err:#}").contains("manifest-v1.json.sig"),
            "{err:#}"
        );
    }

    #[tokio::test]
    async fn a_checksum_mismatch_fails_only_that_dataset() {
        let (secret, public) = generate_keypair().unwrap();
        let site = Site::default();
        let base = site.serve();
        let catalog = tempfile::tempdir().unwrap();
        standard(&site, &secret);
        run(&base, &public, catalog.path(), &["osv/npm"]).await;

        // A new build whose npm file is not what the manifest says.
        publish(
            &site,
            &secret,
            &[
                (
                    "osv/npm",
                    vec![
                        ("data", "osv-npm-20261206.json.gz", b"npm v2"),
                        ("meta", "osv-npm-20261206.meta.json", b"{}"),
                    ],
                ),
                (
                    "kev",
                    vec![
                        ("data", "kev-20261206.json.gz", b"kev v2"),
                        ("meta", "kev-20261206.meta.json", b"{}"),
                    ],
                ),
            ],
        );
        // Same length as "npm v2", so only the hash can tell.
        site.put("osv-npm-20261206.json.gz", b"npm v3");
        let got = run(&base, &public, catalog.path(), &["osv/npm", "kev"]).await;
        assert!(
            matches!(status(&got, "osv/npm"), Status::Failed(ref e) if e.contains("sha256")),
            "{got:?}"
        );
        assert_eq!(status(&got, "kev"), Status::Installed);
        // The previous npm data is untouched, data and meta alike.
        assert_eq!(
            std::fs::read(catalog.path().join("osv/npm.json.gz")).unwrap(),
            NPM
        );
        assert_eq!(
            std::fs::read(catalog.path().join("osv/npm.meta.json")).unwrap(),
            NPM_META
        );
        assert_eq!(
            std::fs::read(catalog.path().join("threat/kev.json.gz")).unwrap(),
            b"kev v2"
        );
    }

    #[tokio::test]
    async fn a_missing_file_fails_only_its_dataset() {
        let (secret, public) = generate_keypair().unwrap();
        let site = Site::default();
        standard(&site, &secret);
        site.remove("osv-npm-20261205.meta.json");
        let catalog = tempfile::tempdir().unwrap();
        let got = run(&site.serve(), &public, catalog.path(), &["osv/npm", "kev"]).await;
        assert!(matches!(status(&got, "osv/npm"), Status::Failed(_)));
        assert_eq!(status(&got, "kev"), Status::Installed);
        // Nothing half-installed: not even the npm data file that did arrive.
        assert!(!catalog.path().join("osv/npm.json.gz").exists());
    }

    #[tokio::test]
    async fn a_changed_file_is_the_only_one_fetched() {
        let (secret, public) = generate_keypair().unwrap();
        let site = Site::default();
        let base = site.serve();
        let catalog = tempfile::tempdir().unwrap();
        standard(&site, &secret);
        run(&base, &public, catalog.path(), &["osv/npm", "kev"]).await;
        publish(
            &site,
            &secret,
            &[
                (
                    "osv/npm",
                    vec![
                        ("data", "osv-npm-20261205.json.gz", NPM),
                        ("meta", "osv-npm-20261205.meta.json", NPM_META),
                    ],
                ),
                (
                    "kev",
                    vec![
                        ("data", "kev-20261206.json.gz", b"kev v2"),
                        ("meta", "kev-20261206.meta.json", KEV_META),
                    ],
                ),
            ],
        );
        let got = run(&base, &public, catalog.path(), &["osv/npm", "kev"]).await;
        assert_eq!(status(&got, "osv/npm"), Status::UpToDate);
        assert_eq!(status(&got, "kev"), Status::Installed);
        assert_eq!(site.hits("osv-npm-20261205.json.gz"), 1);
        assert_eq!(site.hits("kev-20261206.json.gz"), 1);
    }

    #[tokio::test]
    async fn a_file_name_with_a_path_is_refused() {
        let (secret, public) = generate_keypair().unwrap();
        for bad in ["../x", "a/b", "a\\b", ".."] {
            let site = Site::default();
            publish(
                &site,
                &secret,
                &[("kev", vec![("data", bad, b"x"), ("meta", "m", b"{}")])],
            );
            let outer = tempfile::tempdir().unwrap();
            let catalog = outer.path().join("catalog");
            let got = run(&site.serve(), &public, &catalog, &["kev"]).await;
            assert!(
                matches!(status(&got, "kev"), Status::Failed(_)),
                "{bad}: {got:?}"
            );
            assert!(!outer.path().join("x").exists());
            assert!(!catalog.join("threat/kev.json.gz").exists());
        }
    }

    #[tokio::test]
    async fn a_dataset_not_in_the_manifest_fails_by_name() {
        let (secret, public) = generate_keypair().unwrap();
        let site = Site::default();
        standard(&site, &secret);
        let catalog = tempfile::tempdir().unwrap();
        let got = run(&site.serve(), &public, catalog.path(), &["epss"]).await;
        assert!(
            matches!(status(&got, "epss"), Status::Failed(ref e) if e.contains("not published")),
            "{got:?}"
        );
    }

    #[tokio::test]
    async fn a_file_url_mirror_works() {
        let (secret, public) = generate_keypair().unwrap();
        let site = Site::default();
        standard(&site, &secret);
        let mirror = tempfile::tempdir().unwrap();
        for (name, bytes) in site.files.lock().unwrap().iter() {
            std::fs::write(mirror.path().join(name), bytes).unwrap();
        }
        let base = url::Url::from_directory_path(mirror.path())
            .unwrap()
            .to_string();
        let catalog = tempfile::tempdir().unwrap();
        let got = run(&base, &public, catalog.path(), &["osv/npm", "kev"]).await;
        assert_eq!(status(&got, "osv/npm"), Status::Installed, "{got:?}");
        assert_eq!(status(&got, "kev"), Status::Installed);
    }

    #[test]
    fn sign_and_verify() {
        let (secret, public) = generate_keypair().unwrap();
        let sig = sign(b"hello", &secret).unwrap();
        verify(b"hello", &sig, &[&public]).unwrap();
        assert!(verify(b"hellO", &sig, &[&public]).is_err());
        // Any listed key will do: rotation ships the new key first.
        let (_, old) = generate_keypair().unwrap();
        verify(b"hello", &sig, &[&old, &public]).unwrap();
    }

    #[test]
    fn rfc3339_formats_utc() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(rfc3339(1_764_903_845), "2025-12-05T03:04:05Z");
    }
}
