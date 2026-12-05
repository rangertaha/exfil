//! Exploit data that says how urgent a known vulnerability is: CISA's Known
//! Exploited Vulnerabilities catalog (KEV) and FIRST's Exploit Prediction
//! Scoring System (EPSS). Like the OSV index, both are files under the catalog
//! directory (`threat/`), written by `exfil dataset update cisa://kev` /
//! `first://epss` (or installed by `exfil init`) and only ever read by scans.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

/// One CVE in CISA's Known Exploited Vulnerabilities catalog.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KevEntry {
    /// The CVE id, e.g. `CVE-2021-44228`.
    pub cve: String,
    /// When CISA added it (`YYYY-MM-DD`).
    pub date_added: String,
    /// CISA's remediation due date for federal agencies (`YYYY-MM-DD`).
    pub due_date: String,
    /// Whether it is known to be used in ransomware campaigns.
    pub ransomware: bool,
    /// CISA's name for the vulnerability.
    pub name: String,
}

/// A CVE's EPSS score: the probability of exploitation in the next 30 days,
/// and where that probability ranks among all scored CVEs.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Epss {
    /// Probability, 0 to 1.
    pub score: f32,
    /// Percentile, 0 to 1.
    pub percentile: f32,
}

/// What a KEV or EPSS file holds and when it was built.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ThreatMeta {
    /// Where the data came from (a URL).
    pub source: String,
    /// The source's own version: KEV's `catalogVersion`, EPSS's `score_date`.
    pub version: String,
    /// When it was downloaded from the source (seconds since the epoch). A
    /// published copy keeps the build's time, so staleness stays truthful.
    pub downloaded_unix: u64,
    /// Number of CVEs.
    pub records: usize,
}

/// The directory KEV and EPSS live in, beside the OSV index.
pub fn threat_dir(catalog: &Path) -> PathBuf {
    catalog.join("threat")
}

const KEV: &str = "kev";
const EPSS: &str = "epss";

fn data_path(dir: &Path, name: &str) -> PathBuf {
    dir.join(format!("{name}.json.gz"))
}

fn meta_path(dir: &Path, name: &str) -> PathBuf {
    dir.join(format!("{name}.meta.json"))
}

/// Write the KEV catalog and its metadata (data first: metadata present means
/// the data beside it is complete).
pub fn write_kev(dir: &Path, entries: &[KevEntry], meta: &ThreatMeta) -> Result<()> {
    write(dir, KEV, entries, meta)
}

/// Write EPSS scores (CVE → score) and their metadata.
pub fn write_epss(dir: &Path, scores: &HashMap<String, Epss>, meta: &ThreatMeta) -> Result<()> {
    write(dir, EPSS, scores, meta)
}

fn write<T: Serialize + ?Sized>(dir: &Path, name: &str, data: &T, meta: &ThreatMeta) -> Result<()> {
    std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    serde_json::to_writer(&mut gz, data).with_context(|| format!("encode {name}"))?;
    gz.flush()?;
    super::write_atomic(&data_path(dir, name), &gz.finish()?)?;
    let meta_json = serde_json::to_vec_pretty(meta).context("encode metadata")?;
    super::write_atomic(&meta_path(dir, name), &meta_json)
}

/// The KEV metadata, if KEV was downloaded.
pub fn read_kev_meta(dir: &Path) -> Option<ThreatMeta> {
    read_meta(dir, KEV)
}

/// The EPSS metadata, if EPSS was downloaded.
pub fn read_epss_meta(dir: &Path) -> Option<ThreatMeta> {
    read_meta(dir, EPSS)
}

fn read_meta(dir: &Path, name: &str) -> Option<ThreatMeta> {
    let bytes = std::fs::read(meta_path(dir, name)).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn read_data<T: serde::de::DeserializeOwned + Default>(dir: &Path, name: &str) -> Result<T> {
    let path = data_path(dir, name);
    let file = match std::fs::File::open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(T::default()),
        Err(e) => return Err(e).with_context(|| format!("open {}", path.display())),
    };
    let mut json = Vec::new();
    flate2::read::GzDecoder::new(file)
        .read_to_end(&mut json)
        .with_context(|| format!("read {}", path.display()))?;
    serde_json::from_slice(&json).with_context(|| format!("parse {}", path.display()))
}

/// KEV and EPSS, loaded for lookups during a scan. Missing files load empty:
/// without them findings are simply not annotated.
#[derive(Debug, Default)]
pub struct ThreatIntel {
    kev: HashMap<String, KevEntry>,
    epss: HashMap<String, Epss>,
}

impl ThreatIntel {
    /// Load whatever KEV and EPSS data `dir` holds. Each is loaded on its own:
    /// a file that exists but cannot be read leaves that one empty, so a
    /// corrupt EPSS download does not take KEV annotations down with it.
    pub fn load(dir: &Path) -> Result<Self> {
        let kev: Vec<KevEntry> = read_data(dir, KEV).unwrap_or_default();
        Ok(Self {
            kev: kev.into_iter().map(|e| (e.cve.clone(), e)).collect(),
            epss: read_data(dir, EPSS).unwrap_or_default(),
        })
    }

    /// The KEV entry for `cve`, if CISA lists it as exploited.
    pub fn kev(&self, cve: &str) -> Option<&KevEntry> {
        self.kev.get(cve)
    }

    /// The EPSS score for `cve`, if it has one.
    pub fn epss(&self, cve: &str) -> Option<Epss> {
        self.epss.get(cve).copied()
    }

    /// Whether there is no data at all.
    pub fn is_empty(&self) -> bool {
        self.kev.is_empty() && self.epss.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta(records: usize) -> ThreatMeta {
        ThreatMeta {
            source: "test".into(),
            version: "v1".into(),
            downloaded_unix: 1_700_000_000,
            records,
        }
    }

    #[test]
    fn kev_and_epss_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let kev = vec![KevEntry {
            cve: "CVE-2021-44228".into(),
            date_added: "2021-12-10".into(),
            due_date: "2021-12-24".into(),
            ransomware: true,
            name: "Apache Log4j2 RCE".into(),
        }];
        write_kev(dir.path(), &kev, &meta(1)).unwrap();
        let mut scores = HashMap::new();
        scores.insert(
            "CVE-2021-44228".to_string(),
            Epss {
                score: 0.94,
                percentile: 0.97,
            },
        );
        write_epss(dir.path(), &scores, &meta(1)).unwrap();

        let intel = ThreatIntel::load(dir.path()).unwrap();
        let k = intel.kev("CVE-2021-44228").expect("in KEV");
        assert!(k.ransomware);
        assert_eq!(k.date_added, "2021-12-10");
        let e = intel.epss("CVE-2021-44228").expect("scored");
        assert_eq!((e.score, e.percentile), (0.94, 0.97));
        assert!(intel.kev("CVE-2000-0001").is_none());
    }

    /// A corrupt EPSS file must not take KEV down with it.
    #[test]
    fn a_corrupt_epss_file_keeps_kev() {
        let dir = tempfile::tempdir().unwrap();
        let kev = vec![KevEntry {
            cve: "CVE-2021-44228".into(),
            date_added: "2021-12-10".into(),
            due_date: String::new(),
            ransomware: true,
            name: "Apache Log4j2 RCE".into(),
        }];
        write_kev(dir.path(), &kev, &meta(1)).unwrap();
        std::fs::write(data_path(dir.path(), EPSS), b"not gzip").unwrap();
        let intel = ThreatIntel::load(dir.path()).unwrap();
        assert!(intel.kev("CVE-2021-44228").is_some());
    }

    #[test]
    fn missing_files_load_empty() {
        let dir = tempfile::tempdir().unwrap();
        assert!(ThreatIntel::load(&dir.path().join("nope"))
            .unwrap()
            .is_empty());
    }

    #[test]
    fn meta_is_readable_without_the_data() {
        let dir = tempfile::tempdir().unwrap();
        assert!(read_epss_meta(dir.path()).is_none());
        write_epss(dir.path(), &HashMap::new(), &meta(1)).unwrap();
        assert_eq!(read_epss_meta(dir.path()).unwrap().records, 1);
        assert!(read_kev_meta(dir.path()).is_none());
    }

    #[test]
    fn threat_dir_is_beside_osv() {
        assert_eq!(threat_dir(Path::new("/c")), Path::new("/c/threat"));
    }
}
