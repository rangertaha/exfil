//! Named upstreams that need more than a URL: Neo23x0's signature-base YARA
//! rules (`sigbase://yara`), abuse.ch's Feodo Tracker C2 list
//! (`abusech://feodo`), and Trivy's Rego checks (`trivy://checks`, files in
//! the catalog rather than a dataset).

use std::io::Read;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use exfil_core::{Dataset, Rule, Severity};

use crate::Source;

/// signature-base, as a tarball of the default branch.
const SIGBASE_URL: &str =
    "https://github.com/Neo23x0/signature-base/archive/refs/heads/master.tar.gz";
/// Feodo Tracker's botnet C2 IP list. Public; abuse.ch's other exports need
/// an Auth-Key.
const FEODO_URL: &str = "https://feodotracker.abuse.ch/downloads/ipblocklist.csv";
/// trivy-checks, as a tarball of the default branch.
const TRIVY_CHECKS_URL: &str =
    "https://github.com/aquasecurity/trivy-checks/archive/refs/heads/main.tar.gz";

/// Largest tarball unpacked here, and the most it may unpack to.
const MAX_TARBALL: u64 = 64 << 20;
const MAX_UNPACKED: u64 = 512 << 20;

/// `sigbase://yara`: each of signature-base's `.yar` files as one YARA
/// rule source, so a file's imports and private rules stay together.
pub struct SigbaseSource {
    /// Where to download from; the GitHub tarball by default.
    pub url: String,
}

impl Default for SigbaseSource {
    fn default() -> Self {
        Self {
            url: SIGBASE_URL.into(),
        }
    }
}

#[async_trait]
impl Source for SigbaseSource {
    fn name(&self) -> &str {
        "sigbase"
    }

    fn handles(&self, scheme: &str) -> bool {
        scheme == "sigbase"
    }

    async fn fetch(&self, reference: &str) -> Result<Dataset> {
        if reference != "sigbase://yara" {
            bail!("unknown signature-base set {reference:?} (known: sigbase://yara)");
        }
        let tarball = download(&self.url, "signature-base").await?;
        Ok(Dataset {
            name: "signature-base".into(),
            rules: sigbase_rules(&tarball)?,
        })
    }
}

/// The YARA files under `yara/` in a signature-base tarball.
fn sigbase_rules(tarball: &[u8]) -> Result<Vec<Rule>> {
    let mut rules = Vec::new();
    for (path, data) in untar_gz(tarball, |p| {
        p.split('/').nth(1) == Some("yara") && (p.ends_with(".yar") || p.ends_with(".yara"))
    })? {
        let stem = path
            .rsplit('/')
            .next()
            .unwrap_or(&path)
            .trim_end_matches(".yara")
            .trim_end_matches(".yar")
            .to_string();
        rules.push(Rule {
            name: format!("yara:{stem}"),
            pattern: format!("yara:{}", String::from_utf8_lossy(&data)),
            description: "YARA rules from Neo23x0 signature-base".into(),
            severity: Some(Severity::High),
            cwe: Some("CWE-506".into()),
            cve: None,
        });
    }
    if rules.is_empty() {
        bail!("no YARA files in the signature-base download");
    }
    Ok(rules)
}

/// `abusech://feodo`: Feodo Tracker's botnet C2 addresses as IOC rules.
pub struct AbuseChSource {
    /// Where to download from; abuse.ch by default.
    pub url: String,
}

impl Default for AbuseChSource {
    fn default() -> Self {
        Self {
            url: FEODO_URL.into(),
        }
    }
}

#[async_trait]
impl Source for AbuseChSource {
    fn name(&self) -> &str {
        "abusech"
    }

    fn handles(&self, scheme: &str) -> bool {
        scheme == "abusech"
    }

    async fn fetch(&self, reference: &str) -> Result<Dataset> {
        match reference {
            "abusech://feodo" => {}
            "abusech://urlhaus" | "abusech://threatfox" | "abusech://malwarebazaar" => bail!(
                "{reference}: abuse.ch exports need an Auth-Key now; download the export \
                 yourself and add it as a file or URL feed"
            ),
            other => bail!("unknown abuse.ch feed {other:?} (known: abusech://feodo)"),
        }
        let resp = crate::http::get(&crate::http_client(), &self.url)
            .await
            .context("download the Feodo Tracker list")?;
        let csv =
            crate::http::read_capped(resp, crate::http::MAX_SMALL, "Feodo Tracker list").await?;
        Ok(Dataset {
            name: "abusech-feodo".into(),
            rules: crate::feed::parse(
                "abusech-feodo",
                crate::feed::FeedFormat::Iocs,
                feodo_ips(&String::from_utf8_lossy(&csv)).as_bytes(),
            )?,
        })
    }
}

/// The `dst_ip` column of Feodo Tracker's CSV, one per line.
fn feodo_ips(csv: &str) -> String {
    let mut out = String::new();
    for line in csv.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("\"first_seen") {
            continue;
        }
        if let Some(ip) = line.split(',').nth(1) {
            let ip = ip.trim().trim_matches('"');
            if ip.parse::<std::net::IpAddr>().is_ok() {
                out.push_str(ip);
                out.push('\n');
            }
        }
    }
    out
}

/// Where `trivy://checks` installs: `<catalog>/rego/trivy-checks`.
pub fn trivy_checks_dir(catalog: &Path) -> PathBuf {
    catalog.join("rego").join("trivy-checks")
}

/// Download Trivy's checks and their shared library into
/// [`trivy_checks_dir`], replacing what was there. Returns how many `.rego`
/// files were installed.
pub async fn install_trivy_checks(catalog: &Path, url: Option<&str>) -> Result<usize> {
    let tarball = download(url.unwrap_or(TRIVY_CHECKS_URL), "trivy-checks").await?;
    let files = untar_gz(&tarball, |p| {
        let mut parts = p.split('/').skip(1);
        matches!(parts.next(), Some("checks" | "lib"))
            && p.ends_with(".rego")
            && !p.ends_with("_test.rego")
    })?;
    if files.is_empty() {
        bail!("no .rego files in the trivy-checks download");
    }
    let dest = trivy_checks_dir(catalog);
    let parent = dest
        .parent()
        .context("trivy-checks has no parent directory")?;
    std::fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    let staging = tempfile::Builder::new()
        .prefix(".trivy-checks-")
        .tempdir_in(parent)?;
    for (path, data) in &files {
        // Drop the tarball's top directory (`trivy-checks-main/`).
        let rel = path.split_once('/').map_or(path.as_str(), |(_, r)| r);
        let out = staging.path().join(rel);
        if let Some(dir) = out.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(&out, data).with_context(|| format!("write {}", out.display()))?;
    }
    if dest.exists() {
        std::fs::remove_dir_all(&dest).with_context(|| format!("remove {}", dest.display()))?;
    }
    std::fs::rename(staging.keep(), &dest)
        .with_context(|| format!("install {}", dest.display()))?;
    Ok(files.len())
}

async fn download(url: &str, what: &str) -> Result<Vec<u8>> {
    let resp = crate::http::get(&crate::http_client(), url)
        .await
        .with_context(|| format!("download {what}"))?;
    crate::http::read_capped(resp, MAX_TARBALL, what).await
}

/// The regular files in a gzip tarball whose paths `keep` accepts, with no
/// `..` or absolute paths, within [`MAX_UNPACKED`].
fn untar_gz(bytes: &[u8], keep: impl Fn(&str) -> bool) -> Result<Vec<(String, Vec<u8>)>> {
    let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(bytes));
    let mut out = Vec::new();
    let mut total = 0u64;
    for entry in archive.entries().context("read the tarball")? {
        let mut entry = entry.context("read the tarball")?;
        if entry.header().entry_type() != tar::EntryType::Regular {
            continue;
        }
        let path = entry.path()?.to_string_lossy().into_owned();
        if path.starts_with('/') || path.split('/').any(|c| c == "..") || !keep(&path) {
            continue;
        }
        total += entry.size();
        if total > MAX_UNPACKED {
            bail!(
                "the tarball unpacks to more than {} MiB",
                MAX_UNPACKED >> 20
            );
        }
        let mut data = Vec::with_capacity(entry.size() as usize);
        entry.read_to_end(&mut data)?;
        out.push((path, data));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tarball(files: &[(&str, &str)]) -> Vec<u8> {
        let mut b = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::fast(),
        ));
        for (path, data) in files {
            let mut h = tar::Header::new_old();
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            // Written by hand: the builder refuses `..`, which a hostile
            // tarball can still hold.
            h.as_old_mut().name[..path.len()].copy_from_slice(path.as_bytes());
            h.set_cksum();
            b.append(&h, data.as_bytes()).unwrap();
        }
        b.into_inner().unwrap().finish().unwrap()
    }

    #[test]
    fn signature_base_files_become_whole_rule_sources() {
        let t = tarball(&[
            (
                "signature-base-master/yara/apt_x.yar",
                "import \"pe\"\nrule A { condition: true }",
            ),
            ("signature-base-master/iocs/hash-iocs.txt", "x"),
            ("signature-base-master/README.md", "x"),
        ]);
        let rules = sigbase_rules(&t).unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].name, "yara:apt_x");
        assert!(rules[0].pattern.starts_with("yara:import \"pe\""));
    }

    #[test]
    fn feodo_lines_give_their_ips() {
        let csv = "# header\n\"first_seen_utc\",\"dst_ip\",\"dst_port\"\n\
            \"2022-06-04 21:24:53\",\"162.243.103.246\",\"8080\",\"offline\"\n\
            \"bad\",\"not-an-ip\",\"1\"\n";
        assert_eq!(feodo_ips(csv), "162.243.103.246\n");
    }

    #[tokio::test]
    async fn trivy_checks_install_only_rego_files() {
        let t = tarball(&[
            ("trivy-checks-main/checks/kubernetes/a.rego", "package a"),
            (
                "trivy-checks-main/checks/kubernetes/a_test.rego",
                "package a_test",
            ),
            ("trivy-checks-main/lib/kubernetes.rego", "package lib"),
            ("trivy-checks-main/cmd/main.go", "package main"),
            ("trivy-checks-main/../escape.rego", "package x"),
        ]);
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let url = format!("http://{}/t.tgz", server.server_addr().to_ip().unwrap());
        std::thread::spawn(move || {
            if let Ok(req) = server.recv() {
                let _ = req.respond(tiny_http::Response::from_data(t));
            }
        });
        let catalog = tempfile::tempdir().unwrap();
        let n = install_trivy_checks(catalog.path(), Some(&url))
            .await
            .unwrap();
        assert_eq!(n, 2);
        let dir = trivy_checks_dir(catalog.path());
        assert!(dir.join("checks/kubernetes/a.rego").is_file());
        assert!(dir.join("lib/kubernetes.rego").is_file());
        assert!(!dir.join("checks/kubernetes/a_test.rego").exists());
        assert!(!catalog.path().join("rego/escape.rego").exists());
    }
}
