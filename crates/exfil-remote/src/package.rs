//! Published packages as scan targets: `npm://`, `pypi://` and `crates://`.
//! The archive is downloaded from the public registry, checked against the
//! digest the registry publishes for it, and unpacked in memory.

use std::collections::HashMap;
use std::io::Read;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use base64::Engine as _;
use exfil_engine::RemoteFs;
use serde_json::Value;
use sha2::{Digest, Sha256, Sha512};

/// Largest package archive downloaded.
const MAX_ARCHIVE: u64 = 256 << 20;
/// Largest registry metadata document. npm's full documents for popular
/// packages run to tens of MB.
const MAX_METADATA: u64 = 64 << 20;
/// Largest single file kept from an archive.
const MAX_FILE: u64 = 32 << 20;
/// Most bytes kept across all files of one archive.
const MAX_TOTAL: u64 = 512 << 20;
/// Most files kept from one archive.
const MAX_FILES: usize = 50_000;

/// A package registry exfil can fetch from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Registry {
    /// registry.npmjs.org
    Npm,
    /// pypi.org
    PyPi,
    /// crates.io
    Crates,
}

impl Registry {
    fn scheme(self) -> &'static str {
        match self {
            Registry::Npm => "npm",
            Registry::PyPi => "pypi",
            Registry::Crates => "crates",
        }
    }

    /// The API base, overridable for tests and mirrors.
    fn base(self) -> String {
        let (var, default) = match self {
            Registry::Npm => ("EXFIL_NPM_REGISTRY", "https://registry.npmjs.org"),
            Registry::PyPi => ("EXFIL_PYPI_URL", "https://pypi.org"),
            Registry::Crates => ("EXFIL_CRATES_API", "https://crates.io"),
        };
        std::env::var(var)
            .ok()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| default.to_string())
            .trim_end_matches('/')
            .to_string()
    }
}

/// A package to fetch: which registry, its name, and a version when given
/// (the latest release otherwise).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageRef {
    /// Where it's published.
    pub registry: Registry,
    /// Its name, with the scope for npm (`@babel/core`).
    pub name: String,
    /// The version asked for; the latest release when `None`.
    pub version: Option<String>,
}

impl PackageRef {
    /// Parse `npm://name[@version]`, `pypi://name[==version]` or
    /// `crates://name[@version]`. `None` when `spec` has none of the schemes.
    pub fn parse(spec: &str) -> Option<Result<PackageRef>> {
        let (registry, rest) = [
            (Registry::Npm, "npm://"),
            (Registry::PyPi, "pypi://"),
            (Registry::Crates, "crates://"),
        ]
        .into_iter()
        .find_map(|(r, scheme)| spec.strip_prefix(scheme).map(|rest| (r, rest)))?;
        Some(Self::split(registry, rest.trim()))
    }

    fn split(registry: Registry, rest: &str) -> Result<PackageRef> {
        // An npm scope starts with `@`, so the version `@` is the last one
        // after the first character.
        let (name, version) = match registry {
            Registry::PyPi => match rest.split_once("==").or_else(|| rest.split_once('@')) {
                Some((n, v)) => (n, Some(v)),
                None => (rest, None),
            },
            _ => match rest[1.min(rest.len())..].rfind('@') {
                Some(i) => (&rest[..i + 1], Some(&rest[i + 2..])),
                None => (rest, None),
            },
        };
        let ok = |c: char| c.is_ascii_alphanumeric() || "-_.@/".contains(c);
        if name.is_empty() || !name.chars().all(ok) || name.contains("..") {
            bail!("bad {} package name {name:?}", registry.scheme());
        }
        if registry != Registry::Npm && name.contains(['@', '/']) {
            bail!("bad {} package name {name:?}", registry.scheme());
        }
        let version = version.map(str::trim).filter(|v| !v.is_empty());
        if let Some(v) = version {
            if !v
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "-_.+!".contains(c))
            {
                bail!("bad version {v:?}");
            }
        }
        Ok(PackageRef {
            registry,
            name: name.to_string(),
            version: version.map(String::from),
        })
    }

    /// `npm://name@version`, the prefix every file of it gets.
    pub fn display(&self, version: &str) -> String {
        format!("{}://{}@{version}", self.registry.scheme(), self.name)
    }
}

/// What to download, and the digest it must have.
#[derive(Debug, PartialEq, Eq)]
struct Artifact {
    version: String,
    url: String,
    check: Check,
}

#[derive(Debug, PartialEq, Eq)]
enum Check {
    /// npm's Subresource Integrity `sha512-<base64>`.
    Sha512(Vec<u8>),
    Sha256(String),
}

/// A downloaded package, unpacked.
pub struct PackageFs {
    root: String,
    files: HashMap<String, Vec<u8>>,
    order: Vec<String>,
    skipped: usize,
}

impl PackageFs {
    /// Resolve, download, verify and unpack `p`.
    pub async fn fetch(p: &PackageRef) -> Result<PackageFs> {
        let client = exfil_source::http::client(Duration::from_secs(120));
        let base = p.registry.base();
        let meta_url = match p.registry {
            // A scoped name is one path segment, its `/` escaped.
            Registry::Npm => format!("{base}/{}", p.name.replace('/', "%2f")),
            Registry::PyPi => match &p.version {
                Some(v) => format!("{base}/pypi/{}/{v}/json", p.name),
                None => format!("{base}/pypi/{}/json", p.name),
            },
            Registry::Crates => format!("{base}/api/v1/crates/{}", p.name),
        };
        let resp = exfil_source::http::get(&client, &meta_url).await?;
        let meta = exfil_source::http::read_capped(resp, MAX_METADATA, "package metadata").await?;
        let meta: Value = serde_json::from_slice(&meta).context("package metadata is not JSON")?;
        let art = match p.registry {
            Registry::Npm => npm_artifact(&meta, p.version.as_deref()),
            Registry::PyPi => pypi_artifact(&meta),
            Registry::Crates => crates_artifact(&meta, p, &base),
        }?;

        let resp = exfil_source::http::get(&client, &art.url).await?;
        let bytes = exfil_source::http::read_capped(resp, MAX_ARCHIVE, "package archive").await?;
        match &art.check {
            Check::Sha512(want) => {
                if Sha512::digest(&bytes).as_slice() != want.as_slice() {
                    bail!("{} doesn't match the registry's sha512", art.url);
                }
            }
            Check::Sha256(want) => {
                if !hex::encode(Sha256::digest(&bytes)).eq_ignore_ascii_case(want) {
                    bail!("{} doesn't match the registry's sha256", art.url);
                }
            }
        }
        let root = p.display(&art.version);
        let name = art.url.rsplit('/').next().unwrap_or_default().to_string();
        let unpacked = unpack(&name, &bytes)?;
        let mut files = HashMap::new();
        let mut order = Vec::new();
        for (inner, data) in unpacked.files {
            let path = format!("{root}!{inner}");
            order.push(path.clone());
            files.insert(path, data);
        }
        Ok(PackageFs {
            root,
            files,
            order,
            skipped: unpacked.skipped,
        })
    }

    /// `npm://name@version`: the prefix of every path this package yields.
    pub fn root(&self) -> &str {
        &self.root
    }

    /// One line describing what was scanned.
    pub fn summary_line(&self) -> String {
        let mut line = format!("package {}: {} files", self.root, self.files.len());
        if self.skipped > 0 {
            line.push_str(&format!(", {} left out for size", self.skipped));
        }
        line
    }
}

#[async_trait]
impl RemoteFs for PackageFs {
    fn host(&self) -> &str {
        &self.root
    }

    async fn list(&self, _root: &str) -> Result<Vec<String>> {
        Ok(self.order.clone())
    }

    async fn read(&self, path: &str) -> Result<Vec<u8>> {
        self.files
            .get(path)
            .cloned()
            .with_context(|| format!("not in the package: {path}"))
    }
}

fn npm_artifact(meta: &Value, version: Option<&str>) -> Result<Artifact> {
    let version = match version {
        Some(v) => v.to_string(),
        None => meta
            .pointer("/dist-tags/latest")
            .and_then(Value::as_str)
            .context("package has no latest version")?
            .to_string(),
    };
    let dist = meta
        .get("versions")
        .and_then(|v| v.get(&version))
        .and_then(|v| v.get("dist"))
        .with_context(|| format!("no version {version}"))?;
    let url = dist
        .get("tarball")
        .and_then(Value::as_str)
        .context("version has no tarball")?
        .to_string();
    let integrity = dist
        .get("integrity")
        .and_then(Value::as_str)
        .and_then(|i| i.split_whitespace().find_map(|h| h.strip_prefix("sha512-")))
        .context("version has no sha512 integrity")?;
    let digest = base64::engine::general_purpose::STANDARD
        .decode(integrity)
        .context("bad integrity value")?;
    Ok(Artifact {
        version,
        url,
        check: Check::Sha512(digest),
    })
}

/// The source distribution when there is one, since it holds the build
/// scripts; otherwise the first wheel.
fn pypi_artifact(meta: &Value) -> Result<Artifact> {
    let version = meta
        .pointer("/info/version")
        .and_then(Value::as_str)
        .context("package has no version")?
        .to_string();
    let urls = meta
        .get("urls")
        .and_then(Value::as_array)
        .context("release has no files")?;
    let pick = urls
        .iter()
        .find(|u| u.get("packagetype").and_then(Value::as_str) == Some("sdist"))
        .or_else(|| urls.first())
        .with_context(|| format!("release {version} has no files"))?;
    Ok(Artifact {
        version,
        url: pick
            .get("url")
            .and_then(Value::as_str)
            .context("file has no url")?
            .to_string(),
        check: Check::Sha256(
            pick.pointer("/digests/sha256")
                .and_then(Value::as_str)
                .context("file has no sha256")?
                .to_string(),
        ),
    })
}

fn crates_artifact(meta: &Value, p: &PackageRef, base: &str) -> Result<Artifact> {
    let version = match &p.version {
        Some(v) => v.clone(),
        None => meta
            .pointer("/crate/max_stable_version")
            .and_then(Value::as_str)
            .or_else(|| meta.pointer("/crate/max_version").and_then(Value::as_str))
            .context("crate has no version")?
            .to_string(),
    };
    let entry = meta
        .get("versions")
        .and_then(Value::as_array)
        .and_then(|vs| {
            vs.iter()
                .find(|v| v.get("num").and_then(Value::as_str) == Some(version.as_str()))
        })
        .with_context(|| format!("no version {version}"))?;
    let checksum = entry
        .get("checksum")
        .and_then(Value::as_str)
        .context("version has no checksum")?
        .to_string();
    let path = entry
        .get("dl_path")
        .and_then(Value::as_str)
        .map(String::from)
        .unwrap_or_else(|| format!("/api/v1/crates/{}/{version}/download", p.name));
    Ok(Artifact {
        version,
        url: format!("{base}{path}"),
        check: Check::Sha256(checksum),
    })
}

/// Files unpacked from an archive, and how many were left out for size.
struct Unpacked {
    files: Vec<(String, Vec<u8>)>,
    skipped: usize,
}

/// Unpack a `.tgz`/`.tar.gz`/`.crate` or a `.zip`/`.whl`, by its bytes.
fn unpack(name: &str, bytes: &[u8]) -> Result<Unpacked> {
    let mut out = Unpacked {
        files: Vec::new(),
        skipped: 0,
    };
    let mut total = 0u64;
    let mut keep =
        |out: &mut Unpacked, path: String, size: u64, read: &mut dyn Read| -> Result<bool> {
            if out.files.len() >= MAX_FILES || total + size.min(MAX_FILE) > MAX_TOTAL {
                return Ok(false);
            }
            if size > MAX_FILE {
                out.skipped += 1;
                return Ok(true);
            }
            let mut data = Vec::with_capacity(size as usize);
            read.take(MAX_FILE).read_to_end(&mut data)?;
            total += data.len() as u64;
            out.files.push((path, data));
            Ok(true)
        };
    if bytes.starts_with(b"PK\x03\x04") {
        let mut zip = zip::ZipArchive::new(std::io::Cursor::new(bytes))
            .with_context(|| format!("read {name} as a zip"))?;
        let count = zip.len();
        for i in 0..count {
            let mut f = zip.by_index(i)?;
            if !f.is_file() {
                continue;
            }
            let path = f.name()?.to_string();
            let size = f.size();
            if !keep(&mut out, path, size, &mut f)? {
                out.skipped += count - i;
                break;
            }
        }
    } else if bytes.starts_with(&[0x1f, 0x8b]) {
        let mut tar = tar::Archive::new(flate2::read::GzDecoder::new(bytes));
        for entry in tar
            .entries()
            .with_context(|| format!("read {name} as a tar"))?
        {
            let mut entry = entry?;
            if entry.header().entry_type() != tar::EntryType::Regular {
                continue;
            }
            let path = entry.path()?.to_string_lossy().into_owned();
            let size = entry.size();
            if !keep(&mut out, path, size, &mut entry)? {
                out.skipped += 1;
                break;
            }
        }
    } else {
        bail!("{name} is neither a gzip tar nor a zip");
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image::testreg::{gzip, tar_of};

    #[test]
    fn package_refs_parse() {
        let p = |s: &str| PackageRef::parse(s).unwrap().unwrap();
        assert_eq!(p("npm://lodash").version, None);
        let scoped = p("npm://@babel/core@7.24.0");
        assert_eq!(scoped.name, "@babel/core");
        assert_eq!(scoped.version.as_deref(), Some("7.24.0"));
        assert_eq!(p("npm://@types/node").name, "@types/node");
        assert_eq!(p("npm://@types/node").version, None);
        let py = p("pypi://requests==2.31.0");
        assert_eq!(
            (py.name.as_str(), py.version.as_deref()),
            ("requests", Some("2.31.0"))
        );
        assert_eq!(
            p("crates://serde@1.0.200").version.as_deref(),
            Some("1.0.200")
        );
        assert!(PackageRef::parse("crates://../x").unwrap().is_err());
        assert!(PackageRef::parse("pypi://a/b").unwrap().is_err());
        assert!(PackageRef::parse("npm://x@1.0;rm").unwrap().is_err());
        assert!(PackageRef::parse("./dir").is_none());
    }

    #[test]
    fn archives_unpack_with_caps() {
        let tgz = gzip(&tar_of(&[
            ("package/index.js", b"x"),
            ("package/.env", b"KEY=1"),
        ]));
        let u = unpack("a.tgz", &tgz).unwrap();
        let names: Vec<_> = u.files.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, ["package/index.js", "package/.env"]);

        let mut zip_bytes = Vec::new();
        {
            use std::io::Write;
            let mut w = zip::ZipWriter::new(std::io::Cursor::new(&mut zip_bytes));
            let opts: zip::write::FileOptions<()> = zip::write::FileOptions::default();
            w.start_file("pkg/__init__.py", opts).unwrap();
            w.write_all(b"import os").unwrap();
            w.finish().unwrap();
        }
        let u = unpack("a.whl", &zip_bytes).unwrap();
        assert_eq!(u.files[0].0, "pkg/__init__.py");
        assert!(unpack("a.bin", b"nope").is_err());
    }

    /// Serve the routes `make` builds (given the server's base URL) from a
    /// local server; returns the base URL.
    fn serve(make: impl FnOnce(&str) -> HashMap<String, Vec<u8>>) -> String {
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let base = format!("http://{}", server.server_addr().to_ip().unwrap());
        let routes = make(&base);
        std::thread::spawn(move || {
            for req in server.incoming_requests() {
                let resp = match routes.get(req.url()) {
                    Some(b) => tiny_http::Response::from_data(b.clone()),
                    None => tiny_http::Response::from_data(Vec::new()).with_status_code(404),
                };
                let _ = req.respond(resp);
            }
        });
        base
    }

    /// The whole fetch against a fake npm registry, and a tampered tarball
    /// refused. One test, since both set the registry variable.
    #[tokio::test]
    async fn npm_packages_are_fetched_and_checked() {
        let tgz = gzip(&tar_of(&[(
            "package/.env",
            b"AWS_KEY=AKIA0123456789ABCDEF",
        )]));
        let sri = base64::engine::general_purpose::STANDARD.encode(Sha512::digest(&tgz));
        let doc = |url: String| {
            serde_json::to_vec(&serde_json::json!({
                "dist-tags": {"latest": "1.0.0"},
                "versions": {"1.0.0": {"dist": {"tarball": url, "integrity": format!("sha512-{sri}")}}},
            }))
            .unwrap()
        };

        let good = serve(|base| {
            HashMap::from([
                ("/@acme%2fwidget".to_string(), doc(format!("{base}/t.tgz"))),
                ("/t.tgz".to_string(), tgz.clone()),
            ])
        });
        std::env::set_var("EXFIL_NPM_REGISTRY", &good);
        let p = PackageRef::parse("npm://@acme/widget").unwrap().unwrap();
        let fs = PackageFs::fetch(&p).await.unwrap();
        assert_eq!(fs.root(), "npm://@acme/widget@1.0.0");
        assert_eq!(
            fs.list("").await.unwrap(),
            ["npm://@acme/widget@1.0.0!package/.env"]
        );

        // The tarball served isn't the one the integrity names.
        let tampered = serve(|base| {
            HashMap::from([
                ("/x".to_string(), doc(format!("{base}/t.tgz"))),
                (
                    "/t.tgz".to_string(),
                    gzip(&tar_of(&[("package/a", b"changed")])),
                ),
            ])
        });
        std::env::set_var("EXFIL_NPM_REGISTRY", &tampered);
        let p = PackageRef::parse("npm://x").unwrap().unwrap();
        let err = PackageFs::fetch(&p).await.err().unwrap();
        assert!(err.to_string().contains("sha512"), "{err:#}");
        std::env::remove_var("EXFIL_NPM_REGISTRY");
    }

    #[test]
    fn pypi_prefers_the_sdist_and_crates_build_the_download_url() {
        let meta = serde_json::json!({
            "info": {"version": "2.31.0"},
            "urls": [
                {"packagetype": "bdist_wheel", "url": "https://f/r.whl", "digests": {"sha256": "aa"}},
                {"packagetype": "sdist", "url": "https://f/r.tar.gz", "digests": {"sha256": "bb"}},
            ],
        });
        let a = pypi_artifact(&meta).unwrap();
        assert_eq!(a.url, "https://f/r.tar.gz");
        assert_eq!(a.check, Check::Sha256("bb".into()));

        let meta = serde_json::json!({
            "crate": {"max_stable_version": "1.0.1"},
            "versions": [
                {"num": "1.0.1", "checksum": "cc", "dl_path": "/api/v1/crates/x/1.0.1/download"},
            ],
        });
        let p = PackageRef::parse("crates://x").unwrap().unwrap();
        let a = crates_artifact(&meta, &p, "https://crates.io").unwrap();
        assert_eq!(a.url, "https://crates.io/api/v1/crates/x/1.0.1/download");
        assert_eq!(a.version, "1.0.1");
    }
}
