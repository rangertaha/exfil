//! Published packages as scan targets: `npm://`, `pypi://`, `crates://`,
//! `gem://`, `nuget://`, `maven://` and `go://`.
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
    /// rubygems.org
    Gem,
    /// nuget.org
    NuGet,
    /// Maven Central, `group:artifact`
    Maven,
    /// The Go module proxy
    Go,
}

/// Each registry's scheme.
const SCHEMES: [(Registry, &str); 7] = [
    (Registry::Npm, "npm://"),
    (Registry::PyPi, "pypi://"),
    (Registry::Crates, "crates://"),
    (Registry::Gem, "gem://"),
    (Registry::NuGet, "nuget://"),
    (Registry::Maven, "maven://"),
    (Registry::Go, "go://"),
];

impl Registry {
    fn scheme(self) -> &'static str {
        SCHEMES
            .iter()
            .find(|(r, _)| *r == self)
            .map_or("", |(_, s)| s.trim_end_matches("://"))
    }

    /// The API base, overridable for tests and mirrors.
    fn base(self) -> String {
        let (var, default) = match self {
            Registry::Npm => ("EXFIL_NPM_REGISTRY", "https://registry.npmjs.org"),
            Registry::PyPi => ("EXFIL_PYPI_URL", "https://pypi.org"),
            Registry::Crates => ("EXFIL_CRATES_API", "https://crates.io"),
            Registry::Gem => ("EXFIL_RUBYGEMS_URL", "https://rubygems.org"),
            Registry::NuGet => ("EXFIL_NUGET_URL", "https://api.nuget.org"),
            Registry::Maven => ("EXFIL_MAVEN_URL", "https://repo1.maven.org/maven2"),
            Registry::Go => ("EXFIL_GOPROXY", "https://proxy.golang.org"),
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
    /// Parse `<scheme>://name[@version]` (`pypi://` also takes
    /// `name==version`). `None` when `spec` has none of the schemes.
    pub fn parse(spec: &str) -> Option<Result<PackageRef>> {
        let (registry, rest) = SCHEMES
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
            _ => {
                let first = rest.chars().next().map_or(0, char::len_utf8);
                match rest[first..].rfind('@') {
                    Some(i) => (&rest[..first + i], Some(&rest[first + i + 1..])),
                    None => (rest, None),
                }
            }
        };
        let ok = |c: char| c.is_ascii_alphanumeric() || "-_.@/:~".contains(c);
        let bad = name.is_empty()
            || !name.chars().all(ok)
            || name.contains("..")
            || name.starts_with(['/', '.', '-'])
            || match registry {
                Registry::Npm => name.contains([':', '~']),
                Registry::Go => name.contains(['@', ':']),
                Registry::Maven => name.matches(':').count() != 1 || name.contains(['@', '/', '~']),
                _ => name.contains(['@', '/', ':', '~']),
            };
        if bad {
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
    /// npm's Subresource Integrity `sha512-<base64>`, and NuGet's hash.
    Sha512(Vec<u8>),
    Sha256(String),
    /// Maven Central's oldest artifacts publish nothing stronger.
    Sha1(String),
    /// Go's `h1:` hash of the module zip's files, from the checksum database.
    GoH1(String),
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
        let art = match p.registry {
            Registry::Npm => {
                // A scoped name is one path segment, its `/` escaped.
                let meta = json(&client, &format!("{base}/{}", p.name.replace('/', "%2f"))).await?;
                npm_artifact(&meta, p.version.as_deref())
            }
            Registry::PyPi => {
                let url = match &p.version {
                    Some(v) => format!("{base}/pypi/{}/{v}/json", p.name),
                    None => format!("{base}/pypi/{}/json", p.name),
                };
                pypi_artifact(&json(&client, &url).await?)
            }
            Registry::Crates => {
                let meta = json(&client, &format!("{base}/api/v1/crates/{}", p.name)).await?;
                crates_artifact(&meta, p, &base)
            }
            Registry::Gem => {
                let meta =
                    json(&client, &format!("{base}/api/v1/versions/{}.json", p.name)).await?;
                gem_artifact(&meta, p, &base)
            }
            Registry::NuGet => nuget_artifact(&client, p, &base).await,
            Registry::Maven => maven_artifact(&client, p, &base).await,
            Registry::Go => go_artifact(&client, p, &base).await,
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
            Check::Sha1(want) => {
                let got = hex::encode(<sha1::Sha1 as sha1::Digest>::digest(&bytes));
                if !got.eq_ignore_ascii_case(want) {
                    bail!("{} doesn't match the registry's sha1", art.url);
                }
            }
            Check::GoH1(want) => {
                if go_h1(&bytes)? != *want {
                    bail!("{} doesn't match the Go checksum database", art.url);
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

    fn listed_under(&self) -> Option<String> {
        Some(self.root.clone())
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

/// GET `url` as JSON, capped.
async fn json(client: &reqwest::Client, url: &str) -> Result<Value> {
    serde_json::from_slice(&text(client, url).await?).with_context(|| format!("{url} is not JSON"))
}

/// GET `url`'s body, capped.
async fn text(client: &reqwest::Client, url: &str) -> Result<Vec<u8>> {
    let resp = exfil_source::http::get(client, url).await?;
    exfil_source::http::read_capped(resp, MAX_METADATA, "package metadata").await
}

/// The newest of `versions` that isn't a prerelease, else the newest.
fn latest<'a>(versions: impl DoubleEndedIterator<Item = &'a str> + Clone) -> Option<&'a str> {
    versions
        .clone()
        .rev()
        .find(|v| !v.contains('-'))
        .or_else(|| versions.clone().next_back())
}

/// rubygems.org lists versions newest first, each with its sha256.
fn gem_artifact(meta: &Value, p: &PackageRef, base: &str) -> Result<Artifact> {
    let versions = meta.as_array().context("gem has no versions")?;
    let entry = versions
        .iter()
        .filter(|v| v.get("platform").and_then(Value::as_str).unwrap_or("ruby") == "ruby")
        .find(|v| match &p.version {
            Some(want) => v.get("number").and_then(Value::as_str) == Some(want.as_str()),
            None => v.get("prerelease").and_then(Value::as_bool) != Some(true),
        })
        .with_context(|| format!("no version {}", p.version.as_deref().unwrap_or("released")))?;
    let version = entry
        .get("number")
        .and_then(Value::as_str)
        .context("version has no number")?
        .to_string();
    Ok(Artifact {
        url: format!("{base}/downloads/{}-{version}.gem", p.name),
        check: Check::Sha256(
            entry
                .get("sha")
                .and_then(Value::as_str)
                .context("version has no sha")?
                .to_string(),
        ),
        version,
    })
}

/// nuget.org: versions from the flat container, the hash from the catalog
/// entry the registration points at.
async fn nuget_artifact(client: &reqwest::Client, p: &PackageRef, base: &str) -> Result<Artifact> {
    let id = p.name.to_ascii_lowercase();
    let version = match &p.version {
        Some(v) => v.to_ascii_lowercase(),
        None => {
            let index = json(client, &format!("{base}/v3-flatcontainer/{id}/index.json")).await?;
            let versions = index
                .get("versions")
                .and_then(Value::as_array)
                .context("package has no versions")?;
            latest(versions.iter().filter_map(Value::as_str))
                .context("package has no versions")?
                .to_string()
        }
    };
    let leaf = json(
        client,
        &format!("{base}/v3/registration5-semver1/{id}/{version}.json"),
    )
    .await?;
    let catalog = leaf
        .get("catalogEntry")
        .and_then(Value::as_str)
        .context("registration has no catalog entry")?;
    let entry = json(client, catalog).await?;
    if entry.get("packageHashAlgorithm").and_then(Value::as_str) != Some("SHA512") {
        bail!("{} has no SHA512 package hash", p.name);
    }
    let hash = entry
        .get("packageHash")
        .and_then(Value::as_str)
        .context("catalog entry has no hash")?;
    Ok(Artifact {
        url: format!("{base}/v3-flatcontainer/{id}/{version}/{id}.{version}.nupkg"),
        check: Check::Sha512(
            base64::engine::general_purpose::STANDARD
                .decode(hash)
                .context("bad package hash")?,
        ),
        version,
    })
}

/// Maven Central: the jar, and the strongest checksum file published for it.
async fn maven_artifact(client: &reqwest::Client, p: &PackageRef, base: &str) -> Result<Artifact> {
    let (group, artifact) = p.name.split_once(':').context("maven://GROUP:ARTIFACT")?;
    let dir = format!("{base}/{}/{artifact}", group.replace('.', "/"));
    let version = match &p.version {
        Some(v) => v.clone(),
        None => {
            let meta =
                String::from_utf8_lossy(&text(client, &format!("{dir}/maven-metadata.xml")).await?)
                    .into_owned();
            let tag = |t: &str| {
                let open = format!("<{t}>");
                let at = meta.find(&open)? + open.len();
                let end = meta[at..].find('<')?;
                Some(meta[at..at + end].trim().to_string())
            };
            tag("release")
                .or_else(|| tag("latest"))
                .context("maven-metadata.xml names no release")?
        }
    };
    let url = format!("{dir}/{version}/{artifact}-{version}.jar");
    let mut check = None;
    for ext in ["sha512", "sha256", "sha1"] {
        let Ok(body) = text(client, &format!("{url}.{ext}")).await else {
            continue;
        };
        let hex = String::from_utf8_lossy(&body)
            .split_whitespace()
            .next()
            .unwrap_or_default()
            .to_string();
        check = Some(match ext {
            "sha512" => Check::Sha512(hex::decode(&hex).context("bad sha512 file")?),
            "sha256" => Check::Sha256(hex),
            _ => Check::Sha1(hex),
        });
        break;
    }
    Ok(Artifact {
        url,
        check: check.context("no checksum published for the jar")?,
        version,
    })
}

/// The Go module proxy's zip, checked against the Go checksum database.
async fn go_artifact(client: &reqwest::Client, p: &PackageRef, base: &str) -> Result<Artifact> {
    let module = go_escape(&p.name);
    let version = match &p.version {
        Some(v) => v.clone(),
        None => json(client, &format!("{base}/{module}/@latest"))
            .await?
            .get("Version")
            .and_then(Value::as_str)
            .context("module has no latest version")?
            .to_string(),
    };
    let sumdb = std::env::var("EXFIL_GOSUMDB")
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "https://sum.golang.org".into());
    let lookup = String::from_utf8_lossy(
        &text(
            client,
            &format!("{sumdb}/lookup/{module}@{}", go_escape(&version)),
        )
        .await?,
    )
    .into_owned();
    // `<module> <version> h1:<hash>`, and a second line for the go.mod.
    let h1 = lookup
        .lines()
        .find_map(|l| {
            let mut f = l.split_whitespace();
            (f.next() == Some(p.name.as_str()) && f.next() == Some(version.as_str()))
                .then(|| f.next())
                .flatten()
        })
        .context("the checksum database has no entry for the module")?;
    Ok(Artifact {
        url: format!("{base}/{module}/@v/{}.zip", go_escape(&version)),
        check: Check::GoH1(h1.to_string()),
        version,
    })
}

/// A module path or version as the proxy spells it: capitals as `!` and the
/// letter, since some file systems don't keep case.
fn go_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c.is_ascii_uppercase() {
            out.push('!');
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

/// Go's `h1:` hash of a module zip: sha256 over the lines
/// `<sha256 of file>  <name>\n`, sorted by name, in base64.
fn go_h1(zip_bytes: &[u8]) -> Result<String> {
    let mut zip =
        zip::ZipArchive::new(std::io::Cursor::new(zip_bytes)).context("read the module zip")?;
    let mut lines = Vec::new();
    let mut total = 0u64;
    for i in 0..zip.len() {
        let mut f = zip.by_index(i)?;
        if !f.is_file() {
            continue;
        }
        let name = f.name()?.to_string();
        let mut h = Sha256::new();
        let mut limited = (&mut f).take(MAX_TOTAL - total.min(MAX_TOTAL));
        let mut buf = vec![0u8; 64 << 10];
        loop {
            let n = limited.read(&mut buf)?;
            if n == 0 {
                break;
            }
            h.update(&buf[..n]);
            total += n as u64;
        }
        if total >= MAX_TOTAL {
            bail!("module zip is too big to check");
        }
        lines.push((name, hex::encode(h.finalize())));
    }
    // Sorted by file name, as Go's dirhash.Hash1 does.
    lines.sort();
    let summary: String = lines
        .iter()
        .map(|(name, hash)| format!("{hash}  {name}\n"))
        .collect();
    let summary = Sha256::digest(summary.as_bytes());
    Ok(format!(
        "h1:{}",
        base64::engine::general_purpose::STANDARD.encode(summary)
    ))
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
    } else if bytes.get(257..262) == Some(b"ustar".as_slice()) {
        // A `.gem`: a plain tar around `data.tar.gz`, which the scan
        // unpacks in turn.
        let mut tar = tar::Archive::new(bytes);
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
        bail!("{name} is neither a tar nor a zip");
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
    fn a_name_starting_with_a_multibyte_character_is_refused_not_a_panic() {
        for spec in ["npm://é", "crates://日本@1", "gem://ü@1.0"] {
            assert!(PackageRef::parse(spec).unwrap().is_err(), "{spec}");
        }
    }

    #[test]
    fn more_registries_parse() {
        let p = |s: &str| PackageRef::parse(s).unwrap().unwrap();
        let m = p("maven://org.apache.logging.log4j:log4j-core@2.14.1");
        assert_eq!(m.registry, Registry::Maven);
        assert_eq!(m.name, "org.apache.logging.log4j:log4j-core");
        assert!(PackageRef::parse("maven://log4j-core").unwrap().is_err());
        let g = p("go://github.com/BurntSushi/toml@v1.3.2");
        assert_eq!(
            (g.name.as_str(), g.version.as_deref()),
            ("github.com/BurntSushi/toml", Some("v1.3.2"))
        );
        assert_eq!(p("gem://rails").registry, Registry::Gem);
        assert_eq!(
            p("nuget://Newtonsoft.Json@13.0.3").version.as_deref(),
            Some("13.0.3")
        );
        assert!(PackageRef::parse("gem://a/b").unwrap().is_err());
        assert_eq!(
            go_escape("github.com/BurntSushi/toml"),
            "github.com/!burnt!sushi/toml"
        );
        assert_eq!(latest(["1.0.0", "2.0.0-rc1"].into_iter()), Some("1.0.0"));
        assert_eq!(latest(["2.0.0-rc1"].into_iter()), Some("2.0.0-rc1"));
    }

    #[test]
    fn gems_take_the_ruby_platform_release() {
        let meta = serde_json::json!([
            {"number": "2.0.0.rc1", "prerelease": true, "platform": "ruby", "sha": "aa"},
            {"number": "1.9.0", "prerelease": false, "platform": "java", "sha": "bb"},
            {"number": "1.9.0", "prerelease": false, "platform": "ruby", "sha": "cc"},
        ]);
        let p = PackageRef::parse("gem://x").unwrap().unwrap();
        let a = gem_artifact(&meta, &p, "https://rubygems.org").unwrap();
        assert_eq!(a.version, "1.9.0");
        assert_eq!(a.check, Check::Sha256("cc".into()));
        assert_eq!(a.url, "https://rubygems.org/downloads/x-1.9.0.gem");
    }

    #[test]
    fn go_h1_changes_with_any_file() {
        let zip_of = |files: &[(&str, &[u8])]| {
            let mut out = Vec::new();
            {
                use std::io::Write;
                let mut w = zip::ZipWriter::new(std::io::Cursor::new(&mut out));
                let opts: zip::write::FileOptions<()> = zip::write::FileOptions::default();
                for (n, d) in files {
                    w.start_file(*n, opts).unwrap();
                    w.write_all(d).unwrap();
                }
                w.finish().unwrap();
            }
            out
        };
        let a = go_h1(&zip_of(&[("m@v1/a.go", b"1"), ("m@v1/b.go", b"2")])).unwrap();
        // Order in the zip doesn't matter.
        let b = go_h1(&zip_of(&[("m@v1/b.go", b"2"), ("m@v1/a.go", b"1")])).unwrap();
        let c = go_h1(&zip_of(&[("m@v1/a.go", b"1"), ("m@v1/b.go", b"3")])).unwrap();
        assert!(a.starts_with("h1:"));
        assert_eq!(a, b);
        assert_ne!(a, c);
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
