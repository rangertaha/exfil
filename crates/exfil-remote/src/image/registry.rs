//! Pulling an image from a registry (Distribution API v2): manifests,
//! platform selection, token auth, and verified layers into the cache.

use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::reference::{Platform, Reference};

/// A pulled image: its layers as decompressed tars on disk, in order.
#[derive(Debug)]
pub struct Pulled {
    /// What was asked for.
    pub reference: Reference,
    /// The platform manifest's digest (`sha256:…`).
    pub digest: String,
    /// The platform pulled.
    pub platform: Platform,
    /// Decompressed layer tars, bottom first.
    pub layers: Vec<PathBuf>,
    /// The build step (`created_by`) behind each layer; `""` when unknown.
    pub history: Vec<String>,
    /// The credential helper that supplied a login, if one ran.
    pub helper_used: Option<String>,
    /// For an image read from a local archive, what to call it in paths
    /// instead of the registry reference.
    pub local: Option<String>,
}

/// Pull `r` for `platform`, caching layers under `cache_dir`; refuses before
/// downloading anything when the layers total more than `max_bytes`.
pub async fn pull(
    r: &Reference,
    platform: &Platform,
    cache_dir: &Path,
    max_bytes: u64,
) -> Result<Pulled> {
    let (creds, helper_used) = super::auth::credentials_for(&r.registry)?;
    let mut client = Client::new(r, creds)?;

    // The tag (or digest) may name an index of per-platform manifests.
    let wanted = r
        .digest
        .clone()
        .or_else(|| r.tag.clone())
        .unwrap_or_else(|| "latest".into());
    let (mut body, mut media) = client.manifest(&wanted).await?;
    // A digest-pinned reference is only worth pinning if it is checked.
    if let Some(pinned) = &r.digest {
        if sha256_of(&body) != *pinned {
            bail!("digest mismatch for manifest {pinned}");
        }
    }
    let mut doc: Value = serde_json::from_slice(&body).context("manifest is not JSON")?;
    let mut digest = r
        .digest
        .clone()
        .filter(|_| !is_index(&doc, &media))
        .unwrap_or_else(|| sha256_of(&body));
    if doc.get("schemaVersion").and_then(Value::as_u64) == Some(1)
        || media.starts_with("application/vnd.docker.distribution.manifest.v1")
    {
        bail!("schema 1 manifests are not supported (re-push the image with a current Docker)");
    }
    if is_index(&doc, &media) {
        let entries = doc
            .get("manifests")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let matches = |e: &Value, p: &Platform| {
            let pl = e.get("platform");
            let field = |k: &str| {
                pl.and_then(|v| v.get(k))
                    .and_then(Value::as_str)
                    .unwrap_or("")
            };
            field("os") == p.os
                && field("architecture") == p.arch
                && p.variant.as_deref().is_none_or(|v| field("variant") == v)
        };
        let Some(entry) = entries.iter().find(|e| matches(e, platform)) else {
            let available: Vec<String> = entries
                .iter()
                .filter_map(|e| {
                    let pl = e.get("platform")?;
                    let os = pl.get("os")?.as_str()?;
                    let arch = pl.get("architecture")?.as_str()?;
                    (os != "unknown").then(|| match pl.get("variant").and_then(Value::as_str) {
                        Some(v) => format!("{os}/{arch}/{v}"),
                        None => format!("{os}/{arch}"),
                    })
                })
                .collect();
            bail!(
                "no {platform} image for {}; available: {}",
                r.display(),
                available.join(", ")
            );
        };
        let d = entry
            .get("digest")
            .and_then(Value::as_str)
            .context("index entry has no digest")?
            .to_string();
        (body, media) = client.manifest(&d).await?;
        if sha256_of(&body) != d {
            bail!("digest mismatch for manifest {d}");
        }
        doc = serde_json::from_slice(&body).context("manifest is not JSON")?;
        digest = d;
    }
    let _ = media;

    let config_digest = doc
        .pointer("/config/digest")
        .and_then(Value::as_str)
        .context("manifest has no config")?
        .to_string();
    let layers: Vec<(String, u64)> = doc
        .get("layers")
        .and_then(Value::as_array)
        .context("manifest has no layers")?
        .iter()
        .map(|l| {
            let d = l
                .get("digest")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let size = l.get("size").and_then(Value::as_u64).unwrap_or(0);
            (d, size)
        })
        .collect();
    let total = compressed_total(&layers);
    if total > max_bytes {
        bail!(
            "image is {} compressed, over the {} limit ([plugins.image] max-size)",
            human(total),
            human(max_bytes)
        );
    }

    // The config's declared size, when the manifest gives one, bounds it.
    let config_max = doc
        .pointer("/config/size")
        .and_then(Value::as_u64)
        .map_or(MAX_CONFIG_BYTES, |n| n.min(MAX_CONFIG_BYTES));
    let config = client.blob_bytes(&config_digest, config_max).await?;
    if sha256_of(&config) != config_digest {
        bail!("digest mismatch for image config {config_digest}");
    }
    let config: Value = serde_json::from_slice(&config).context("image config is not JSON")?;
    let mut history: Vec<String> = config
        .get("history")
        .and_then(Value::as_array)
        .map(|h| {
            h.iter()
                .filter(|e| e.get("empty_layer").and_then(Value::as_bool) != Some(true))
                .map(|e| {
                    e.get("created_by")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string()
                })
                .collect()
        })
        .unwrap_or_default();
    history.resize(layers.len(), String::new());

    std::fs::create_dir_all(cache_dir)
        .with_context(|| format!("create {}", cache_dir.display()))?;
    // `max_bytes` bounds the decompressed layers too: a small gzip can
    // inflate a thousandfold, and the declared sizes are of the blobs.
    let mut budget = max_bytes;
    let mut paths = Vec::with_capacity(layers.len());
    for (d, size) in &layers {
        let path = client.layer(d, *size, cache_dir, budget).await?;
        let used = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        budget = budget.saturating_sub(used);
        paths.push(path);
    }
    Ok(Pulled {
        reference: r.clone(),
        digest,
        platform: platform.clone(),
        layers: paths,
        history,
        helper_used,
        local: None,
    })
}

/// The largest manifest or index read: registries cap them at 4 MiB.
const MAX_MANIFEST_BYTES: u64 = 4 << 20;
/// The largest auth-token reply read.
const MAX_TOKEN_BYTES: u64 = 1 << 20;
/// The largest image config read, whatever the manifest declares.
const MAX_CONFIG_BYTES: u64 = 64 << 20;

const ACCEPT: &str = "application/vnd.oci.image.index.v1+json, \
application/vnd.docker.distribution.manifest.list.v2+json, \
application/vnd.oci.image.manifest.v1+json, \
application/vnd.docker.distribution.manifest.v2+json";

pub(super) fn is_index(doc: &Value, media: &str) -> bool {
    media.contains("index") || media.contains("manifest.list") || doc.get("manifests").is_some()
}

pub(super) fn sha256_of(bytes: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(bytes)))
}

pub(super) fn human(bytes: u64) -> String {
    const GIB: f64 = (1u64 << 30) as f64;
    const MIB: f64 = (1u64 << 20) as f64;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.1} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else {
        format!("{bytes} bytes")
    }
}

/// How requests are authorised once the registry has said how.
#[derive(Clone)]
enum Auth {
    None,
    Basic(String, String),
    Bearer(String),
}

/// A registry API client for one repository.
struct Client {
    http: reqwest::Client,
    base: String,
    creds: Option<(String, String)>,
    auth: Auth,
}

impl Client {
    fn new(r: &Reference, creds: Option<(String, String)>) -> Result<Client> {
        // reqwest's default redirect policy drops `Authorization` when a
        // redirect crosses to another host, which is where registries send
        // blob downloads (S3, GCS, a CDN).
        let http = reqwest::Client::builder()
            .user_agent("exfil")
            .connect_timeout(std::time::Duration::from_secs(30))
            // A registry that stops sending mid-body fails the pull instead
            // of holding it forever.
            .read_timeout(std::time::Duration::from_secs(120))
            .build()
            .context("build HTTP client")?;
        Ok(Client {
            http,
            base: format!("{}://{}/v2/{}", r.scheme(), r.api_host(), r.repository),
            creds,
            auth: Auth::None,
        })
    }

    /// GET `url`, negotiating auth on a 401 once.
    async fn get(&mut self, url: &str, accept: Option<&str>) -> Result<reqwest::Response> {
        for attempt in 0..2 {
            let mut req = self.http.get(url);
            if let Some(a) = accept {
                req = req.header(reqwest::header::ACCEPT, a);
            }
            req = match &self.auth {
                Auth::None => req,
                Auth::Basic(u, p) => req.basic_auth(u, Some(p)),
                Auth::Bearer(t) => req.bearer_auth(t),
            };
            let resp = req.send().await.with_context(|| format!("GET {url}"))?;
            if resp.status() != reqwest::StatusCode::UNAUTHORIZED || attempt == 1 {
                return resp
                    .error_for_status()
                    .with_context(|| format!("GET {url}"));
            }
            let challenge = resp
                .headers()
                .get(reqwest::header::WWW_AUTHENTICATE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_string();
            self.authorise(&challenge).await?;
        }
        unreachable!("the loop returns on its second attempt")
    }

    /// Act on a `WWW-Authenticate` challenge.
    async fn authorise(&mut self, challenge: &str) -> Result<()> {
        let lower = challenge.to_ascii_lowercase();
        if lower.starts_with("basic") {
            let (u, p) = self
                .creds
                .clone()
                .context("registry requires a login (docker login)")?;
            self.auth = Auth::Basic(u, p);
            return Ok(());
        }
        let params = challenge_params(challenge);
        let realm = params
            .iter()
            .find(|(k, _)| k == "realm")
            .map(|(_, v)| v.clone())
            .context("registry auth challenge has no realm")?;
        let query: Vec<(&str, &str)> = params
            .iter()
            .filter(|(k, _)| k == "service" || k == "scope")
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let mut req = self.http.get(&realm).query(&query);
        if let Some((u, p)) = &self.creds {
            req = req.basic_auth(u, Some(p));
        }
        let resp = req
            .send()
            .await
            .with_context(|| format!("GET {realm}"))?
            .error_for_status()
            .context("registry refused a token (check docker login)")?;
        let body = read_capped(resp, MAX_TOKEN_BYTES, "token").await?;
        let v: Value = serde_json::from_slice(&body).context("token is not JSON")?;
        let token = v
            .get("token")
            .or_else(|| v.get("access_token"))
            .and_then(Value::as_str)
            .context("token response has no token")?;
        self.auth = Auth::Bearer(token.to_string());
        Ok(())
    }

    async fn manifest(&mut self, reference: &str) -> Result<(Vec<u8>, String)> {
        let url = format!("{}/manifests/{reference}", self.base);
        let resp = self.get(&url, Some(ACCEPT)).await?;
        let media = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string();
        Ok((
            read_capped(resp, MAX_MANIFEST_BYTES, "manifest").await?,
            media,
        ))
    }

    /// A small blob (the image config), read whole up to `max` bytes.
    async fn blob_bytes(&mut self, digest: &str, max: u64) -> Result<Vec<u8>> {
        let url = format!("{}/blobs/{digest}", self.base);
        let resp = self.get(&url, None).await?;
        read_capped(resp, max, "image config").await
    }

    /// The decompressed tar for layer `digest`, from the cache or downloaded
    /// (streamed to disk, hash-verified, then decompressed).
    async fn layer(
        &mut self,
        digest: &str,
        declared: u64,
        cache_dir: &Path,
        budget: u64,
    ) -> Result<PathBuf> {
        let hexpart = digest
            .strip_prefix("sha256:")
            .filter(|h| h.len() == 64 && h.chars().all(|c| c.is_ascii_hexdigit()))
            .with_context(|| format!("unsupported layer digest {digest}"))?;
        let done = cache_dir.join(format!("{hexpart}.tar"));
        if done.exists() {
            return Ok(done);
        }
        // Each pull writes its own temp files, removed on drop, so pulls of
        // the same image never write into each other's. The finished tar is
        // renamed into place; two pulls racing there both rename the same
        // verified bytes.
        let temp = |what: &str| {
            tempfile::Builder::new()
                .prefix(&format!("{hexpart}."))
                .suffix(".part")
                .tempfile_in(cache_dir)
                .with_context(|| format!("create {what} in {}", cache_dir.display()))
        };
        let mut part = temp("layer download")?;
        let url = format!("{}/blobs/{digest}", self.base);
        let mut resp = self.get(&url, None).await?;
        let mut hasher = Sha256::new();
        let mut got: u64 = 0;
        while let Some(chunk) = resp.chunk().await.context("download layer")? {
            got += chunk.len() as u64;
            if got > declared {
                bail!("layer {digest} is larger than the manifest says ({declared} bytes)");
            }
            hasher.update(&chunk);
            part.write_all(&chunk).context("write layer")?;
        }
        part.flush().context("write layer")?;
        let got = format!("sha256:{}", hex::encode(hasher.finalize()));
        if got != digest {
            bail!("digest mismatch for layer: expected {digest}, got {got}");
        }
        let tar = temp("layer tar")?;
        decompress(part.path(), tar.path(), budget)?;
        drop(part);
        if let Err(e) = tar.persist(&done) {
            // Windows won't replace a file another pull has open; that pull
            // stored the same verified layer.
            if !done.exists() {
                return Err(e.error).context("store layer");
            }
        }
        Ok(done)
    }
}

/// Decompress a layer blob at `from` into a plain tar at `to`, by its magic
/// bytes (gzip, zstd, or already a tar).
/// `limit` is what is left of `[plugins.image] max-size`; a layer that
/// inflates past it is refused rather than written out.
fn decompress(from: &Path, to: &Path, limit: u64) -> Result<()> {
    let input = std::io::BufReader::new(std::fs::File::open(from)?);
    decompress_from(input, to, limit)
}

/// [`decompress`] from any reader.
pub(super) fn decompress_from<R: std::io::BufRead>(
    mut input: R,
    to: &Path,
    limit: u64,
) -> Result<()> {
    use std::io::Read;
    let magic = input.fill_buf().context("read layer")?;
    let gzip = magic.starts_with(&[0x1f, 0x8b]);
    let zstd = magic.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]);
    let mut out = std::fs::File::create(to)?;
    let mut reader: Box<dyn Read + '_> = if gzip {
        Box::new(flate2::read::MultiGzDecoder::new(input))
    } else if zstd {
        Box::new(
            ruzstd::decoding::StreamingDecoder::new(input)
                .map_err(|e| anyhow::anyhow!("zstd layer: {e}"))?,
        )
    } else {
        Box::new(input)
    };
    // Read one byte past the limit, so reaching it exactly is not an error.
    let copied = std::io::copy(&mut (&mut reader).take(limit.saturating_add(1)), &mut out)
        .context("decompress layer")?;
    if copied > limit {
        bail!(
            "image layers decompress to more than the {} limit ([plugins.image] max-size)",
            human(limit)
        );
    }
    out.sync_all().ok();
    Ok(())
}

/// The `key="value"` pairs of a `Bearer …` challenge.
fn challenge_params(challenge: &str) -> Vec<(String, String)> {
    let rest = challenge.split_once(' ').map_or("", |(_, r)| r);
    let mut out = Vec::new();
    let mut s = rest;
    while let Some((k, after)) = s.split_once('=') {
        let k = k.trim().trim_start_matches(',').trim().to_ascii_lowercase();
        let (v, next) = if let Some(q) = after.strip_prefix('"') {
            match q.split_once('"') {
                Some((v, n)) => (v.to_string(), n),
                None => (q.to_string(), ""),
            }
        } else {
            match after.split_once(',') {
                Some((v, n)) => (v.trim().to_string(), n),
                None => (after.trim().to_string(), ""),
            }
        };
        out.push((k, v));
        s = next;
    }
    out
}

/// A registry response body, read in full unless it runs past `max` bytes.
async fn read_capped(resp: reqwest::Response, max: u64, what: &str) -> Result<Vec<u8>> {
    exfil_source::http::read_capped(resp, max, &format!("registry {what}")).await
}

/// The sum of the layers' declared sizes, saturating: the sizes are the
/// registry's word, and a sum that wrapped would pass any limit.
fn compressed_total(layers: &[(String, u64)]) -> u64 {
    layers.iter().fold(0u64, |t, (_, s)| t.saturating_add(*s))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image::testreg::{BlobStore, Image, Layer, Options, Registry};
    use std::sync::atomic::Ordering;

    fn image(arch: &'static str) -> Image {
        Image {
            os: "linux",
            arch,
            layers: vec![
                Layer::gz(&[("etc/os-release", b"ID=debian\nVERSION_ID=\"12\"\n")]),
                Layer::zst(&[("app/run.sh", arch.as_bytes())]),
            ],
            history: vec!["ADD rootfs /", "COPY run.sh /app/"],
        }
    }

    fn opts(images: Vec<Image>) -> Options {
        Options {
            repo: "test".into(),
            tag: "1".into(),
            images,
            ..Options::default()
        }
    }

    fn reference(reg: &Registry) -> Reference {
        Reference::parse(&format!("{}/test:1", reg.addr)).unwrap()
    }

    fn amd64() -> Platform {
        Platform::parse("linux/amd64").unwrap()
    }

    /// Declared sizes come from the registry: a sum that would wrap must
    /// read as over any limit, not as small enough to pull.
    #[test]
    fn declared_sizes_that_overflow_are_over_any_limit() {
        let layers = vec![("a".to_string(), u64::MAX), ("b".to_string(), 2)];
        assert_eq!(compressed_total(&layers), u64::MAX);
    }

    /// A body served without end (or far past what it should be) is cut
    /// off at the cap rather than read into memory whole.
    #[tokio::test]
    async fn bodies_past_their_cap_are_refused() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            use std::io::{Read, Write};
            let (mut c, _) = listener.accept().unwrap();
            let mut buf = [0u8; 1024];
            let _ = c.read(&mut buf);
            let _ = c.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n");
            let chunk = vec![b'a'; 64 * 1024];
            for _ in 0..64 {
                if c.write_all(&chunk).is_err() {
                    break;
                }
            }
        });
        let resp = reqwest::get(format!("http://{addr}/")).await.unwrap();
        let err = read_capped(resp, 1 << 20, "manifest").await.unwrap_err();
        assert!(err.to_string().contains("manifest"), "{err:#}");
    }

    #[tokio::test]
    async fn pulls_gzip_and_zstd_layers_with_history() {
        let reg = Registry::start(opts(vec![image("amd64")]));
        let cache = tempfile::tempdir().unwrap();
        let p = pull(&reference(&reg), &amd64(), cache.path(), 1 << 30)
            .await
            .unwrap();
        assert_eq!(p.layers.len(), 2);
        assert!(p.digest.starts_with("sha256:"));
        assert_eq!(p.history, ["ADD rootfs /", "COPY run.sh /app/"]);
        let mut a = tar::Archive::new(std::fs::File::open(&p.layers[1]).unwrap());
        let mut e = a.entries().unwrap().next().unwrap().unwrap();
        let mut s = String::new();
        std::io::Read::read_to_string(&mut e, &mut s).unwrap();
        assert_eq!(s, "amd64");
        // A second pull reuses the cache: no blob requests.
        let before = reg.blob_requests.load(Ordering::SeqCst);
        pull(&reference(&reg), &amd64(), cache.path(), 1 << 30)
            .await
            .unwrap();
        assert_eq!(reg.blob_requests.load(Ordering::SeqCst), before);
    }

    /// Pulls of one image into one cache, at the same time, each get whole
    /// layers: no pull writes into another's temp file.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn concurrent_pulls_share_a_cache_safely() {
        let big: Vec<u8> = (0..4u32 << 20).map(|i| (i * 7 % 251) as u8).collect();
        let reg = Registry::start(opts(vec![Image {
            os: "linux",
            arch: "amd64",
            layers: vec![Layer::gz(&[("data.bin", &big)])],
            history: vec![],
        }]));
        let cache = tempfile::tempdir().unwrap();
        let r = reference(&reg);
        let pulls = (0..16).map(|_| {
            let r = r.clone();
            let dir = cache.path().to_path_buf();
            tokio::spawn(async move { pull(&r, &amd64(), &dir, 1 << 30).await })
        });
        for p in futures::future::join_all(pulls).await {
            let p = p.unwrap().unwrap();
            let mut a = tar::Archive::new(std::fs::File::open(&p.layers[0]).unwrap());
            let mut e = a.entries().unwrap().next().unwrap().unwrap();
            let mut got = Vec::new();
            std::io::Read::read_to_end(&mut e, &mut got).unwrap();
            assert!(got == big, "layer came back damaged");
        }
        let left: Vec<_> = std::fs::read_dir(cache.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| !n.ends_with(".tar"))
            .collect();
        assert!(left.is_empty(), "temp files left behind: {left:?}");
    }

    #[tokio::test]
    async fn bearer_token_auth_is_negotiated() {
        let reg = Registry::start(Options {
            bearer: true,
            ..opts(vec![image("amd64")])
        });
        let cache = tempfile::tempdir().unwrap();
        pull(&reference(&reg), &amd64(), cache.path(), 1 << 30)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn the_platform_is_picked_from_an_index() {
        let reg = Registry::start(opts(vec![image("amd64"), image("arm64")]));
        let cache = tempfile::tempdir().unwrap();
        let arm = Platform::parse("linux/arm64").unwrap();
        let p = pull(&reference(&reg), &arm, cache.path(), 1 << 30)
            .await
            .unwrap();
        let mut a = tar::Archive::new(std::fs::File::open(&p.layers[1]).unwrap());
        let mut e = a.entries().unwrap().next().unwrap().unwrap();
        let mut s = String::new();
        std::io::Read::read_to_string(&mut e, &mut s).unwrap();
        assert_eq!(s, "arm64");
        let err = pull(
            &reference(&reg),
            &Platform::parse("linux/s390x").unwrap(),
            cache.path(),
            1 << 30,
        )
        .await
        .unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("linux/amd64") && msg.contains("linux/arm64"),
            "{msg}"
        );
    }

    #[tokio::test]
    async fn a_corrupt_blob_is_rejected_and_not_cached() {
        let reg = Registry::start(Options {
            corrupt_blobs: true,
            ..opts(vec![image("amd64")])
        });
        let cache = tempfile::tempdir().unwrap();
        let err = pull(&reference(&reg), &amd64(), cache.path(), 1 << 30)
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("digest mismatch"), "{err:#}");
        let tars = std::fs::read_dir(cache.path())
            .map(|d| {
                d.filter_map(|e| e.ok())
                    .filter(|e| e.path().extension().is_some_and(|x| x == "tar"))
                    .count()
            })
            .unwrap_or(0);
        assert_eq!(tars, 0);
    }

    #[tokio::test]
    async fn credentials_never_follow_a_redirect_to_another_host() {
        let img = image("amd64");
        let store = BlobStore::start(std::slice::from_ref(&img));
        let reg = Registry::start(Options {
            bearer: true,
            redirect_blobs_to: Some(store.base.clone()),
            ..opts(vec![img])
        });
        let cache = tempfile::tempdir().unwrap();
        pull(&reference(&reg), &amd64(), cache.path(), 1 << 30)
            .await
            .unwrap();
        assert!(
            !store.saw_auth.load(Ordering::SeqCst),
            "Authorization leaked to blob storage"
        );
    }

    #[tokio::test]
    async fn a_pinned_digest_that_does_not_match_the_manifest_is_refused() {
        let fake = format!("sha256:{}", "e".repeat(64));
        let reg = Registry::start(Options {
            aliases: vec![fake.clone()],
            ..opts(vec![image("amd64")])
        });
        let cache = tempfile::tempdir().unwrap();
        let r = Reference::parse(&format!("{}/test@{fake}", reg.addr)).unwrap();
        let err = pull(&r, &amd64(), cache.path(), 1 << 30).await.unwrap_err();
        assert!(format!("{err:#}").contains("digest mismatch"), "{err:#}");
        assert_eq!(reg.blob_requests.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_layer_larger_than_its_manifest_says_is_cut_off() {
        let reg = Registry::start(Options {
            understate_sizes: true,
            ..opts(vec![image("amd64")])
        });
        let cache = tempfile::tempdir().unwrap();
        let err = pull(&reference(&reg), &amd64(), cache.path(), 1 << 30)
            .await
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("larger than the manifest says"),
            "{err:#}"
        );
        assert_eq!(std::fs::read_dir(cache.path()).unwrap().count(), 0);
    }

    #[tokio::test]
    async fn a_layer_that_inflates_past_max_size_is_refused() {
        // About 1 KiB compressed, 4 MiB once decompressed.
        let zeros = vec![0u8; 4 << 20];
        let bomb = Image {
            os: "linux",
            arch: "amd64",
            layers: vec![Layer::gz(&[("zeros", zeros.as_slice())])],
            history: vec![],
        };
        let reg = Registry::start(opts(vec![bomb]));
        let cache = tempfile::tempdir().unwrap();
        let err = pull(&reference(&reg), &amd64(), cache.path(), 1 << 20)
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("max-size"), "{err:#}");
        assert_eq!(std::fs::read_dir(cache.path()).unwrap().count(), 0);
    }

    #[tokio::test]
    async fn an_image_over_the_size_limit_downloads_nothing() {
        let reg = Registry::start(opts(vec![image("amd64")]));
        let cache = tempfile::tempdir().unwrap();
        let err = pull(&reference(&reg), &amd64(), cache.path(), 10)
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("over the"), "{err:#}");
        assert_eq!(reg.blob_requests.load(Ordering::SeqCst), 0);
    }
}
