//! A tiny in-process OCI registry for tests: serves hand-built images over
//! plain HTTP on `127.0.0.1`, with optional bearer-token auth, a corrupt blob,
//! and blob redirects to a second server, so the client can be exercised
//! end to end without the network.

use std::collections::HashMap;
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

use sha2::{Digest, Sha256};

/// `sha256:<hex>` of `bytes`.
pub fn digest(bytes: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(bytes)))
}

/// A tar of `(path, contents)` regular files.
pub fn tar_of(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut b = tar::Builder::new(Vec::new());
    for (path, data) in files {
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(tar::EntryType::Regular);
        h.set_size(data.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        b.append_data(&mut h, path, *data).unwrap();
    }
    b.into_inner().unwrap()
}

/// gzip `bytes`.
pub fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    e.write_all(bytes).unwrap();
    e.finish().unwrap()
}

/// zstd `bytes`.
pub fn zstd(bytes: &[u8]) -> Vec<u8> {
    ruzstd::encoding::compress_to_vec(bytes, ruzstd::encoding::CompressionLevel::Fastest)
}

/// One layer: its compressed bytes and media type.
#[derive(Clone)]
pub struct Layer {
    /// The blob as served.
    pub blob: Vec<u8>,
    /// Its OCI media type.
    pub media_type: &'static str,
}

impl Layer {
    /// A gzip layer of `files`.
    pub fn gz(files: &[(&str, &[u8])]) -> Layer {
        Layer {
            blob: gzip(&tar_of(files)),
            media_type: "application/vnd.oci.image.layer.v1.tar+gzip",
        }
    }

    /// A zstd layer of `files`.
    pub fn zst(files: &[(&str, &[u8])]) -> Layer {
        Layer {
            blob: zstd(&tar_of(files)),
            media_type: "application/vnd.oci.image.layer.v1.tar+zstd",
        }
    }
}

/// One platform's image.
#[derive(Clone)]
pub struct Image {
    /// `os`, e.g. `linux`.
    pub os: &'static str,
    /// `architecture`, e.g. `amd64`.
    pub arch: &'static str,
    /// Layers, bottom first.
    pub layers: Vec<Layer>,
    /// `created_by` per layer.
    pub history: Vec<&'static str>,
}

/// What the registry serves and how it behaves.
#[derive(Clone, Default)]
pub struct Options {
    /// Repository name, e.g. `test`.
    pub repo: String,
    /// Tag, e.g. `1`.
    pub tag: String,
    /// One image (served as a plain manifest) or several (served as an index).
    pub images: Vec<Image>,
    /// Require `Authorization: Bearer abc`, issued by `/token`.
    pub bearer: bool,
    /// Serve every layer blob with one byte flipped.
    pub corrupt_blobs: bool,
    /// Redirect layer blob requests to this base URL (`http://host:port`).
    pub redirect_blobs_to: Option<String>,
    /// Declare every layer at half its real size in the manifest.
    pub understate_sizes: bool,
    /// Also serve the tagged manifest under these references (for example a
    /// digest that is not its hash, as a tampering registry would).
    pub aliases: Vec<String>,
}

/// A running test registry; stops when dropped.
pub struct Registry {
    /// `127.0.0.1:<port>`.
    pub addr: String,
    /// Layer blob requests served (or redirected) so far.
    pub blob_requests: Arc<AtomicUsize>,
    server: Arc<tiny_http::Server>,
}

impl Drop for Registry {
    fn drop(&mut self) {
        self.server.unblock();
    }
}

impl Registry {
    /// Start serving `opts`.
    pub fn start(opts: Options) -> Registry {
        let server = Arc::new(tiny_http::Server::http("127.0.0.1:0").unwrap());
        let addr = server.server_addr().to_ip().unwrap().to_string();
        let blob_requests = Arc::new(AtomicUsize::new(0));

        // Content by digest, and manifests.
        let mut blobs: HashMap<String, Vec<u8>> = HashMap::new();
        let mut layer_digests = std::collections::HashSet::new();
        let mut manifests: HashMap<String, (String, Vec<u8>)> = HashMap::new();
        let mut platform_entries = Vec::new();
        for img in &opts.images {
            let config = serde_json::json!({
                "architecture": img.arch, "os": img.os,
                "history": img.history.iter().map(|h| serde_json::json!({"created_by": h})).collect::<Vec<_>>(),
                "rootfs": {"type": "layers", "diff_ids": []},
            })
            .to_string()
            .into_bytes();
            let config_digest = digest(&config);
            blobs.insert(config_digest.clone(), config.clone());
            let layers: Vec<_> = img
                .layers
                .iter()
                .map(|l| {
                    let d = digest(&l.blob);
                    let mut served = l.blob.clone();
                    if opts.corrupt_blobs {
                        let last = served.len() - 1;
                        served[last] ^= 0xff;
                    }
                    blobs.insert(d.clone(), served);
                    layer_digests.insert(d.clone());
                    let size = if opts.understate_sizes {
                        l.blob.len() / 2
                    } else {
                        l.blob.len()
                    };
                    serde_json::json!({"mediaType": l.media_type, "digest": d, "size": size})
                })
                .collect();
            let manifest = serde_json::json!({
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "config": {"mediaType": "application/vnd.oci.image.config.v1+json",
                           "digest": config_digest, "size": config.len()},
                "layers": layers,
            })
            .to_string()
            .into_bytes();
            let md = digest(&manifest);
            platform_entries.push(serde_json::json!({
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": md, "size": manifest.len(),
                "platform": {"os": img.os, "architecture": img.arch},
            }));
            manifests.insert(
                md,
                (
                    "application/vnd.oci.image.manifest.v1+json".into(),
                    manifest,
                ),
            );
        }
        let tagged = if opts.images.len() == 1 {
            manifests.values().next().cloned().unwrap()
        } else {
            let index = serde_json::json!({
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.index.v1+json",
                "manifests": platform_entries,
            })
            .to_string()
            .into_bytes();
            ("application/vnd.oci.image.index.v1+json".into(), index)
        };
        for alias in &opts.aliases {
            manifests.insert(alias.clone(), tagged.clone());
        }
        manifests.insert(opts.tag.clone(), tagged);

        let s = server.clone();
        let counter = blob_requests.clone();
        let me = addr.clone();
        std::thread::spawn(move || {
            for req in s.incoming_requests() {
                let url = req.url().to_string();
                let authed = req
                    .headers()
                    .iter()
                    .any(|h| h.field.equiv("Authorization") && h.value.as_str() == "Bearer abc");
                if url.starts_with("/token") {
                    let _ = req.respond(tiny_http::Response::from_string(r#"{"token":"abc"}"#));
                    continue;
                }
                if opts.bearer && !authed {
                    let challenge = format!(
                        r#"Bearer realm="http://{me}/token",service="t",scope="repository:{}:pull""#,
                        opts.repo
                    );
                    let _ = req.respond(
                        tiny_http::Response::from_string("unauthorized")
                            .with_status_code(401)
                            .with_header(header("WWW-Authenticate", &challenge)),
                    );
                    continue;
                }
                let prefix = format!("/v2/{}/", opts.repo);
                let Some(rest) = url.strip_prefix(&prefix) else {
                    let _ = req.respond(tiny_http::Response::empty(404));
                    continue;
                };
                if let Some(r) = rest.strip_prefix("manifests/") {
                    match manifests.get(r) {
                        Some((ct, body)) => {
                            let _ = req.respond(
                                tiny_http::Response::from_data(body.clone())
                                    .with_header(header("Content-Type", ct)),
                            );
                        }
                        None => {
                            let _ = req.respond(tiny_http::Response::empty(404));
                        }
                    }
                } else if let Some(d) = rest.strip_prefix("blobs/") {
                    let is_layer = layer_digests.contains(d);
                    if is_layer {
                        counter.fetch_add(1, Ordering::SeqCst);
                    }
                    if let (true, Some(to)) = (is_layer, &opts.redirect_blobs_to) {
                        let _ = req.respond(
                            tiny_http::Response::empty(307)
                                .with_header(header("Location", &format!("{to}/blob/{d}"))),
                        );
                        continue;
                    }
                    match blobs.get(d) {
                        Some(b) => {
                            let _ = req.respond(tiny_http::Response::from_data(b.clone()));
                        }
                        None => {
                            let _ = req.respond(tiny_http::Response::empty(404));
                        }
                    }
                } else {
                    let _ = req.respond(tiny_http::Response::empty(404));
                }
            }
        });
        Registry {
            addr,
            blob_requests,
            server,
        }
    }
}

/// A plain blob server standing in for object storage behind a redirect. It
/// serves `blobs` at `/blob/<digest>` and records whether any request carried
/// an `Authorization` header.
pub struct BlobStore {
    /// `http://127.0.0.1:<port>`.
    pub base: String,
    /// Whether an `Authorization` header was ever seen.
    pub saw_auth: Arc<AtomicBool>,
    server: Arc<tiny_http::Server>,
}

impl Drop for BlobStore {
    fn drop(&mut self) {
        self.server.unblock();
    }
}

impl BlobStore {
    /// Serve the layer blobs of `images`.
    pub fn start(images: &[Image]) -> BlobStore {
        let server = Arc::new(tiny_http::Server::http("127.0.0.1:0").unwrap());
        let base = format!("http://{}", server.server_addr().to_ip().unwrap());
        let saw_auth = Arc::new(AtomicBool::new(false));
        let blobs: HashMap<String, Vec<u8>> = images
            .iter()
            .flat_map(|i| i.layers.iter())
            .map(|l| (digest(&l.blob), l.blob.clone()))
            .collect();
        let (s, seen) = (server.clone(), saw_auth.clone());
        std::thread::spawn(move || {
            for req in s.incoming_requests() {
                if req.headers().iter().any(|h| h.field.equiv("Authorization")) {
                    seen.store(true, Ordering::SeqCst);
                }
                let d = req.url().trim_start_matches("/blob/").to_string();
                let resp = match blobs.get(&d) {
                    Some(b) => tiny_http::Response::from_data(b.clone()),
                    None => tiny_http::Response::from_data(Vec::new()).with_status_code(404),
                };
                let _ = req.respond(resp);
            }
        });
        BlobStore {
            base,
            saw_auth,
            server,
        }
    }
}

fn header(k: &str, v: &str) -> tiny_http::Header {
    tiny_http::Header::from_bytes(k.as_bytes(), v.as_bytes()).unwrap()
}
