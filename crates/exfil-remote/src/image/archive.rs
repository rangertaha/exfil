//! Images saved to disk: a `docker save` tarball, or an OCI image layout as
//! a directory or a tar. Layers go into the same cache a registry pull fills.

use std::collections::HashMap;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::reference::{Platform, Reference};
use super::registry::{decompress_from, human, is_index, sha256_of, Pulled};

/// The largest manifest, index or config read out of an archive.
const MAX_JSON_BYTES: u64 = 64 << 20;

/// Read the image at `path` for `platform`, caching its layers under
/// `cache_dir`. `max_bytes` bounds the layers once decompressed.
pub fn load(path: &Path, platform: &Platform, cache_dir: &Path, max_bytes: u64) -> Result<Pulled> {
    let source = Source::open(path, cache_dir, max_bytes)?;
    std::fs::create_dir_all(cache_dir)
        .with_context(|| format!("create {}", cache_dir.display()))?;
    let (digest, config, layers) = if source.has("index.json") {
        oci(&source, platform)?
    } else if source.has("manifest.json") {
        docker(&source)?
    } else {
        bail!(
            "{} is neither an OCI image layout (index.json) nor a `docker save` archive (manifest.json)",
            path.display()
        );
    };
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
    let field = |k: &str| config.get(k).and_then(Value::as_str).map(String::from);
    let found = Platform {
        os: field("os").unwrap_or_else(|| platform.os.clone()),
        arch: field("architecture").unwrap_or_else(|| platform.arch.clone()),
        variant: field("variant"),
    };

    let mut budget = max_bytes;
    let mut paths = Vec::with_capacity(layers.len());
    for (name, want) in &layers {
        let tar = source.layer(name, want.as_deref(), cache_dir, budget)?;
        let used = std::fs::metadata(&tar).map(|m| m.len()).unwrap_or(0);
        budget = budget.saturating_sub(used);
        paths.push(tar);
    }
    let local = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string());
    Ok(Pulled {
        reference: Reference {
            registry: "local".into(),
            repository: local.clone(),
            tag: None,
            digest: Some(digest.clone()),
        },
        digest,
        platform: found,
        layers: paths,
        history,
        helper_used: None,
        local: Some(local),
    })
}

/// A layer by its name in the archive, and the digest it must have when the
/// format names one.
type LayerRef = (String, Option<String>);

/// An OCI layout: `index.json` names a manifest, maybe through an index.
fn oci(source: &Source, platform: &Platform) -> Result<(String, Vec<u8>, Vec<LayerRef>)> {
    let mut doc: Value =
        serde_json::from_slice(&source.read("index.json")?).context("index.json is not JSON")?;
    let mut digest = String::new();
    // An index can point at another index (Docker writes one per image);
    // a few levels is plenty.
    for _ in 0..4 {
        if !is_index(
            &doc,
            doc.get("mediaType").and_then(Value::as_str).unwrap_or(""),
        ) {
            break;
        }
        let entries = doc
            .get("manifests")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let entry = pick(&entries, platform)
            .with_context(|| format!("no {platform} image in the archive"))?;
        digest = entry
            .get("digest")
            .and_then(Value::as_str)
            .context("index entry has no digest")?
            .to_string();
        doc = serde_json::from_slice(&source.blob(&digest)?).context("manifest is not JSON")?;
    }
    if digest.is_empty() {
        bail!("index.json lists no manifests");
    }
    let config_digest = doc
        .pointer("/config/digest")
        .and_then(Value::as_str)
        .context("manifest has no config")?;
    let config = source.blob(config_digest)?;
    let layers = doc
        .get("layers")
        .and_then(Value::as_array)
        .context("manifest has no layers")?
        .iter()
        .map(|l| {
            let d = l
                .get("digest")
                .and_then(Value::as_str)
                .context("layer has no digest")?;
            Ok((blob_path(d)?, Some(d.to_string())))
        })
        .collect::<Result<_>>()?;
    Ok((digest, config, layers))
}

/// The entry for `platform`, or the only one, or the first for an image
/// manifest when none says its platform.
fn pick<'a>(entries: &'a [Value], platform: &Platform) -> Option<&'a Value> {
    let field = |e: &Value, k: &str| {
        e.pointer(&format!("/platform/{k}"))
            .and_then(Value::as_str)
            .map(String::from)
    };
    entries
        .iter()
        .find(|e| {
            field(e, "os").as_deref() == Some(platform.os.as_str())
                && field(e, "architecture").as_deref() == Some(platform.arch.as_str())
                && platform
                    .variant
                    .as_deref()
                    .is_none_or(|v| field(e, "variant").as_deref() == Some(v))
        })
        .or_else(|| (entries.len() == 1).then(|| &entries[0]))
        .or_else(|| entries.iter().find(|e| field(e, "os").is_none()))
}

/// A `docker save` archive: `manifest.json` lists the config and layer files.
fn docker(source: &Source) -> Result<(String, Vec<u8>, Vec<LayerRef>)> {
    let doc: Value = serde_json::from_slice(&source.read("manifest.json")?)
        .context("manifest.json is not JSON")?;
    let images = doc.as_array().context("manifest.json is not a list")?;
    let image = match images.as_slice() {
        [one] => one,
        [] => bail!("manifest.json lists no images"),
        _ => bail!(
            "the archive holds {} images; save one at a time",
            images.len()
        ),
    };
    let config_name = image
        .get("Config")
        .and_then(Value::as_str)
        .context("manifest.json has no Config")?;
    let config = source.read(config_name)?;
    let digest = sha256_of(&config);
    let layers = image
        .get("Layers")
        .and_then(Value::as_array)
        .context("manifest.json has no Layers")?
        .iter()
        .map(|l| {
            let name = l.as_str().context("layer is not a path")?.to_string();
            // Newer Docker writes layers as `blobs/sha256/<hex>`, which says
            // what they must hash to.
            let want = name
                .strip_prefix("blobs/sha256/")
                .map(|h| format!("sha256:{h}"));
            Ok((name, want))
        })
        .collect::<Result<_>>()?;
    Ok((digest, config, layers))
}

/// `blobs/<alg>/<hex>` for a `sha256:<hex>` digest.
fn blob_path(digest: &str) -> Result<String> {
    let hex = digest
        .strip_prefix("sha256:")
        .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
        .with_context(|| format!("unsupported digest {digest}"))?;
    Ok(format!("blobs/sha256/{hex}"))
}

/// Where the archive's files are read from.
enum Source {
    Dir(PathBuf),
    /// A plain tar, with where each regular file's bytes start and how many.
    /// A compressed tar is unpacked to `_unpacked` first, kept for as long
    /// as this is.
    Tar {
        file: PathBuf,
        entries: HashMap<String, (u64, u64)>,
        _unpacked: Option<tempfile::NamedTempFile>,
    },
}

impl Source {
    fn open(path: &Path, cache_dir: &Path, max_bytes: u64) -> Result<Source> {
        if path.is_dir() {
            return Ok(Source::Dir(path.to_path_buf()));
        }
        let mut magic = [0u8; 4];
        let n = std::fs::File::open(path)
            .with_context(|| format!("open {}", path.display()))?
            .read(&mut magic)?;
        let compressed =
            n >= 2 && magic[..2] == [0x1f, 0x8b] || n == 4 && magic == [0x28, 0xb5, 0x2f, 0xfd];
        let (file, unpacked) = if compressed {
            std::fs::create_dir_all(cache_dir)?;
            let tmp = tempfile::Builder::new()
                .prefix("archive.")
                .suffix(".tar")
                .tempfile_in(cache_dir)?;
            let input = BufReader::new(std::fs::File::open(path)?);
            // A small .tar.gz can inflate without end, so it's held to the
            // same limit as the layers in it.
            decompress_from(input, tmp.path(), max_bytes)?;
            (tmp.path().to_path_buf(), Some(tmp))
        } else {
            (path.to_path_buf(), None)
        };
        let mut entries = HashMap::new();
        let mut archive = tar::Archive::new(std::fs::File::open(&file)?);
        for entry in archive
            .entries_with_seek()
            .with_context(|| format!("read {} as a tar", path.display()))?
        {
            let entry = entry.with_context(|| format!("read {} as a tar", path.display()))?;
            if entry.header().entry_type() != tar::EntryType::Regular {
                continue;
            }
            let name = entry
                .path()?
                .to_string_lossy()
                .trim_start_matches("./")
                .to_string();
            entries.insert(name, (entry.raw_file_position(), entry.size()));
        }
        Ok(Source::Tar {
            file,
            entries,
            _unpacked: unpacked,
        })
    }

    fn has(&self, name: &str) -> bool {
        match self {
            Source::Dir(root) => root.join(name).is_file(),
            Source::Tar { entries, .. } => entries.contains_key(name),
        }
    }

    /// A reader over the file `name` and its size.
    fn open_entry(&self, name: &str) -> Result<(Box<dyn Read>, u64)> {
        if name.split('/').any(|c| c == ".." || c.is_empty()) {
            bail!("bad path in archive: {name}");
        }
        match self {
            Source::Dir(root) => {
                let path = root.join(name);
                let f = std::fs::File::open(&path)
                    .with_context(|| format!("open {}", path.display()))?;
                let size = f.metadata()?.len();
                Ok((Box::new(f), size))
            }
            Source::Tar { file, entries, .. } => {
                let &(at, size) = entries
                    .get(name)
                    .with_context(|| format!("{name} is not in the archive"))?;
                let mut f = std::fs::File::open(file)?;
                f.seek(SeekFrom::Start(at))?;
                Ok((Box::new(f.take(size)), size))
            }
        }
    }

    /// A small file (JSON), whole.
    fn read(&self, name: &str) -> Result<Vec<u8>> {
        let (r, size) = self.open_entry(name)?;
        if size > MAX_JSON_BYTES {
            bail!("{name} is {}, too big for a manifest", human(size));
        }
        let mut out = Vec::with_capacity(size as usize);
        r.take(MAX_JSON_BYTES).read_to_end(&mut out)?;
        Ok(out)
    }

    /// A small blob by digest, checked against it.
    fn blob(&self, digest: &str) -> Result<Vec<u8>> {
        let bytes = self.read(&blob_path(digest)?)?;
        if sha256_of(&bytes) != digest {
            bail!("digest mismatch for {digest}");
        }
        Ok(bytes)
    }

    /// Decompress layer `name` into the cache, checking it hashes to `want`
    /// when that's known.
    fn layer(
        &self,
        name: &str,
        want: Option<&str>,
        cache_dir: &Path,
        budget: u64,
    ) -> Result<PathBuf> {
        let (r, _) = self.open_entry(name)?;
        let mut hashing = Hashing {
            inner: r,
            hasher: Sha256::new(),
        };
        let tmp = tempfile::Builder::new()
            .prefix("layer.")
            .suffix(".part")
            .tempfile_in(cache_dir)?;
        decompress_from(BufReader::new(&mut hashing), tmp.path(), budget)
            .with_context(|| format!("layer {name}"))?;
        // Read what decompression left, so the hash covers the whole blob.
        std::io::copy(&mut hashing, &mut std::io::sink())?;
        let got = format!("sha256:{}", hex::encode(hashing.hasher.finalize()));
        if let Some(want) = want {
            if got != want {
                bail!("digest mismatch for layer {name}: expected {want}, got {got}");
            }
        }
        let done = cache_dir.join(format!("{}.tar", got.trim_start_matches("sha256:")));
        if let Err(e) = tmp.persist(&done) {
            if !done.exists() {
                return Err(e.error).context("store layer");
            }
        }
        Ok(done)
    }
}

/// Hashes what's read through it.
struct Hashing<R> {
    inner: R,
    hasher: Sha256,
}

impl<R: Read> Read for Hashing<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.hasher.update(&buf[..n]);
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image::testreg::{digest, gzip, tar_of};

    fn host() -> Platform {
        Platform::parse("linux/amd64").unwrap()
    }

    fn config() -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "os": "linux",
            "architecture": "amd64",
            "history": [{"created_by": "COPY app /"}, {"created_by": "RUN true", "empty_layer": true}],
        }))
        .unwrap()
    }

    /// An OCI layout in `dir`, behind a nested index like Docker writes.
    fn oci_layout(dir: &Path, layer: &[u8]) {
        let blobs = dir.join("blobs/sha256");
        std::fs::create_dir_all(&blobs).unwrap();
        let put = |bytes: &[u8]| {
            let d = digest(bytes);
            std::fs::write(blobs.join(d.trim_start_matches("sha256:")), bytes).unwrap();
            d
        };
        let config = config();
        let manifest = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {"digest": put(&config), "size": config.len()},
            "layers": [{"digest": put(layer), "size": layer.len()}],
        }))
        .unwrap();
        let inner = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [
                {"digest": put(&manifest), "platform": {"os": "linux", "architecture": "amd64"}},
            ],
        }))
        .unwrap();
        let index = serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [{"digest": put(&inner), "mediaType": "application/vnd.oci.image.index.v1+json"}],
        });
        std::fs::write(dir.join("index.json"), serde_json::to_vec(&index).unwrap()).unwrap();
        std::fs::write(dir.join("oci-layout"), br#"{"imageLayoutVersion":"1.0.0"}"#).unwrap();
    }

    /// A tar of everything under `dir`.
    fn tar_dir(dir: &Path) -> Vec<u8> {
        let mut b = tar::Builder::new(Vec::new());
        b.append_dir_all(".", dir).unwrap();
        b.into_inner().unwrap()
    }

    fn files_of(p: &Pulled) -> Vec<String> {
        let mut a = tar::Archive::new(std::fs::File::open(&p.layers[0]).unwrap());
        a.entries()
            .unwrap()
            .map(|e| e.unwrap().path().unwrap().display().to_string())
            .collect()
    }

    #[test]
    fn an_oci_layout_directory_and_its_tar_load() {
        let t = tempfile::tempdir().unwrap();
        let layout = t.path().join("layout");
        oci_layout(&layout, &gzip(&tar_of(&[("app/.env", b"KEY=1")])));
        let cache = t.path().join("cache");
        let p = load(&layout, &host(), &cache, 1 << 20).unwrap();
        assert_eq!(files_of(&p), ["app/.env"]);
        assert_eq!(p.history, ["COPY app /"]);
        assert_eq!(p.local.as_deref(), Some("layout"));

        let tarball = t.path().join("image.tar");
        std::fs::write(&tarball, tar_dir(&layout)).unwrap();
        let q = load(&tarball, &host(), &cache, 1 << 20).unwrap();
        assert_eq!(q.digest, p.digest);
        assert_eq!(files_of(&q), ["app/.env"]);

        // Compressed, as `docker save | gzip` leaves it.
        let gz = t.path().join("image.tar.gz");
        std::fs::write(&gz, gzip(&tar_dir(&layout))).unwrap();
        assert_eq!(
            files_of(&load(&gz, &host(), &cache, 1 << 20).unwrap()),
            ["app/.env"]
        );
    }

    #[test]
    fn a_docker_save_archive_loads() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("save");
        std::fs::create_dir_all(dir.join("abc")).unwrap();
        std::fs::write(
            dir.join("abc/layer.tar"),
            tar_of(&[("etc/passwd", b"root:x:0:0")]),
        )
        .unwrap();
        std::fs::write(dir.join("config.json"), config()).unwrap();
        std::fs::write(
            dir.join("manifest.json"),
            br#"[{"Config":"config.json","RepoTags":["app:1"],"Layers":["abc/layer.tar"]}]"#,
        )
        .unwrap();
        let tarball = t.path().join("app.tar");
        std::fs::write(&tarball, tar_dir(&dir)).unwrap();
        let p = load(&tarball, &host(), &t.path().join("cache"), 1 << 20).unwrap();
        assert_eq!(files_of(&p), ["etc/passwd"]);
        assert_eq!(p.digest, digest(&config()));
    }

    #[test]
    fn a_tampered_layer_is_refused() {
        let t = tempfile::tempdir().unwrap();
        let layout = t.path().join("layout");
        let layer = gzip(&tar_of(&[("a", b"1")]));
        oci_layout(&layout, &layer);
        let blob = layout
            .join("blobs/sha256")
            .join(digest(&layer).trim_start_matches("sha256:"));
        std::fs::write(&blob, gzip(&tar_of(&[("a", b"2")]))).unwrap();
        let err = load(&layout, &host(), &t.path().join("cache"), 1 << 20).unwrap_err();
        assert!(format!("{err:#}").contains("digest mismatch"), "{err:#}");
    }

    #[test]
    fn an_unknown_layout_says_what_it_wanted() {
        let t = tempfile::tempdir().unwrap();
        let err = load(t.path(), &host(), &t.path().join("cache"), 1 << 20).unwrap_err();
        assert!(err.to_string().contains("docker save"), "{err}");
    }
}
