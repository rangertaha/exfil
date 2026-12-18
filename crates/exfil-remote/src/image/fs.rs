//! A pulled image as a [`RemoteFs`]: the final view's files, then the files
//! only earlier layers hold, each one read from its layer on demand.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};

use anyhow::{Context, Result};
use exfil_core::Match;
use exfil_engine::RemoteFs;
use exfil_scan::vuln::os::{self, OsRelease};
use exfil_scan::VulnScanner;

use super::layers::{read_entry, Entry, LayerIndex, View};
use super::registry::Pulled;

/// Largest file whose content is scanned (32 MiB).
pub const MAX_FILE_BYTES: u64 = 32 << 20;

/// Largest OS package database read (512 MiB). An rpm database carries
/// every package's file list, so a full RHEL image's outgrows
/// [`MAX_FILE_BYTES`], and skipping it would report the image as having no
/// packages at all.
pub const MAX_PACKAGE_DB_BYTES: u64 = 512 << 20;

/// The most of `path` that is read.
fn limit_for(path: &str) -> u64 {
    if os::db_kind(path).is_some() {
        MAX_PACKAGE_DB_BYTES
    } else {
        MAX_FILE_BYTES
    }
}

/// A pulled image, ready to scan.
pub struct ImageFs {
    pulled: Pulled,
    root: String,
    files: HashMap<String, Listed>,
    order: Vec<String>,
    release: Result<OsRelease, String>,
    vuln: Option<VulnScanner>,
    oversize: usize,
    has_package_db: bool,
    packages_checked: AtomicUsize,
}

/// One listed file: where it lives and which layers it belongs to.
struct Listed {
    entry: Entry,
    /// For an earlier-layer file, the 1-based layer that removed it.
    deleted_in: Option<usize>,
}

impl ImageFs {
    /// Index `pulled`'s layers. `vuln` checks the image's OS packages; `None`
    /// when vulnerability matching is off.
    pub fn open(pulled: Pulled, vuln: Option<VulnScanner>) -> Result<ImageFs> {
        let indexes = pulled
            .layers
            .iter()
            .enumerate()
            .map(|(i, tar)| {
                LayerIndex::build(i, tar).with_context(|| format!("index layer {}", i + 1))
            })
            .collect::<Result<Vec<_>>>()?;
        let view = View::build(indexes);
        let name = pulled
            .local
            .clone()
            .unwrap_or_else(|| pulled.reference.display());
        let root = format!("{name}@{}", pulled.digest);

        let mut files = HashMap::new();
        let mut order = Vec::new();
        let mut oversize = 0;
        let mut has_package_db = false;
        for (path, entry) in view.final_files() {
            if entry.size > limit_for(path) {
                oversize += 1;
                continue;
            }
            has_package_db |= os::db_kind(path).is_some();
            let listed = format!("{root}!{path}");
            order.push(listed.clone());
            files.insert(
                listed,
                Listed {
                    entry: entry.clone(),
                    deleted_in: None,
                },
            );
        }
        for (path, entry, by) in view.earlier_files() {
            if entry.size > limit_for(path) {
                oversize += 1;
                continue;
            }
            let listed = format!("{root}!layer-{}!{path}", entry.layer + 1);
            // The same path written twice in one layer: the later copy is the
            // one extraction leaves, so it's the one to read.
            if let Some(seen) = files.get(&listed) {
                if seen.entry.offset < entry.offset {
                    files.insert(
                        listed,
                        Listed {
                            entry: entry.clone(),
                            deleted_in: Some(by),
                        },
                    );
                }
                continue;
            }
            order.push(listed.clone());
            files.insert(
                listed,
                Listed {
                    entry: entry.clone(),
                    deleted_in: Some(by),
                },
            );
        }

        let release = detect_release(&view, &pulled.layers);
        Ok(ImageFs {
            pulled,
            root,
            files,
            order,
            release,
            vuln,
            oversize,
            has_package_db,
            packages_checked: AtomicUsize::new(0),
        })
    }

    /// `REF@sha256:<digest>`: the prefix of every path this image yields.
    pub fn root(&self) -> &str {
        &self.root
    }

    /// One line describing what was scanned.
    pub fn summary_line(&self) -> String {
        let os = if !self.has_package_db {
            "no OS packages".to_string()
        } else {
            match &self.release {
                Ok(r) => r.pretty.clone(),
                Err(why) => why.clone(),
            }
        };
        format!(
            "image {} ({}) \u{2014} {os} \u{2014} {} layers, {} packages checked, {} files over 32 MiB not scanned",
            self.root,
            self.pulled.platform,
            self.pulled.layers.len(),
            self.packages_checked.load(Ordering::SeqCst),
            self.oversize
        )
    }

    /// Files in the image's final filesystem: `(path, listed)`, where `path`
    /// has no leading `/` and `listed` is what [`read`](RemoteFs::read)
    /// takes.
    pub fn final_files(&self) -> Vec<(String, String)> {
        self.order
            .iter()
            .filter(|l| self.files.get(*l).is_some_and(|f| f.deleted_in.is_none()))
            .filter_map(|l| {
                let inner = l.strip_prefix(&self.root)?.strip_prefix('!')?;
                Some((inner.trim_start_matches('/').to_string(), l.clone()))
            })
            .collect()
    }

    /// The credential helper that supplied the login, if one ran.
    pub fn helper_used(&self) -> Option<&str> {
        self.pulled.helper_used.as_deref()
    }
}

#[async_trait::async_trait]
impl RemoteFs for ImageFs {
    fn host(&self) -> &str {
        &self.pulled.reference.registry
    }

    async fn list(&self, _root: &str) -> Result<Vec<String>> {
        Ok(self.order.clone())
    }

    async fn read(&self, path: &str) -> Result<Vec<u8>> {
        let listed = self
            .files
            .get(path)
            .with_context(|| format!("no {path} in the image"))?;
        read_entry(&self.pulled.layers, &listed.entry, limit_for(path))
    }

    fn annotate(&self, path: &str) -> Option<String> {
        let listed = self.files.get(path)?;
        let n = listed.entry.layer + 1;
        let step = self
            .pulled
            .history
            .get(listed.entry.layer)
            .map(|h| h.trim())
            .filter(|h| !h.is_empty())
            .map(|h| {
                // Docker records `/bin/sh -c #(nop) ADD …`; the step is the rest.
                let h = h.strip_prefix("/bin/sh -c #(nop) ").unwrap_or(h).trim();
                let mut short: String = h.chars().take(60).collect();
                if h.chars().count() > 60 {
                    short.push('\u{2026}');
                }
                short
            });
        let mut note = match step {
            Some(step) => format!("layer {n}: {step}"),
            None => format!("layer {n}"),
        };
        if let Some(by) = listed.deleted_in {
            note.push_str(&format!(", deleted in layer {by}"));
        }
        Some(note)
    }

    fn dependency_checks(&self, path: &str) -> bool {
        self.files.get(path).is_none_or(|l| l.deleted_in.is_none())
    }

    fn extra_matches(&self, path: &str, content: &[u8]) -> Vec<Match> {
        let Some(vuln) = &self.vuln else {
            return Vec::new();
        };
        if !self.dependency_checks(path) {
            return Vec::new();
        }
        let Some(kind) = os::db_kind(path) else {
            return Vec::new();
        };
        if let Ok(pkgs) = os::parse(kind, content) {
            self.packages_checked
                .fetch_add(pkgs.len(), Ordering::SeqCst);
        }
        let release = self.release.as_ref().map_err(String::as_str);
        vuln.scan_os(path, kind, release, content)
    }
}

/// The distribution an image is built on, from its own os-release (Alpine
/// images without one still carry `/etc/alpine-release`).
fn detect_release(view: &View, tars: &[std::path::PathBuf]) -> Result<OsRelease, String> {
    let read = |p: &str| {
        view.resolve(p)
            .and_then(|e| read_entry(tars, e, 1 << 20).ok())
            .map(|b| String::from_utf8_lossy(&b).into_owned())
    };
    if let Some(text) = read("/etc/os-release").or_else(|| read("/usr/lib/os-release")) {
        return os::release::detect(&text);
    }
    if let Some(version) = read("/etc/alpine-release") {
        let v = version.trim();
        return os::release::detect(&format!(
            "ID=alpine\nVERSION_ID={v}\nPRETTY_NAME=\"Alpine Linux v{v}\"\n"
        ));
    }
    Err("no /etc/os-release".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image::reference::{Platform, Reference};
    use crate::image::testreg::tar_of;
    use exfil_scan::vuln::{
        os_key, write_index, Advisory, Ecosystem, Event, Index, IndexMeta, Range, RangeKind,
    };

    const STATUS: &[u8] = b"Package: libssl3\nStatus: install ok installed\nSource: openssl (3.0.11-1~deb12u1)\nVersion: 3.0.11-1~deb12u1\n";

    fn pulled(dir: &std::path::Path, layers: &[&[(&str, &[u8])]], history: &[&str]) -> Pulled {
        let paths = layers
            .iter()
            .enumerate()
            .map(|(i, files)| {
                let p = dir.join(format!("{i}.tar"));
                std::fs::write(&p, tar_of(files)).unwrap();
                p
            })
            .collect();
        Pulled {
            reference: Reference::parse("127.0.0.1:5000/test:1").unwrap(),
            digest: format!("sha256:{}", "d".repeat(64)),
            platform: Platform::parse("linux/amd64").unwrap(),
            layers: paths,
            history: history.iter().map(|h| h.to_string()).collect(),
            helper_used: None,
            local: None,
        }
    }

    fn debian_vuln(dir: &std::path::Path) -> VulnScanner {
        let adv = Advisory {
            id: "DSA-5532-1".into(),
            aliases: vec!["CVE-2023-5363".into()],
            summary: String::new(),
            severity: Some(exfil_core::Severity::High),
            cvss: None,
            cwe: vec![],
            ranges: vec![Range {
                kind: RangeKind::Ecosystem,
                events: vec![
                    Event::Introduced("0".into()),
                    Event::Fixed("3.0.11-1~deb12u2".into()),
                ],
            }],
            versions: vec![],
        };
        let index = Index {
            ecosystem: Ecosystem::Debian,
            by_package: HashMap::from([(os_key("12", "openssl"), vec![adv])]),
        };
        let meta = IndexMeta {
            ecosystem: "Debian".into(),
            downloaded_unix: 1,
            advisories: 1,
        };
        write_index(dir, &index, &meta).unwrap();
        VulnScanner::new(dir.to_path_buf())
    }

    #[tokio::test]
    async fn lists_final_then_earlier_files_with_provenance_and_os_findings() {
        let dir = tempfile::tempdir().unwrap();
        let osv = tempfile::tempdir().unwrap();
        let p = pulled(
            dir.path(),
            &[
                &[
                    ("etc/os-release", b"ID=debian\nVERSION_ID=\"12\"\nPRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\n"),
                    ("var/lib/dpkg/status", STATUS),
                    ("root/.aws/credentials", b"aws_access_key_id = AKIA0123456789ABCDEF\n"),
                ],
                &[("root/.aws/.wh.credentials", b"")],
            ],
            &["ADD rootfs.tar /", "RUN rm /root/.aws/credentials"],
        );
        let fs = ImageFs::open(p, Some(debian_vuln(osv.path()))).unwrap();
        let root = format!("127.0.0.1:5000/test:1@sha256:{}", "d".repeat(64));
        assert_eq!(fs.root(), root);
        let listed = fs.list("").await.unwrap();
        assert_eq!(
            listed,
            [
                format!("{root}!/etc/os-release"),
                format!("{root}!/var/lib/dpkg/status"),
                format!("{root}!layer-1!/root/.aws/credentials"),
            ]
        );
        let secret = &listed[2];
        assert!(fs
            .read(secret)
            .await
            .unwrap()
            .starts_with(b"aws_access_key_id"));
        assert_eq!(
            fs.annotate(secret).as_deref(),
            Some("layer 1: ADD rootfs.tar /, deleted in layer 2")
        );
        assert!(!fs.dependency_checks(secret));
        assert!(fs.dependency_checks(&listed[1]));

        let db = &listed[1];
        let content = fs.read(db).await.unwrap();
        let m = fs.extra_matches(db, &content);
        assert_eq!(m.len(), 1, "{m:?}");
        assert_eq!(m[0].cve.as_deref(), Some("CVE-2023-5363"));
        assert!(fs.extra_matches(&listed[0], b"ID=debian").is_empty());
        let line = fs.summary_line();
        assert!(
            line.starts_with(&format!("image {root} (linux/amd64) — Debian GNU/Linux 12 (bookworm) — 2 layers, 1 packages checked")),
            "{line}"
        );
    }

    #[tokio::test]
    async fn an_image_without_packages_says_so_and_finds_nothing_extra() {
        let dir = tempfile::tempdir().unwrap();
        let osv = tempfile::tempdir().unwrap();
        let p = pulled(dir.path(), &[&[("app/server", b"\x7fELF")]], &[]);
        let fs = ImageFs::open(p, Some(debian_vuln(osv.path()))).unwrap();
        let listed = fs.list("").await.unwrap();
        assert!(fs.extra_matches(&listed[0], b"\x7fELF").is_empty());
        assert_eq!(fs.annotate(&listed[0]).as_deref(), Some("layer 1"));
        assert!(
            fs.summary_line().contains("no OS packages"),
            "{}",
            fs.summary_line()
        );
    }

    /// An rpm database holds every package's file list, so a full RHEL image's
    /// runs past the 32 MiB content limit; it must still be checked.
    #[tokio::test]
    async fn a_package_database_over_the_file_limit_is_still_checked() {
        let dir = tempfile::tempdir().unwrap();
        let osv = tempfile::tempdir().unwrap();
        let mut big = STATUS.to_vec();
        big.extend(std::iter::repeat_n(b'\n', (MAX_FILE_BYTES + 1) as usize));
        let p = pulled(
            dir.path(),
            &[&[
                ("etc/os-release", b"ID=debian\nVERSION_ID=\"12\"\n"),
                ("var/lib/dpkg/status", big.as_slice()),
            ]],
            &[],
        );
        let fs = ImageFs::open(p, Some(debian_vuln(osv.path()))).unwrap();
        let listed = fs.list("").await.unwrap();
        let db = listed
            .iter()
            .find(|p| p.ends_with("!/var/lib/dpkg/status"))
            .expect("package database listed");
        let content = fs.read(db).await.unwrap();
        assert_eq!(fs.extra_matches(db, &content).len(), 1);
        assert!(
            !fs.summary_line().contains("no OS packages"),
            "{}",
            fs.summary_line()
        );
    }

    #[tokio::test]
    async fn an_unrecognised_distro_is_reported_on_its_package_db() {
        let dir = tempfile::tempdir().unwrap();
        let osv = tempfile::tempdir().unwrap();
        let p = pulled(
            dir.path(),
            &[&[
                (
                    "etc/os-release",
                    b"ID=fedora\nVERSION_ID=40\nPRETTY_NAME=\"Fedora Linux 40\"\n",
                ),
                ("var/lib/rpm/Packages", b"\0\0\0\0"),
            ]],
            &["ADD f40 /"],
        );
        let fs = ImageFs::open(p, Some(debian_vuln(osv.path()))).unwrap();
        let listed = fs.list("").await.unwrap();
        let db = listed.iter().find(|p| p.ends_with("Packages")).unwrap();
        let m = fs.extra_matches(db, b"\0\0\0\0");
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].rule, exfil_scan::vuln::scanner::RULE_OS_UNCHECKED);
        assert!(m[0].snippet.contains("Fedora Linux 40"), "{}", m[0].snippet);
    }
}
