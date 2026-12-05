//! A headless Chrome for rendered crawling: fetched on first use and cached
//! in the catalog ([`install`]), then driven over CDP ([`fs`]).
//!
//! [`choose`] finds the browser and [`crawl_with_fallback`] runs the crawl,
//! falling back to a Chrome on PATH when the chosen one will not start.
pub mod fs;
pub mod install;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use tokio::sync::Notify;

use anyhow::{bail, Context, Result};
use exfil_engine::RemoteFs;

/// Crawls in progress, and whether they have been asked to stop.
static RUNNING: AtomicUsize = AtomicUsize::new(0);
static INTERRUPTED: AtomicBool = AtomicBool::new(false);
static WAKE: Notify = Notify::const_new();

/// Ask every rendered crawl in progress to stop: each closes its Chrome and
/// removes its profile, then fails with "interrupted". For Ctrl-C.
pub fn interrupt() {
    INTERRUPTED.store(true, Ordering::SeqCst);
    WAKE.notify_waiters();
}

/// Whether a rendered crawl is in progress (and so worth waiting for after
/// [`interrupt`]).
pub fn crawling() -> bool {
    RUNNING.load(Ordering::SeqCst) > 0
}

/// Resolves once [`interrupt`] is called.
pub(crate) async fn interrupted() {
    loop {
        let woken = WAKE.notified();
        if INTERRUPTED.load(Ordering::SeqCst) {
            return;
        }
        woken.await;
    }
}

/// Counts a crawl as running for as long as it lives.
pub(crate) struct Running;

impl Running {
    pub(crate) fn start() -> Self {
        RUNNING.fetch_add(1, Ordering::SeqCst);
        Running
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        RUNNING.fetch_sub(1, Ordering::SeqCst);
    }
}

/// The browser a rendered crawl will use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Chosen {
    /// A Chrome or Chromium executable.
    Chrome {
        /// The executable.
        path: PathBuf,
        /// Its version, or its path when exfil did not install it.
        version: String,
        /// Whether this run downloaded it.
        downloaded: bool,
        /// How it came to be chosen, when that is worth saying.
        note: Option<String>,
    },
    /// No browser for this platform: crawl without JavaScript.
    None {
        /// Why, for the person running the scan.
        warning: String,
    },
}

/// The remedies named whenever the browser cannot be had or cannot start.
const REMEDIES: &str =
    "pass --static, or set [plugins.web] browser to a Chrome/Chromium executable";

/// Find the browser: `explicit` (from `EXFIL_CHROME` or config) as given,
/// else the cached or freshly downloaded build under `root`, else a Chrome on
/// PATH. On a platform with no pinned build and nothing on PATH, `None`.
pub async fn choose(explicit: Option<PathBuf>, root: &Path) -> Result<Chosen> {
    choose_with(explicit, root, install::BASE_URL, install::find_on_path).await
}

/// [`choose`], with the download URL and PATH lookup passed in for tests.
async fn choose_with(
    explicit: Option<PathBuf>,
    root: &Path,
    base_url: &str,
    on_path: impl Fn() -> Option<PathBuf>,
) -> Result<Chosen> {
    if let Some(path) = explicit {
        if !path.is_file() {
            bail!(
                "the configured browser {} does not exist — {REMEDIES}",
                path.display()
            );
        }
        let version = path.display().to_string();
        return Ok(Chosen::Chrome {
            path,
            version,
            downloaded: false,
            note: None,
        });
    }
    if let Some(platform) = install::host_platform() {
        match install::ensure(root, base_url, platform).await {
            Ok(got) => {
                return Ok(Chosen::Chrome {
                    path: got.path,
                    version: got.version,
                    downloaded: got.downloaded,
                    note: None,
                })
            }
            // Air-gapped CI often has Chromium installed: use it, and say why.
            Err(e) => {
                let Some(path) = on_path() else {
                    return Err(e)
                        .with_context(|| format!("could not get headless Chrome — {REMEDIES}"));
                };
                let version = path.display().to_string();
                return Ok(Chosen::Chrome {
                    note: Some(format!(
                        "could not download headless Chrome ({e:#}); using {version}"
                    )),
                    path,
                    version,
                    downloaded: false,
                });
            }
        }
    }
    if let Some(path) = on_path() {
        let version = path.display().to_string();
        return Ok(Chosen::Chrome {
            path,
            version,
            downloaded: false,
            note: None,
        });
    }
    Ok(Chosen::None {
        warning: format!(
            "no headless browser for {}/{}; crawling without JavaScript (set [plugins.web] browser)",
            std::env::consts::OS,
            std::env::consts::ARCH
        ),
    })
}

/// Fetch a browser ahead of time (`browser://chrome`, for CI images and
/// caches). Idempotent: a cached build is returned as it is.
pub async fn install_named(name: &str) -> Result<install::Installed> {
    if name != "chrome" {
        bail!("unknown browser {name:?}: the only one is browser://chrome");
    }
    let platform = install::host_platform().with_context(|| {
        format!(
            "no headless Chrome build for {}/{}; set [plugins.web] browser to an installed Chrome/Chromium",
            std::env::consts::OS,
            std::env::consts::ARCH
        )
    })?;
    install::ensure(&install::cache_root()?, install::BASE_URL, platform).await
}

/// Crawl `url` with the chosen browser. Returns the crawled site and the
/// lines to show the person running the scan.
pub async fn crawl_with_fallback(
    chosen: Chosen,
    url: &str,
    max_pages: usize,
    max_depth: usize,
) -> Result<(Box<dyn RemoteFs>, Vec<String>)> {
    crawl_with(chosen, url, max_pages, max_depth, install::find_on_path).await
}

/// [`crawl_with_fallback`], with the PATH lookup passed in for tests.
async fn crawl_with(
    chosen: Chosen,
    url: &str,
    max_pages: usize,
    max_depth: usize,
    on_path: impl Fn() -> Option<PathBuf>,
) -> Result<(Box<dyn RemoteFs>, Vec<String>)> {
    let mut notes = Vec::new();
    let (path, version, downloaded) = match chosen {
        Chosen::None { warning } => {
            let fs = crate::WebFs::crawl(url, max_pages, max_depth)
                .await
                .with_context(|| format!("crawl {url}"))?;
            return Ok((Box::new(fs), vec![warning]));
        }
        Chosen::Chrome {
            path,
            version,
            downloaded,
            note,
        } => {
            notes.extend(note);
            (path, version, downloaded)
        }
    };
    if downloaded {
        // The executable sits in <dir>/chrome-headless-shell-<platform>/.
        let dir = path.parent().and_then(Path::parent).unwrap_or(&path);
        notes.push(format!(
            "downloaded headless Chrome {version} to {}",
            dir.display()
        ));
    }
    let limits = fs::Limits::default();
    let crawled =
        match fs::BrowserFs::crawl(&path, &version, url, max_pages, max_depth, limits).await {
            Ok(crawled) => crawled,
            // Stopped by the user: that is the answer, not a failure to
            // start, and no other browser is launched after it.
            Err(first) if INTERRUPTED.load(Ordering::SeqCst) => {
                return Err(first.context("interrupted"))
            }
            Err(first) => {
                let Some(other) = on_path().filter(|p| *p != path) else {
                    bail!("{}", cannot_start(&first));
                };
                notes.push(format!(
                    "headless Chrome {version} would not start ({first:#}); using {}",
                    other.display()
                ));
                let label = other.display().to_string();
                fs::BrowserFs::crawl(&other, &label, url, max_pages, max_depth, limits)
                    .await
                    .map_err(|e| anyhow::anyhow!("{}", cannot_start(&e)))?
            }
        };
    notes.extend(crawled.notes());
    notes.push(crawled.note());
    if crawled.skipped_oversize() > 0 {
        notes.push(format!(
            "{} response(s) over the size limits were not scanned",
            crawled.skipped_oversize()
        ));
    }
    Ok((Box::new(crawled), notes))
}

/// The error for a browser that will not start, with both remedies, and a
/// hint on musl systems, where the downloaded glibc build cannot run.
fn cannot_start(err: &anyhow::Error) -> String {
    let mut msg = format!("headless Chrome could not start: {err:#} — {REMEDIES}");
    if is_musl() {
        msg.push_str(
            " (this system uses musl; the downloaded build needs glibc — install chromium)",
        );
    }
    msg
}

/// Whether this is a musl system (Alpine and the like).
fn is_musl() -> bool {
    std::fs::read_dir("/lib").is_ok_and(|entries| {
        entries
            .flatten()
            .any(|e| e.file_name().to_string_lossy().starts_with("ld-musl-"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[tokio::test]
    async fn an_explicit_browser_that_does_not_exist_is_an_error() {
        let root = tempfile::tempdir().unwrap();
        let missing = PathBuf::from("/nonexistent/exfil-test/chrome");
        let err = choose(Some(missing), root.path()).await.unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("/nonexistent/exfil-test/chrome"), "{msg}");
    }

    /// Air-gapped CI with Chromium installed: the download fails, so the
    /// installed one is used, and the switch is announced.
    #[tokio::test]
    async fn a_failed_download_falls_back_to_a_browser_on_path() {
        if install::host_platform().is_none() {
            println!("skipped: no pinned headless Chrome for this platform");
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let unreachable = "http://127.0.0.1:9";
        let installed = PathBuf::from("/usr/bin/chromium");
        let chosen = choose_with(None, root.path(), unreachable, || Some(installed.clone()))
            .await
            .unwrap();
        let Chosen::Chrome { path, note, .. } = chosen else {
            panic!("expected a browser, got {chosen:?}");
        };
        assert_eq!(path, installed);
        let note = note.expect("the switch is announced");
        assert!(
            note.contains("could not download headless Chrome"),
            "{note}"
        );
        assert!(note.contains("/usr/bin/chromium"), "{note}");

        // With nothing installed either, the scan fails with both remedies.
        let err = choose_with(None, root.path(), unreachable, || None)
            .await
            .unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("--static") && msg.contains("[plugins.web] browser"),
            "{msg}"
        );
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_browser_that_will_not_start_falls_back_or_names_both_remedies() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let fake = dir.path().join("chrome");
        std::fs::write(&fake, "#!/bin/sh\nexit 1\n").unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        let chosen = Chosen::Chrome {
            path: fake.clone(),
            version: "test".into(),
            downloaded: false,
            note: None,
        };

        // No browser on PATH: the scan fails and says how to get going.
        let err = crawl_with(chosen.clone(), "http://127.0.0.1:9/", 1, 0, || None)
            .await
            .err()
            .expect("a browser that exits at once cannot crawl");
        let msg = format!("{err:#}");
        assert!(msg.contains("headless Chrome could not start"), "{msg}");
        assert!(msg.contains("--static"), "{msg}");
        assert!(msg.contains("[plugins.web] browser"), "{msg}");

        // A browser on PATH: it is used, and the switch is announced.
        let Some(real) = install::find_on_path() else {
            println!("skipped the fallback half: no Chrome on PATH");
            return;
        };
        let (_, notes) = crawl_with(chosen, "http://127.0.0.1:9/", 1, 0, || Some(real.clone()))
            .await
            .unwrap();
        let want = "headless Chrome test would not start (";
        assert!(notes.iter().any(|n| n.starts_with(want)), "{notes:?}");
        let used = format!("); using {}", real.display());
        assert!(notes.iter().any(|n| n.ends_with(&used)), "{notes:?}");
    }
}
