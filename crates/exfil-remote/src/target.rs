//! Scan-target dispatch: turn a target spec (the string a user or an agent
//! types) into the right scan.
//!
//! `exfil scan <spec>` and the MCP `scan` tool must resolve a spec the same
//! way, so that lives here, above the individual
//! [`RemoteFs`](exfil_engine::RemoteFs) implementations and below both front
//! ends.
//!
//! [`run`] returns an [`Outcome`] with the engine
//! [`Summary`](exfil_engine::Summary) and the kind of target that produced it;
//! each front end words its own output.

use std::path::{Path, PathBuf};
use std::sync::mpsc::Sender;

use anyhow::{Context, Result};
use exfil_engine::{ScanEvent, Summary};
use exfil_store::Store;
use exfil_task::Pipeline;

/// A resolved scan target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// A local directory tree.
    Path(PathBuf),
    /// The local host's running processes.
    Processes,
    /// One or more `host:port` banner-grab targets.
    Tcp(Vec<String>),
    /// A website to crawl.
    Web {
        /// Seed URL.
        url: String,
        /// Maximum pages to fetch.
        max_pages: usize,
        /// Maximum link depth from the seed.
        max_depth: usize,
        /// How pages are fetched.
        render: Render,
    },
    /// A container image pulled from its registry (`image://REF`).
    Image {
        /// The reference after `image://`, as typed.
        reference: String,
        /// `os/arch[/variant]` to pull from a multi-platform image.
        platform: Option<String>,
    },
    /// An Elasticsearch or OpenSearch cluster (`es+http://`, `es+https://`).
    Search(crate::search::Cluster),
    /// A cloud storage bucket, read anonymously (`s3://`, `gs://`, `az://`).
    Bucket(crate::cloud::Bucket),
    /// An FTP server (`ftp://`), anonymous unless the URL has a login.
    Ftp(crate::ftp::Server),
    /// A git repository, every commit on every ref (`git+https://`,
    /// `git+ssh://`, `git+file://`).
    Git(crate::git::Repo),
    /// A published package downloaded from its registry (`npm://`,
    /// `pypi://`, `crates://`).
    Package(crate::package::PackageRef),
    /// A container image on this machine: saved to disk, or in the local
    /// Docker.
    SavedImage {
        /// Where it is.
        source: ImageSource,
        /// `os/arch[/variant]` to pick from a multi-platform image.
        platform: Option<String>,
    },
}

/// Where a local image comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImageSource {
    /// An OCI image layout or `docker save` archive (`oci://`,
    /// `docker-archive://`), as a directory or a tar.
    File(PathBuf),
    /// An image in a local image store, exported with its own tool:
    /// `docker-daemon://`, `podman://` or `containerd://`.
    Store(Engine, String),
}

/// A local container engine whose images can be exported to a tar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Engine {
    /// `docker image save`.
    Docker,
    /// `podman image save --format oci-archive`.
    Podman,
    /// `ctr images export`, in the `k8s.io` namespace unless the name says
    /// another (`containerd://default/app:1`).
    Containerd,
}

impl Engine {
    /// What it's called in messages.
    pub fn name(self) -> &'static str {
        match self {
            Engine::Docker => "Docker",
            Engine::Podman => "Podman",
            Engine::Containerd => "containerd",
        }
    }

    /// The command that writes image `name` to `out`.
    fn export(self, name: &str, out: &Path) -> std::process::Command {
        let mut c;
        match self {
            Engine::Docker => {
                c = std::process::Command::new("docker");
                c.args(["image", "save", "-o"]).arg(out).arg(name);
            }
            Engine::Podman => {
                c = std::process::Command::new("podman");
                c.args(["image", "save", "--format", "oci-archive", "-o"])
                    .arg(out)
                    .arg(name);
            }
            Engine::Containerd => {
                // `ns/ref` picks a namespace; Kubernetes keeps its images in
                // `k8s.io`.
                let (ns, image) = match name.split_once('/') {
                    Some((ns, rest)) if !ns.contains(['.', ':']) && !rest.is_empty() => (ns, rest),
                    _ => ("k8s.io", name),
                };
                c = std::process::Command::new("ctr");
                c.args(["-n", ns, "images", "export"]).arg(out).arg(image);
            }
        }
        c
    }
}

/// How a web crawl fetches pages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Render {
    /// Plain HTTP, no JavaScript (`--static`).
    Static,
    /// Through an external WebDriver server at this URL (`--driver`).
    Driver(String),
    /// Through headless Chrome, which exfil downloads on first use.
    Browser,
}

/// Whether a target reaches a remote system (active) or stays local (passive).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// The scan reached out over the network.
    Active,
    /// The scan stayed on the local system.
    Passive,
}

impl std::fmt::Display for Mode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Mode::Active => "active",
            Mode::Passive => "passive",
        })
    }
}

impl Target {
    /// The mode this target implies, before any explicit `--active`/`--passive`
    /// override: anything that opens a socket is active.
    pub fn default_mode(&self) -> Mode {
        match self {
            Target::Path(_) | Target::Processes | Target::SavedImage { .. } => Mode::Passive,
            Target::Git(r) if !r.is_remote() => Mode::Passive,
            Target::Tcp(_)
            | Target::Web { .. }
            | Target::Image { .. }
            | Target::Package(_)
            | Target::Bucket(_)
            | Target::Search(_)
            | Target::Ftp(_)
            | Target::Git(_) => Mode::Active,
        }
    }

    /// Whether reaching out needs an explicit `--active`. Banner grabs,
    /// sweeps and crawls do: a colon or a URL in a target string must never be
    /// enough to put exfil on the network. An image pull does not: the
    /// `image://` scheme is itself the explicit request, and fetching a
    /// published image is a download, not a probe of someone else's system.
    pub fn needs_active_flag(&self) -> bool {
        // A bucket may well be someone else's: reading it checks their
        // exposure, so it's a probe, not a download.
        matches!(
            self,
            Target::Tcp(_)
                | Target::Web { .. }
                | Target::Bucket(_)
                | Target::Search(_)
                | Target::Ftp(_)
        )
    }

    /// Refuse a scan the caller didn't permit: a local path that doesn't
    /// exist (a typo, not an empty tree), a remote target under `Passive`,
    /// and a probe of someone else's system without `Active`. `what` names
    /// the target in the error.
    pub fn check_allowed(&self, what: &str, mode: Option<Mode>) -> anyhow::Result<()> {
        if let Target::Path(p) = self {
            anyhow::ensure!(p.exists(), "{} does not exist", p.display());
            return Ok(());
        }
        if let Target::SavedImage {
            source: ImageSource::File(p),
            ..
        } = self
        {
            anyhow::ensure!(p.exists(), "{} does not exist", p.display());
            return Ok(());
        }
        if let Target::Git(crate::git::Repo::Local(p)) = self {
            anyhow::ensure!(p.exists(), "{} does not exist", p.display());
            return Ok(());
        }
        if matches!(self, Target::Processes | Target::SavedImage { .. }) {
            return Ok(());
        }
        anyhow::ensure!(
            mode != Some(Mode::Passive),
            "--passive was given, but {what} is not local"
        );
        anyhow::ensure!(
            !self.needs_active_flag() || mode == Some(Mode::Active),
            "{what} would reach a remote system; pass --active to permit it (authorized \
             testing only)"
        );
        Ok(())
    }

    /// Whether a [`ScanPlan`](exfil_engine::ScanPlan) means anything for this
    /// target.
    ///
    /// Only a local tree walk can be ranked or cut short: the remote sources
    /// enumerate a bounded set they have already fetched. Callers must check
    /// this and say so rather than quietly ignore a `--budget`.
    pub fn honors_plan(&self) -> bool {
        matches!(self, Target::Path(_))
    }

    /// A short noun for what this target yields, for summary lines: `files`,
    /// `processes`, `banner(s)`, `page(s)`.
    pub fn unit(&self) -> &'static str {
        match self {
            Target::Path(_) => "files",
            Target::Processes => "processes",
            Target::Tcp(_) => "banner(s)",
            Target::Web { .. } => "page(s)",
            Target::Image { .. }
            | Target::SavedImage { .. }
            | Target::Package(_)
            | Target::Bucket(_)
            | Target::Ftp(_)
            | Target::Git(_) => "file(s)",
            Target::Search(_) => "document(s)",
        }
    }
}

/// Web crawl defaults, used when a caller doesn't specify.
pub const DEFAULT_MAX_PAGES: usize = 25;
/// Default maximum link depth from the crawl seed.
pub const DEFAULT_MAX_DEPTH: usize = 2;

/// Options that only apply to some target shapes; ignored by the others.
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// Port spec (`22,80,8000-8010` or `common`). Its presence is what makes
    /// `spec` a host/CIDR sweep rather than a path.
    pub ports: Option<String>,
    /// Maximum pages to fetch when the target is a URL.
    pub max_pages: Option<usize>,
    /// Maximum link depth when the target is a URL.
    pub max_depth: Option<usize>,
    /// WebDriver server to render pages through when the target is a URL.
    pub driver: Option<String>,
    /// Crawl a URL with plain HTTP instead of rendering it (`--static`).
    pub static_crawl: bool,
    /// How many ports `ports = "common"` expands to.
    pub top_ports: u16,
    /// Platform (`os/arch[/variant]`) to pull when the target is an image.
    pub platform: Option<String>,
}

/// Parse `spec` as one or more comma-separated `host:port` banner-grab
/// targets. `None` if any piece lacks a trailing `:<port>`, so callers fall
/// back to treating `spec` as a local path.
pub fn parse_tcp_targets(spec: &str) -> Option<Vec<String>> {
    let pieces: Vec<&str> = spec.split(',').collect();
    let all_host_port = pieces.iter().all(|p| {
        p.rsplit_once(':')
            .is_some_and(|(host, port)| !host.is_empty() && port.parse::<u16>().is_ok())
    });
    all_host_port.then(|| pieces.into_iter().map(String::from).collect())
}

/// Resolve a target spec by its shape: an `http(s)://` URL crawls a site; the
/// literal `processes` scans local running processes; a `ports` option sweeps
/// `spec` as a host/CIDR; comma-separated `host:port` grabs banners; anything
/// else (or no spec) is a local directory tree.
pub fn parse(spec: Option<&str>, opts: &Options) -> Result<Target> {
    let Some(spec) = spec.filter(|s| !s.is_empty()) else {
        return Ok(Target::Path(PathBuf::from(".")));
    };

    if let Some(ports) = &opts.ports {
        let top_n = if opts.top_ports == 0 {
            100
        } else {
            opts.top_ports
        };
        return Ok(Target::Tcp(crate::netscan::expand_targets(
            spec,
            ports,
            usize::from(top_n),
        )?));
    }
    if let Some(reference) = spec.strip_prefix("image://") {
        return Ok(Target::Image {
            reference: reference.to_string(),
            platform: opts.platform.clone(),
        });
    }
    if let Some(cluster) = crate::search::Cluster::parse(spec) {
        return Ok(Target::Search(cluster?));
    }
    if let Some(bucket) = crate::cloud::Bucket::parse(spec) {
        return Ok(Target::Bucket(bucket?));
    }
    if let Some(server) = crate::ftp::Server::parse(spec) {
        return Ok(Target::Ftp(server?));
    }
    if let Some(repo) = crate::git::Repo::parse(spec) {
        return Ok(Target::Git(repo?));
    }
    if let Some(p) = crate::package::PackageRef::parse(spec) {
        return Ok(Target::Package(p?));
    }
    for scheme in ["oci://", "docker-archive://"] {
        if let Some(path) = spec.strip_prefix(scheme) {
            return Ok(Target::SavedImage {
                source: ImageSource::File(PathBuf::from(path)),
                platform: opts.platform.clone(),
            });
        }
    }
    for (scheme, engine) in [
        ("docker-daemon://", Engine::Docker),
        ("podman://", Engine::Podman),
        ("containerd://", Engine::Containerd),
    ] {
        if let Some(name) = spec.strip_prefix(scheme) {
            anyhow::ensure!(
                !name.is_empty() && !name.starts_with('-'),
                "{spec}: no image name"
            );
            return Ok(Target::SavedImage {
                source: ImageSource::Store(engine, name.to_string()),
                platform: opts.platform.clone(),
            });
        }
    }
    if spec.starts_with("http://") || spec.starts_with("https://") {
        return Ok(Target::Web {
            url: spec.to_string(),
            max_pages: opts.max_pages.unwrap_or(DEFAULT_MAX_PAGES),
            max_depth: opts.max_depth.unwrap_or(DEFAULT_MAX_DEPTH),
            render: match (&opts.driver, opts.static_crawl) {
                (Some(driver), _) => Render::Driver(driver.clone()),
                (None, true) => Render::Static,
                (None, false) => Render::Browser,
            },
        });
    }
    if spec == "processes" {
        return Ok(Target::Processes);
    }
    if let Some(targets) = parse_tcp_targets(spec) {
        return Ok(Target::Tcp(targets));
    }
    Ok(Target::Path(PathBuf::from(spec)))
}

/// What a scan produced, plus the target that produced it (so callers can
/// phrase a summary without re-deriving the shape).
pub struct Outcome {
    /// Engine counts for the run.
    pub summary: Summary,
    /// The target that was scanned.
    pub target: Target,
    /// Active or passive, after any caller override.
    pub mode: Mode,
    /// The path prefix every finding of this run sits under, when it is not
    /// the target as typed: an image's `<reference>@<digest>`.
    pub scope: Option<String>,
    /// Lines for the person running the scan: what was scanned and how.
    pub notes: Vec<String>,
    /// Time spent getting the source before scanning it: a pull, clone,
    /// download or crawl. Zero for a local directory.
    pub fetch_time: std::time::Duration,
}

/// Await `f`, adding the time it took to `slot`. Boxed, so each target's
/// scan doesn't add its whole state to [`run`]'s future.
async fn timed<F: std::future::Future>(slot: &mut std::time::Duration, f: F) -> F::Output {
    let t = std::time::Instant::now();
    let out = Box::pin(f).await;
    *slot += t.elapsed();
    out
}

/// Settings a run reads beyond the pipeline: the config file (for plugin
/// limits and vulnerability matching) and `--ignore-unfixed`.
#[derive(Debug, Clone, Default)]
pub struct RunEnv {
    /// `--config`, when given.
    pub config: Option<PathBuf>,
    /// Leave out vulnerabilities with no fixed version.
    pub ignore_unfixed: bool,
}

/// The browser the person chose: `EXFIL_CHROME`, else `[plugins.web]
/// browser` in config.
fn configured_browser(config: Option<&Path>) -> Option<PathBuf> {
    pick_browser(
        std::env::var_os("EXFIL_CHROME"),
        exfil_config::load(config)
            .ok()
            .and_then(|c| c.plugin_field("web", "browser")),
    )
}

/// The environment beats the config: a CI job sets `EXFIL_CHROME` for the
/// machine it runs on, while a config file is committed and shared. Empty
/// values count as unset.
fn pick_browser(env: Option<std::ffi::OsString>, config: Option<String>) -> Option<PathBuf> {
    env.filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| config.filter(|s| !s.trim().is_empty()).map(PathBuf::from))
}

/// Pull or read an image target, ready to list. `None` for any other target.
pub async fn open_image(
    target: &Target,
    env: &RunEnv,
) -> Result<Option<crate::image::fs::ImageFs>> {
    use crate::image;
    let config = env.config.as_deref();
    let platform_of = |p: &Option<String>| match p {
        Some(p) => image::reference::Platform::parse(p),
        None => Ok(image::reference::Platform::host()),
    };
    let cache = image::cache_root()?.join("blobs").join("sha256");
    let max = image::max_bytes(config)?;
    let pulled = match target {
        Target::Image {
            reference,
            platform,
        } => {
            let r = image::reference::Reference::parse(reference)?;
            image::registry::pull(&r, &platform_of(platform)?, &cache, max)
                .await
                .with_context(|| format!("pull {}", r.display()))?
        }
        Target::SavedImage { source, platform } => {
            let platform = platform_of(platform)?;
            // The engine's export writes a tar we read like any other, then
            // drop with the temp dir.
            let saved;
            let path = match source {
                ImageSource::File(p) => p.clone(),
                ImageSource::Store(engine, name) => {
                    saved = tempfile::tempdir().context("create a temporary directory")?;
                    let out = saved.path().join(format!("{}.tar", safe_name(name)));
                    let status = engine.export(name, &out).status().with_context(|| {
                        format!("export {name} from {} (is it installed?)", engine.name())
                    })?;
                    anyhow::ensure!(
                        status.success(),
                        "exporting {name} from {} failed",
                        engine.name()
                    );
                    out
                }
            };
            let mut pulled = tokio::task::spawn_blocking({
                let path = path.clone();
                move || image::archive::load(&path, &platform, &cache, max)
            })
            .await
            .context("read the image")?
            .with_context(|| format!("read {}", path.display()))?;
            if let ImageSource::Store(_, name) = source {
                pulled.local = Some(name.clone());
            }
            pulled
        }
        _ => return Ok(None),
    };
    let vuln = exfil_engine::setup::vuln_scanner(config, env.ignore_unfixed);
    Ok(Some(image::fs::ImageFs::open(pulled, vuln)?))
}

/// `name` with anything but letters, digits, `.`, `-` and `_` replaced, for
/// a file name.
fn safe_name(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || ".-_".contains(c) {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// Run `target` through `pipeline`, persisting into `store`. `store_dir` is
/// excluded from a local walk (so the store never scans itself) and is unused
/// for remote targets. Progress streams over `events` when provided.
///
/// `plan` (ranking model + budget) applies only to a local tree walk. Remote
/// sources have nothing to rank (a crawl's pages, a sweep's banners); their
/// knobs are the `web` plugin's `max-pages` setting and `--ports`.
#[allow(clippy::too_many_arguments)]
pub async fn run(
    target: Target,
    pipeline: &Pipeline,
    store: &Store,
    store_dir: Option<&Path>,
    events: Option<Sender<ScanEvent>>,
    mode: Option<Mode>,
    plan: &exfil_engine::ScanPlan,
    env: &RunEnv,
) -> Result<Outcome> {
    let mode = mode.unwrap_or_else(|| target.default_mode());
    let mut scope = None;
    let mut notes = Vec::new();
    let started = std::time::Instant::now();
    let mut scanning = std::time::Duration::ZERO;
    let summary = match &target {
        Target::Path(path) => {
            exfil_engine::scan_with_plan(path, pipeline, store, store_dir, events, plan).await?
        }
        Target::Processes => {
            let fs = crate::ProcessFs::new();
            timed(
                &mut scanning,
                exfil_engine::scan_remote(&fs, "proc://", pipeline, store, events),
            )
            .await?
        }
        Target::Tcp(targets) => {
            let fs = crate::TcpFs::new(targets.clone());
            timed(
                &mut scanning,
                exfil_engine::scan_remote(&fs, "tcp://", pipeline, store, events),
            )
            .await?
        }
        Target::Web {
            url,
            max_pages,
            max_depth,
            render,
        } => match render {
            Render::Driver(driver) => {
                let fs = crate::webdriver::WebDriverFs::crawl(driver, url, *max_pages, *max_depth)
                    .await
                    .with_context(|| format!("render {url} via WebDriver"))?;
                timed(
                    &mut scanning,
                    exfil_engine::scan_remote(&fs, "/", pipeline, store, events),
                )
                .await?
            }
            Render::Static => {
                let fs = crate::WebFs::crawl(url, *max_pages, *max_depth)
                    .await
                    .with_context(|| format!("crawl {url}"))?;
                timed(
                    &mut scanning,
                    exfil_engine::scan_remote(&fs, "/", pipeline, store, events),
                )
                .await?
            }
            Render::Browser => {
                use crate::browser;
                let chosen = browser::choose(
                    configured_browser(env.config.as_deref()),
                    &browser::install::cache_root()?,
                )
                .await?;
                let (fs, crawl_notes) =
                    browser::crawl_with_fallback(chosen, url, *max_pages, *max_depth).await?;
                notes.extend(crawl_notes);
                timed(
                    &mut scanning,
                    exfil_engine::scan_remote(fs.as_ref(), "/", pipeline, store, events),
                )
                .await?
            }
        },
        Target::Image { .. } => {
            let fs = open_image(&target, env)
                .await?
                .context("not an image target")?;
            let summary = timed(
                &mut scanning,
                exfil_engine::scan_remote(&fs, "", pipeline, store, events),
            )
            .await?;
            notes.push(fs.summary_line());
            if let Some(helper) = fs.helper_used() {
                notes.push(format!("credentials from docker-credential-{helper}"));
            }
            scope = Some(fs.root().to_string());
            summary
        }
        Target::Search(cluster) => {
            let fs = crate::search::SearchFs::open(cluster).await?;
            let summary = timed(
                &mut scanning,
                exfil_engine::scan_remote(&fs, "", pipeline, store, events),
            )
            .await?;
            notes.push(fs.summary_line());
            scope = Some(fs.root().to_string());
            summary
        }
        Target::Ftp(server) => {
            let fs = Box::pin(crate::ftp::FtpFs::open(server)).await?;
            let summary = timed(
                &mut scanning,
                exfil_engine::scan_remote(&fs, "", pipeline, store, events),
            )
            .await?;
            notes.push(fs.summary_line());
            scope = Some(fs.root().to_string());
            summary
        }
        Target::Bucket(bucket) => {
            let fs = crate::cloud::BucketFs::open(bucket).await?;
            let summary = timed(
                &mut scanning,
                exfil_engine::scan_remote(&fs, "", pipeline, store, events),
            )
            .await?;
            notes.push(fs.summary_line());
            scope = Some(fs.root().to_string());
            summary
        }
        Target::Git(repo) => {
            let fs = tokio::task::spawn_blocking({
                let repo = repo.clone();
                move || crate::git::GitFs::open(&repo)
            })
            .await
            .context("read the repository")?
            .with_context(|| format!("read {}", repo.display()))?;
            let summary = timed(
                &mut scanning,
                exfil_engine::scan_remote(&fs, "", pipeline, store, events),
            )
            .await?;
            notes.push(fs.summary_line());
            scope = Some(fs.root().to_string());
            summary
        }
        Target::Package(p) => {
            let fs = crate::package::PackageFs::fetch(p).await.with_context(|| {
                format!(
                    "fetch {}",
                    p.display(p.version.as_deref().unwrap_or("latest"))
                )
            })?;
            let summary = timed(
                &mut scanning,
                exfil_engine::scan_remote(&fs, "", pipeline, store, events),
            )
            .await?;
            notes.push(fs.summary_line());
            scope = Some(fs.root().to_string());
            summary
        }
        Target::SavedImage { .. } => {
            let fs = open_image(&target, env)
                .await?
                .context("not an image target")?;
            let summary = timed(
                &mut scanning,
                exfil_engine::scan_remote(&fs, "", pipeline, store, events),
            )
            .await?;
            notes.push(fs.summary_line());
            scope = Some(fs.root().to_string());
            summary
        }
    };
    // A local walk reads as it scans; anything else fetched its source first.
    let fetch_time = match target {
        Target::Path(_) => std::time::Duration::ZERO,
        _ => started.elapsed().saturating_sub(scanning),
    };
    Ok(Outcome {
        summary,
        target,
        mode,
        scope,
        notes,
        fetch_time,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_spec_is_the_current_directory() {
        let t = parse(None, &Options::default()).unwrap();
        assert_eq!(t, Target::Path(PathBuf::from(".")));
        // An empty string means the same thing as no argument.
        assert_eq!(
            parse(Some(""), &Options::default()).unwrap(),
            Target::Path(PathBuf::from("."))
        );
    }

    #[test]
    fn shapes_resolve_to_their_targets() {
        let o = Options::default();
        assert_eq!(parse(Some("processes"), &o).unwrap(), Target::Processes);
        assert_eq!(
            parse(Some("example.com:22"), &o).unwrap(),
            Target::Tcp(vec!["example.com:22".into()])
        );
        assert_eq!(
            parse(Some("a.com:22,b.com:80"), &o).unwrap(),
            Target::Tcp(vec!["a.com:22".into(), "b.com:80".into()])
        );
        assert_eq!(
            parse(Some("./src"), &o).unwrap(),
            Target::Path(PathBuf::from("./src"))
        );
        // A path that merely contains a colon is not a host:port.
        assert_eq!(
            parse(Some("C:/code"), &o).unwrap(),
            Target::Path(PathBuf::from("C:/code"))
        );
        // A Windows drive letter splits like `host:port`, but the "port" half
        // isn't numeric, so it must not be misread as a scan target.
        assert_eq!(
            parse(Some(r"C:\Users\x"), &o).unwrap(),
            Target::Path(PathBuf::from(r"C:\Users\x"))
        );
        // An absolute Unix path has no trailing `:<port>` at all.
        assert_eq!(parse_tcp_targets("/etc/passwd"), None);
    }

    #[test]
    fn urls_crawl_with_defaults_and_overrides() {
        let o = Options {
            max_pages: Some(3),
            max_depth: Some(1),
            driver: Some("http://localhost:4444".into()),
            ..Options::default()
        };
        let Target::Web {
            max_pages,
            max_depth,
            render,
            ..
        } = parse(Some("http://example.com"), &o).unwrap()
        else {
            panic!("expected a web target");
        };
        assert_eq!((max_pages, max_depth), (3, 1));
        assert_eq!(render, Render::Driver("http://localhost:4444".into()));
    }

    #[test]
    fn the_environment_beats_the_config_for_the_browser() {
        let env = Some(std::ffi::OsString::from("/env/chrome"));
        let cfg = Some("/cfg/chrome".to_string());
        assert_eq!(
            pick_browser(env, cfg.clone()),
            Some(PathBuf::from("/env/chrome"))
        );
        assert_eq!(
            pick_browser(None, cfg.clone()),
            Some(PathBuf::from("/cfg/chrome"))
        );
        // An empty value is unset, so CI can blank it without unsetting.
        assert_eq!(
            pick_browser(Some("".into()), cfg),
            Some(PathBuf::from("/cfg/chrome"))
        );
        assert_eq!(pick_browser(None, Some("  ".into())), None);
    }

    #[test]
    fn parse_defaults_urls_to_browser_rendering() {
        assert_eq!(
            parse(Some("https://example.com"), &Options::default()).unwrap(),
            Target::Web {
                url: "https://example.com".into(),
                max_pages: DEFAULT_MAX_PAGES,
                max_depth: DEFAULT_MAX_DEPTH,
                render: Render::Browser,
            }
        );
    }

    #[test]
    fn static_crawl_is_the_plain_http_fetch() {
        let o = Options {
            static_crawl: true,
            ..Options::default()
        };
        let Target::Web { render, .. } = parse(Some("https://example.com"), &o).unwrap() else {
            panic!("expected a web target");
        };
        assert_eq!(render, Render::Static);
    }

    #[test]
    fn ports_make_the_spec_a_sweep() {
        let o = Options {
            ports: Some("22,80".into()),
            ..Options::default()
        };
        let Target::Tcp(targets) = parse(Some("10.0.0.1"), &o).unwrap() else {
            panic!("expected a tcp sweep");
        };
        assert_eq!(targets, vec!["10.0.0.1:22", "10.0.0.1:80"]);
    }

    #[test]
    fn buckets_need_the_active_flag() {
        let b = parse(Some("s3://logs"), &Options::default()).unwrap();
        assert!(matches!(b, Target::Bucket(_)));
        assert!(b.check_allowed("s3://logs", None).is_err());
        assert!(b.check_allowed("s3://logs", Some(Mode::Active)).is_ok());
    }

    #[test]
    fn ftp_needs_the_active_flag() {
        let t = parse(Some("ftp://files.example/pub"), &Options::default()).unwrap();
        assert!(matches!(t, Target::Ftp(_)));
        assert!(t.check_allowed("ftp://files.example/pub", None).is_err());
    }

    #[test]
    fn git_targets_are_active_only_when_cloned() {
        let o = Options::default();
        let r = parse(Some("git+https://example.test/o/r"), &o).unwrap();
        assert_eq!(r.default_mode(), Mode::Active);
        assert!(r.check_allowed("x", None).is_ok());
        let l = parse(Some("git+file:///nonexistent/repo"), &o).unwrap();
        assert_eq!(l.default_mode(), Mode::Passive);
        assert!(l.check_allowed("x", None).is_err());
    }

    #[test]
    fn packages_parse_and_need_no_active_flag() {
        let t = parse(Some("npm://left-pad@1.3.0"), &Options::default()).unwrap();
        assert!(matches!(&t, Target::Package(p) if p.name == "left-pad"));
        assert_eq!(t.default_mode(), Mode::Active);
        assert!(t.check_allowed("x", None).is_ok());
        assert!(t.check_allowed("x", Some(Mode::Passive)).is_err());
        assert!(parse(Some("pypi://bad name"), &Options::default()).is_err());
    }

    #[test]
    fn saved_images_parse_and_stay_local() {
        let o = Options::default();
        let t = parse(Some("oci://./build/image"), &o).unwrap();
        assert_eq!(
            t,
            Target::SavedImage {
                source: ImageSource::File(PathBuf::from("./build/image")),
                platform: None,
            }
        );
        assert_eq!(t.default_mode(), Mode::Passive);
        assert!(
            t.check_allowed("x", Some(Mode::Passive)).is_err(),
            "missing path"
        );
        let d = parse(Some("docker-daemon://alpine:3.20"), &o).unwrap();
        assert_eq!(
            d,
            Target::SavedImage {
                source: ImageSource::Store(Engine::Docker, "alpine:3.20".into()),
                platform: None,
            }
        );
        assert!(d.check_allowed("x", Some(Mode::Passive)).is_ok());
        assert_eq!(
            parse(Some("podman://localhost/app:1"), &o).unwrap(),
            Target::SavedImage {
                source: ImageSource::Store(Engine::Podman, "localhost/app:1".into()),
                platform: None,
            }
        );
        assert!(parse(Some("containerd://"), &o).is_err());
        let ctr = |name: &str| {
            let c = Engine::Containerd.export(name, Path::new("o.tar"));
            c.get_args()
                .map(|a| a.to_string_lossy().into_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            ctr("nginx:1"),
            ["-n", "k8s.io", "images", "export", "o.tar", "nginx:1"]
        );
        assert_eq!(
            ctr("default/docker.io/library/app:1"),
            [
                "-n",
                "default",
                "images",
                "export",
                "o.tar",
                "docker.io/library/app:1"
            ]
        );
        assert_eq!(safe_name("ghcr.io/o/a:1"), "ghcr.io_o_a_1");
    }

    #[test]
    fn modes_follow_the_target_shape() {
        assert_eq!(Target::Processes.default_mode(), Mode::Passive);
        assert_eq!(Target::Path(".".into()).default_mode(), Mode::Passive);
        assert_eq!(Target::Tcp(vec![]).default_mode(), Mode::Active);
        assert_eq!(Mode::Active.to_string(), "active");
        assert_eq!(Target::Processes.unit(), "processes");
    }
    #[test]
    fn only_a_local_walk_honors_a_plan() {
        assert!(Target::Path(".".into()).honors_plan());
        // Everything else enumerates a set it already fetched, so a budget or
        // a ranking has nothing to act on; callers must report that.
        assert!(!Target::Processes.honors_plan());
        assert!(!Target::Tcp(vec!["h:22".into()]).honors_plan());
        assert!(!Target::Web {
            url: "http://e.test".into(),
            max_pages: 1,
            max_depth: 1,
            render: Render::Static,
        }
        .honors_plan());
    }

    #[test]
    fn image_specs_are_image_targets() {
        let o = Options::default();
        assert_eq!(
            parse(Some("image://nginx"), &o).unwrap(),
            Target::Image {
                reference: "nginx".into(),
                platform: None
            }
        );
        let o = Options {
            platform: Some("linux/arm64".into()),
            ..Options::default()
        };
        assert_eq!(
            parse(Some("image://ghcr.io/o/a:1"), &o).unwrap(),
            Target::Image {
                reference: "ghcr.io/o/a:1".into(),
                platform: Some("linux/arm64".into())
            }
        );
        let t = parse(Some("image://x"), &Options::default()).unwrap();
        assert_eq!(t.default_mode(), Mode::Active);
        assert!(!t.honors_plan());
        assert!(!t.needs_active_flag());
        assert!(Target::Web {
            url: "https://a".into(),
            max_pages: 1,
            max_depth: 1,
            render: Render::Static
        }
        .needs_active_flag());
    }
}
