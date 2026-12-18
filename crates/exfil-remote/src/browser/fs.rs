//! A rendered crawl: exfil drives headless Chrome over the DevTools protocol.
//!
//! [`BrowserFs`] crawls a site the way a browser sees it. Each navigated page
//! is stored as its rendered HTML, after JavaScript has run. While a page
//! loads, every script, XHR/fetch response, stylesheet and sub-frame document
//! it pulls in is captured too, from any host: bundles are often served from
//! a first-party CDN. Source maps those scripts reference are fetched over
//! plain HTTP. Navigation stays on the seed's host, bounded by the `web`
//! plugin's page and depth caps.
//!
//! Online: only crawl sites you are authorized to.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;
use std::sync::OnceLock;
use std::time::Duration;

use anyhow::{Context, Result};
use async_trait::async_trait;
use chromiumoxide::browser::{Browser, BrowserConfig};
use chromiumoxide::cdp::browser_protocol::network::{
    EnableParams, EventLoadingFailed, EventLoadingFinished, EventRequestWillBeSent,
    EventResponseReceived, GetResponseBodyParams, RequestId, ResourceType,
};
use chromiumoxide::Page;
use exfil_engine::RemoteFs;
use futures::StreamExt;
use regex::Regex;
use tokio::time::Instant;

use crate::web::{extract_links, host_of, resolve};

/// Bounds on what one rendered crawl keeps and how long it waits.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Largest single response (or source map) kept, in bytes.
    pub per_response: u64,
    /// Most bytes of captured responses kept across the whole crawl.
    pub total: u64,
    /// Longest a page may take, from navigation to network idle.
    pub page_timeout: Duration,
    /// How long the network must be quiet before a page counts as loaded.
    pub idle: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            per_response: 8 << 20,
            total: 256 << 20,
            page_timeout: Duration::from_secs(30),
            idle: Duration::from_millis(500),
        }
    }
}

/// Chrome's command line, beyond the defaults chromiumoxide adds.
///
/// `--no-sandbox` as root: Chrome refuses to start sandboxed as root, which
/// is how most CI containers run. Elsewhere the sandbox stays on, unless it
/// cannot start at all (see [`BrowserFs::crawl`]).
pub fn launch_args(no_sandbox: bool) -> Vec<String> {
    let mut args: Vec<String> = [
        "--headless",
        "--disable-gpu",
        "--no-first-run",
        "--disable-dev-shm-usage",
    ]
    .map(String::from)
    .to_vec();
    if no_sandbox {
        args.push("--no-sandbox".into());
    }
    args
}

#[cfg(unix)]
fn is_root() -> bool {
    rustix::process::geteuid().is_root()
}

#[cfg(not(unix))]
fn is_root() -> bool {
    false
}

/// What a crawl kept, in capture order, and what it counted.
#[derive(Default)]
struct Capture {
    order: Vec<String>,
    bodies: HashMap<String, Vec<u8>>,
    total: u64,
    skipped: usize,
    pages: usize,
    scripts: usize,
    api: usize,
    maps: usize,
}

impl Capture {
    /// Keep a captured response, unless its URL is already kept or it breaks
    /// a limit (then it is counted as skipped). Returns whether it was kept.
    fn response(&mut self, url: &str, body: Vec<u8>, limits: &Limits) -> bool {
        if self.bodies.contains_key(url) {
            return false;
        }
        let len = body.len() as u64;
        if len > limits.per_response || self.total + len > limits.total {
            self.skipped += 1;
            return false;
        }
        self.total += len;
        self.order.push(url.to_string());
        self.bodies.insert(url.to_string(), body);
        true
    }

    /// Keep a navigated page's rendered HTML. It replaces a capture of the
    /// same URL, so rendered output is never shadowed by raw bytes.
    fn page(&mut self, url: &str, html: String) {
        if self
            .bodies
            .insert(url.to_string(), html.into_bytes())
            .is_none()
        {
            self.order.push(url.to_string());
        }
        self.pages += 1;
    }

    /// Keep a navigated URL that was not HTML (a `.env`, JSON, a download)
    /// as its raw bytes, under the response limits.
    fn raw_page(&mut self, url: &str, body: Vec<u8>, limits: &Limits) {
        if self.response(url, body, limits) {
            self.pages += 1;
        }
    }
}

/// What a navigation produced.
enum Loaded {
    /// An HTML page, as rendered.
    Html(String),
    /// Anything else, as served.
    Raw(Vec<u8>),
}

/// A site crawled through headless Chrome.
pub struct BrowserFs {
    host: String,
    version: String,
    cap: Capture,
    notes: Vec<String>,
}

impl BrowserFs {
    /// Crawl `seed` breadth-first through the Chrome at `chrome`, rendering
    /// up to `max_pages` same-host pages at most `max_depth` links deep.
    pub async fn crawl(
        chrome: &Path,
        version: &str,
        seed: &str,
        max_pages: usize,
        max_depth: usize,
        limits: Limits,
    ) -> Result<BrowserFs> {
        let origin = host_of(seed).context("seed URL has no host")?;
        // The login goes to the seed's own origin only.
        let creds = crate::web::site_base(seed);
        // Built before Chrome starts: past that point an early return would
        // skip ending Chrome and removing its profile.
        let client = crate::web::client(limits.page_timeout, creds.clone())?;
        // Counted from here, not from the first page: a Ctrl-C while Chrome
        // is still starting must wait for it, and its profile, to go too.
        let running = super::Running::start();
        let profile = tempfile::Builder::new()
            .prefix("exfil-chrome-")
            .tempdir()
            .context("create a temporary Chrome profile")?;
        let mut notes = Vec::new();
        let launched = tokio::select! {
            // A Ctrl-C while Chrome is starting drops the launch, which kills
            // the half-started Chrome, so the profile can go with it.
            biased;
            _ = super::interrupted() => None,
            launched = start(chrome, profile.path(), &limits, &mut notes) => Some(launched),
        };
        let (mut browser, mut handler) = match launched {
            Some(Ok(launched)) => launched,
            Some(Err(e)) => {
                remove_profile(profile).await;
                return Err(e);
            }
            None => {
                remove_profile(profile).await;
                return Err(anyhow::anyhow!("interrupted"));
            }
        };
        let events = tokio::spawn(async move { while handler.next().await.is_some() {} });
        // Login cookies are set for the seed's site, so Chrome itself keeps
        // them there. Extra headers would go to every host a page loads
        // from, so they're left to the plain crawl.
        if let Some(login) = crate::web::login() {
            if let Some(base) = crate::web::site_base(seed) {
                // No `?` here: Chrome is running, and only the end of this
                // function shuts it down and removes its profile.
                let jar: Vec<_> = login
                    .cookies
                    .iter()
                    .filter_map(|(name, value)| {
                        chromiumoxide::cdp::browser_protocol::network::CookieParam::builder()
                            .name(name)
                            .value(value)
                            .url(&base)
                            .build()
                            .ok()
                    })
                    .collect();
                if !jar.is_empty() {
                    if let Err(e) = browser.set_cookies(jar).await {
                        notes.push(format!("login cookies not set: {e}"));
                    }
                }
            }
            if !login.headers.is_empty() {
                notes.push(
                    "[plugins.web] headers are sent by the plain crawl only (--static); \
                     headless Chrome gets the cookies"
                        .to_string(),
                );
            }
        }

        let mut crawl = Crawl {
            origin,
            creds,
            limits,
            client,
            cap: Capture::default(),
            maps: Vec::new(),
            notes,
        };
        let (result, interrupted) = tokio::select! {
            // Ctrl-C (also one that came while Chrome was starting): stop
            // here, but still end Chrome below, so it and its profile are
            // not left behind.
            biased;
            _ = super::interrupted() => (Err(anyhow::anyhow!("interrupted")), true),
            result = crawl.pages(&browser, seed, max_pages.max(1), max_depth) => (result, false),
        };
        if interrupted {
            // The user is waiting: no polite close, just end it.
            kill(&mut browser).await;
        } else {
            shut_down(&mut browser).await;
        }
        events.abort();
        remove_profile(profile).await; // only once Chrome is gone
        drop(running);
        result?;

        fetch_maps(&crawl.client, &crawl.maps, &limits, &mut crawl.cap).await;
        Ok(BrowserFs {
            host: crawl.origin,
            version: version.to_string(),
            cap: crawl.cap,
            notes: crawl.notes,
        })
    }

    /// The summary line for this crawl.
    pub fn note(&self) -> String {
        let c = &self.cap;
        format!(
            "rendered {} page(s) with headless Chrome {}: {} scripts, {} API responses, {} source maps captured",
            c.pages, self.version, c.scripts, c.api, c.maps
        )
    }

    /// Lines about how the crawl went beyond the summary, e.g. a seed that
    /// redirected to another host.
    pub fn notes(&self) -> Vec<String> {
        self.notes.clone()
    }

    /// How many responses were left out for breaking a size limit.
    pub fn skipped_oversize(&self) -> usize {
        self.cap.skipped
    }
}

#[async_trait]
impl RemoteFs for BrowserFs {
    fn host(&self) -> &str {
        &self.host
    }

    async fn list(&self, _root: &str) -> Result<Vec<String>> {
        Ok(self.cap.order.clone())
    }

    async fn read(&self, path: &str) -> Result<Vec<u8>> {
        self.cap
            .bodies
            .get(path)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("not captured: {path}"))
    }
}

/// Start Chrome, falling back to no sandbox where it can't make one.
async fn start(
    chrome: &Path,
    profile: &Path,
    limits: &Limits,
    notes: &mut Vec<String>,
) -> Result<(Browser, chromiumoxide::Handler)> {
    match launch(chrome, profile, limits, is_root()).await {
        Ok(launched) => Ok(launched),
        // Containers without user namespaces (Docker's default seccomp
        // profile, restricted hosts) leave Chrome no sandbox to start as
        // a normal user. Try once without one, and say so; if that fails
        // too, the first error is the one worth reading.
        Err(first) if !is_root() => match launch(chrome, profile, limits, true).await {
            Ok(launched) => {
                notes.push(
                    "headless Chrome could not start its sandbox here; rendering without its sandbox (--no-sandbox)"
                        .to_string(),
                );
                Ok(launched)
            }
            Err(_) => Err(first),
        },
        Err(first) => Err(first),
    }
}

/// Start Chrome and its event handler.
async fn launch(
    chrome: &Path,
    profile: &Path,
    limits: &Limits,
    no_sandbox: bool,
) -> Result<(Browser, chromiumoxide::Handler)> {
    let args: Vec<String> = launch_args(no_sandbox)
        .into_iter()
        .map(|a| a.trim_start_matches("--").to_string())
        .collect();
    // Chrome's own temp files (`com.google.Chrome.*`) go inside the profile
    // too, so they are removed with it even when Chrome is killed.
    let tmp = profile.join("tmp");
    std::fs::create_dir_all(&tmp).context("create Chrome's temp directory")?;
    let tmp = tmp.display().to_string();
    let config = BrowserConfig::builder()
        .chrome_executable(chrome)
        .with_head() // `--headless` comes from launch_args
        .user_data_dir(profile)
        .envs([("TMPDIR", &tmp), ("TMP", &tmp), ("TEMP", &tmp)])
        .args(args)
        .launch_timeout(Duration::from_secs(30))
        .request_timeout(limits.page_timeout)
        .build()
        .map_err(|e| anyhow::anyhow!(e))?;
    Browser::launch(config)
        .await
        .with_context(|| format!("launch {}", chrome.display()))
}

/// Close Chrome, killing it if it does not exit in time: a hung browser
/// must not hang the scan.
async fn shut_down(browser: &mut Browser) {
    let _ = tokio::time::timeout(Duration::from_secs(5), browser.close()).await;
    if tokio::time::timeout(Duration::from_secs(5), browser.wait())
        .await
        .is_err()
    {
        kill(browser).await;
    }
}

async fn kill(browser: &mut Browser) {
    let _ = browser.kill().await;
    let _ = tokio::time::timeout(Duration::from_secs(5), browser.wait()).await;
}

/// Delete Chrome's profile. Its helper processes (crash handler, zygote)
/// can outlive the main process by a moment and keep writing into it, so
/// they're ended first, and the profile only counts as gone once it stays
/// gone for a moment. Gives up after about 10 s, which a loaded machine can
/// need, and still inside the CLI's 15 s wait on Ctrl-C.
async fn remove_profile(profile: tempfile::TempDir) {
    let dir = profile.keep();
    for _ in 0..40 {
        end_helpers(&dir);
        match std::fs::remove_dir_all(&dir) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {}
            _ => {
                tokio::time::sleep(Duration::from_millis(250)).await;
                if !dir.exists() {
                    return;
                }
                continue;
            }
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// Kill whatever still runs with `profile` on its command line: Chrome's
/// helpers, which a kill of the main process leaves behind. Linux only,
/// since it reads `/proc`.
#[cfg(target_os = "linux")]
fn end_helpers(profile: &Path) {
    let Some(needle) = profile.to_str() else {
        return;
    };
    let Ok(procs) = std::fs::read_dir("/proc") else {
        return;
    };
    let me = std::process::id();
    for entry in procs.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<i32>().ok())
            .filter(|p| *p as u32 != me)
        else {
            continue;
        };
        let Ok(cmdline) = std::fs::read(entry.path().join("cmdline")) else {
            continue;
        };
        if String::from_utf8_lossy(&cmdline).contains(needle) {
            if let Some(pid) = rustix::process::Pid::from_raw(pid) {
                let _ = rustix::process::kill_process(pid, rustix::process::Signal::KILL);
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn end_helpers(_profile: &Path) {}

/// One crawl's state.
struct Crawl {
    /// The host navigation stays on.
    origin: String,
    /// The seed's own origin, the only one the login goes to.
    creds: Option<String>,
    limits: Limits,
    /// For what Chrome will not hand over: source maps, non-HTML pages.
    client: reqwest::Client,
    cap: Capture,
    maps: Vec<String>,
    notes: Vec<String>,
}

impl Crawl {
    /// The breadth-first loop over same-host pages.
    async fn pages(
        &mut self,
        browser: &Browser,
        seed: &str,
        max_pages: usize,
        max_depth: usize,
    ) -> Result<()> {
        let mut seen: HashSet<String> = HashSet::from([seed.to_string()]);
        let mut queue: VecDeque<(String, usize)> = VecDeque::from([(seed.to_string(), 0)]);
        let mut visited = 0;
        while let Some((url, depth)) = queue.pop_front() {
            if visited >= max_pages {
                break;
            }
            // A link to something a page already loaded (a script, an API
            // response) was captured as it is; rendering it would replace it.
            if self.cap.bodies.contains_key(&url) {
                continue;
            }
            visited += 1;
            crate::web::pace().await;
            let page = browser
                .new_page("about:blank")
                .await
                .context("open a tab")?;
            let loaded = self.render(&page, &url).await;
            let _ = page.close().await;
            // A page that fails is unreadable; the crawl goes on.
            let Ok((final_url, loaded)) = loaded else {
                continue;
            };
            seen.insert(final_url.clone());
            let Some(final_host) = host_of(&final_url) else {
                continue;
            };
            // `http://site` -> `https://www.site` is how many sites start:
            // follow the seed to where it lands, and say so.
            if visited == 1 && depth == 0 && final_host != self.origin {
                self.notes.push(format!(
                    "{seed} redirected to {final_host}; crawling {final_host}"
                ));
                self.origin = final_host.clone();
            }
            // The seed settles the site; its sitemaps join the queue one
            // link deep.
            if visited == 1 && max_depth > 0 && final_host == self.origin {
                if let Some(base) = crate::web::site_base(&final_url) {
                    let listed = crate::web::sitemap_pages(
                        &self.client,
                        &base,
                        &self.origin,
                        self.creds.as_deref(),
                        max_pages,
                    )
                    .await;
                    for page in listed {
                        if seen.insert(page.clone()) {
                            queue.push_back((page, 1));
                        }
                    }
                }
            }
            match loaded {
                Loaded::Raw(body) => self.cap.raw_page(&final_url, body, &self.limits),
                Loaded::Html(html) => {
                    if final_host == self.origin && depth < max_depth {
                        for link in extract_links(&final_url, &html) {
                            if host_of(&link).as_deref() == Some(self.origin.as_str())
                                && seen.insert(link.clone())
                            {
                                queue.push_back((link, depth + 1));
                            }
                        }
                    }
                    self.cap.page(&final_url, html);
                }
            }
        }
        Ok(())
    }
}

/// What a response was, from its `responseReceived` event.
struct Seen {
    url: String,
    kind: ResourceType,
    source_map: Option<String>,
}

impl Crawl {
    /// Load one page, capturing what it loads until the network is idle or the
    /// page's time is up. Returns the final URL and what it held.
    ///
    /// A page whose load event never comes (a request that hangs, as analytics
    /// do behind an egress filter) is still read when its time is up: the DOM
    /// is there. A URL that is not HTML is kept as served.
    async fn render(&mut self, page: &Page, url: &str) -> Result<(String, Loaded)> {
        let limits = self.limits;
        let (cap, maps) = (&mut self.cap, &mut self.maps);
        page.execute(EnableParams::default()).await?;
        let main_frame = page.mainframe().await?;
        let mut started = page.event_listener::<EventRequestWillBeSent>().await?;
        let mut received = page.event_listener::<EventResponseReceived>().await?;
        let mut finished = page.event_listener::<EventLoadingFinished>().await?;
        let mut failed = page.event_listener::<EventLoadingFailed>().await?;

        let mut deadline = Instant::now() + limits.page_timeout;
        let navigation = match tokio::time::timeout(limits.page_timeout, page.goto(url)).await {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(e)) => Err(anyhow::Error::from(e)),
            Err(_) => Err(anyhow::anyhow!("timed out loading {url}")),
        };
        if navigation.is_err() {
            // Read what already arrived, briefly, then decide.
            deadline = Instant::now() + limits.idle;
        }
        // The navigated document: its URL and type, once its response arrives.
        let mut main_doc: Option<(String, String)> = None;

        let mut inflight: HashSet<RequestId> = HashSet::new();
        let mut responses: HashMap<RequestId, Seen> = HashMap::new();
        // Requests whose `loadingFinished` was read before their
        // `responseReceived`: the four streams are read in whatever order.
        let mut done_early: HashSet<RequestId> = HashSet::new();
        let mut quiet_since = Instant::now();
        loop {
            let now = Instant::now();
            if now >= deadline || (inflight.is_empty() && now >= quiet_since + limits.idle) {
                break;
            }
            let wake = if inflight.is_empty() {
                (quiet_since + limits.idle).min(deadline)
            } else {
                deadline
            };
            tokio::select! {
                biased;
                Some(ev) = started.next() => {
                    inflight.insert(ev.request_id.clone());
                    quiet_since = Instant::now();
                }
                Some(ev) = received.next() => {
                    let kind = ev.r#type.clone();
                    let subframe = ev.frame_id.as_ref() != main_frame.as_ref();
                    if kind == ResourceType::Document && !subframe {
                        main_doc = Some((ev.response.url.clone(), ev.response.mime_type.clone()));
                    }
                    let keep = match kind {
                        ResourceType::Script
                        | ResourceType::Xhr
                        | ResourceType::Fetch
                        | ResourceType::Stylesheet => true,
                        ResourceType::Document => subframe,
                        _ => false,
                    };
                    if keep {
                        let headers = ev.response.headers.inner();
                        if declared_len(headers).is_some_and(|n| n > limits.per_response) {
                            cap.skipped += 1;
                        } else {
                            let seen = Seen {
                                url: ev.response.url.clone(),
                                kind,
                                source_map: header(headers, "sourcemap")
                                    .or_else(|| header(headers, "x-sourcemap")),
                            };
                            if done_early.remove(&ev.request_id) {
                                keep_body(page, &ev.request_id, seen, &limits, cap, maps).await;
                            } else {
                                responses.insert(ev.request_id.clone(), seen);
                            }
                        }
                    }
                    quiet_since = Instant::now();
                }
                Some(ev) = finished.next() => {
                    inflight.remove(&ev.request_id);
                    quiet_since = Instant::now();
                    // A response with no Content-Length is judged by what came.
                    if ev.encoded_data_length > limits.per_response as f64 {
                        if responses.remove(&ev.request_id).is_some() {
                            cap.skipped += 1;
                        }
                    } else if let Some(seen) = responses.remove(&ev.request_id) {
                        keep_body(page, &ev.request_id, seen, &limits, cap, maps).await;
                    } else {
                        done_early.insert(ev.request_id.clone());
                    }
                }
                Some(ev) = failed.next() => {
                    inflight.remove(&ev.request_id);
                    responses.remove(&ev.request_id);
                    quiet_since = Instant::now();
                }
                _ = tokio::time::sleep_until(wake) => {}
            }
        }

        if let Some((doc_url, _)) = main_doc.clone().filter(|(_, mime)| !is_html(mime)) {
            // Chrome shows text wrapped in HTML and does not keep downloads:
            // fetch the bytes as served.
            return match fetch_capped(&self.client, &doc_url, limits.per_response).await? {
                Some(body) => Ok((doc_url, Loaded::Raw(body))),
                None => {
                    self.cap.skipped += 1;
                    anyhow::bail!("{doc_url} is over the size limit")
                }
            };
        }
        if navigation.is_err() && main_doc.is_none() {
            navigation?;
        }
        let html = page.content().await?;
        let final_url = page.url().await?.unwrap_or_else(|| url.to_string());
        Ok((final_url, Loaded::Html(html)))
    }
}

/// Whether a document's type is one Chrome renders as a page.
fn is_html(mime: &str) -> bool {
    let mime = mime.to_ascii_lowercase();
    mime.is_empty() || mime == "text/html" || mime == "application/xhtml+xml"
}

/// Fetch a finished response's body and keep it, noting any source map.
async fn keep_body(
    page: &Page,
    id: &RequestId,
    seen: Seen,
    limits: &Limits,
    cap: &mut Capture,
    maps: &mut Vec<String>,
) {
    let Ok(resp) = page.execute(GetResponseBodyParams::new(id.clone())).await else {
        // Chrome drops bodies past its buffer; count it rather than lose it.
        cap.skipped += 1;
        return;
    };
    let body = if resp.result.base64_encoded {
        use base64::Engine;
        match base64::engine::general_purpose::STANDARD.decode(&resp.result.body) {
            Ok(b) => b,
            Err(_) => return,
        }
    } else {
        resp.result.body.clone().into_bytes()
    };
    let map = match seen.kind {
        ResourceType::Script => seen
            .source_map
            .clone()
            .or_else(|| source_mapping_url(&body))
            .and_then(|m| resolve(&seen.url, &m)),
        _ => None,
    };
    if !cap.response(&seen.url, body, limits) {
        return;
    }
    match seen.kind {
        ResourceType::Script => cap.scripts += 1,
        ResourceType::Xhr | ResourceType::Fetch => cap.api += 1,
        _ => {}
    }
    if let Some(map) = map {
        if !maps.contains(&map) {
            maps.push(map);
        }
    }
}

/// A response header's value, by case-insensitive name.
fn header(headers: &serde_json::Value, name: &str) -> Option<String> {
    headers
        .as_object()?
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .and_then(|(_, v)| v.as_str())
        .map(str::to_string)
}

/// The `Content-Length` a response declared, if any.
fn declared_len(headers: &serde_json::Value) -> Option<u64> {
    header(headers, "content-length")?.trim().parse().ok()
}

/// The URL in a script's `//# sourceMappingURL=` comment. Inline `data:`
/// maps are skipped: they are already in the script's own bytes.
fn source_mapping_url(script: &[u8]) -> Option<String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"//[#@]\s*sourceMappingURL=(\S+)").unwrap());
    let tail = &script[script.len().saturating_sub(4096)..];
    let text = String::from_utf8_lossy(tail);
    let url = re.captures_iter(&text).last()?[1].to_string();
    (!url.starts_with("data:")).then_some(url)
}

/// Fetch the source maps captured scripts referenced, under the same limits.
async fn fetch_maps(client: &reqwest::Client, maps: &[String], limits: &Limits, cap: &mut Capture) {
    for url in maps {
        match fetch_capped(client, url, limits.per_response).await {
            Ok(Some(body)) => {
                if cap.response(url, body, limits) {
                    cap.maps += 1;
                }
            }
            Ok(None) => cap.skipped += 1,
            Err(_) => {} // an unreachable map is just not scanned
        }
    }
}

/// GET `url`, reading at most `limit` bytes. `Ok(None)` when it is larger.
async fn fetch_capped(client: &reqwest::Client, url: &str, limit: u64) -> Result<Option<Vec<u8>>> {
    let mut resp = client.get(url).send().await?.error_for_status()?;
    if resp.content_length().is_some_and(|n| n > limit) {
        return Ok(None);
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        body.extend_from_slice(&chunk);
        if body.len() as u64 > limit {
            return Ok(None);
        }
    }
    Ok(Some(body))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::browser::install;
    use exfil_engine::RemoteFs;
    use std::path::PathBuf;
    use std::time::{Duration, Instant};

    #[test]
    fn launch_args_add_no_sandbox_only_for_root() {
        let root = launch_args(true);
        let user = launch_args(false);
        assert!(root.iter().any(|a| a == "--no-sandbox"), "{root:?}");
        assert!(!user.iter().any(|a| a == "--no-sandbox"), "{user:?}");
        assert!(root.iter().any(|a| a == "--headless"), "{root:?}");
        assert!(user.iter().any(|a| a == "--headless"), "{user:?}");
    }

    /// The Chrome these tests drive: `EXFIL_CHROME`, else one on PATH.
    fn chrome() -> Option<PathBuf> {
        let found = std::env::var_os("EXFIL_CHROME")
            .map(PathBuf::from)
            .or_else(install::find_on_path);
        if found.is_none() {
            println!("skipped: no Chrome (set EXFIL_CHROME or install one on PATH)");
        }
        found
    }

    const ROOT: &str = r#"<html><body>
<a href="/b">b</a> <a href="http://other.invalid/x">x</a>
<script>document.body.insertAdjacentHTML('beforeend', '<p>' + 'rendered-' + 'root' + '</p>');</script>
<script src="/app.js"></script>
<script>fetch('/api/config').then(r => r.text());</script>
</body></html>"#;

    const APP_JS: &str = "var key = 'AKIA0123456789ABCDEF';\n//# sourceMappingURL=app.js.map\n";

    const B: &str = r#"<html><body><div id="t"></div>
<script>document.getElementById('t').textContent = 'b-' + 'text';</script></body></html>"#;

    const POLL: &str = r#"<html><body>polling
<script>setInterval(() => fetch('/poll'), 100);</script></body></html>"#;

    /// Serve the test site on every loopback address, so `127.0.0.2` is a
    /// different host with the same pages. Returns the port.
    fn serve() -> u16 {
        let server = tiny_http::Server::http("0.0.0.0:0").unwrap();
        let port = server.server_addr().to_ip().unwrap().port();
        std::thread::spawn(move || {
            for req in server.incoming_requests() {
                std::thread::spawn(move || respond(req, port));
            }
        });
        port
    }

    const HANG: &str = r#"<html><body><a href="/b">b</a>
<img src="/never"><script src="/app.js"></script></body></html>"#;

    const FILES: &str =
        r#"<html><body><a href="/x.env">env</a> <a href="/x.bin">bin</a></body></html>"#;

    const BIG: &str = r#"<html><body>big
<script>fetch('/big').then(r => r.text());</script></body></html>"#;

    const HOP: &str = r#"<html><body><a href="/redirect">away</a></body></html>"#;

    fn respond(req: tiny_http::Request, port: u16) {
        match req.url() {
            // A request that never answers keeps the load event from firing.
            "/never" => {
                std::thread::sleep(Duration::from_secs(60));
                return;
            }
            // 40 MiB, chunked: no Content-Length to judge it by.
            "/big" => {
                let body = vec![b'a'; 40 << 20];
                let resp = tiny_http::Response::new(
                    tiny_http::StatusCode(200),
                    vec![tiny_http::Header::from_bytes("Content-Type", "text/plain").unwrap()],
                    std::io::Cursor::new(body),
                    None,
                    None,
                );
                let _ = req.respond(resp);
                return;
            }
            "/x.bin" => {
                let resp =
                    tiny_http::Response::from_data(b"\x00\x01 AKIA0123456789ABCDEF".to_vec())
                        .with_header(
                            tiny_http::Header::from_bytes(
                                "Content-Type",
                                "application/octet-stream",
                            )
                            .unwrap(),
                        );
                let _ = req.respond(resp);
                return;
            }
            _ => {}
        }
        {
            {
                let (status, ctype, body, location) = match req.url() {
                    "/" => (200, "text/html", ROOT.to_string(), None),
                    "/b" => (200, "text/html", B.to_string(), None),
                    "/poll-page" => (200, "text/html", POLL.to_string(), None),
                    "/hang" => (200, "text/html", HANG.to_string(), None),
                    "/files" => (200, "text/html", FILES.to_string(), None),
                    "/big-page" => (200, "text/html", BIG.to_string(), None),
                    "/hop" => (200, "text/html", HOP.to_string(), None),
                    "/x.env" => (200, "text/plain", ENV.to_string(), None),
                    "/app.js" => (200, "application/javascript", APP_JS.to_string(), None),
                    "/app.js.map" => (
                        200,
                        "application/json",
                        r#"{"version":3,"sources":["src/app.ts"],"mappings":""}"#.to_string(),
                        None,
                    ),
                    "/api/config" => (
                        200,
                        "application/json",
                        r#"{"apiKey":"demo-config"}"#.to_string(),
                        None,
                    ),
                    "/poll" => (200, "text/plain", "ok".to_string(), None),
                    "/redirect" => (
                        302,
                        "text/plain",
                        String::new(),
                        Some(format!("http://127.0.0.2:{port}/")),
                    ),
                    _ => (404, "text/plain", "missing".to_string(), None),
                };
                let mut resp = tiny_http::Response::from_string(body)
                    .with_status_code(status)
                    .with_header(tiny_http::Header::from_bytes("Content-Type", ctype).unwrap());
                if let Some(loc) = location {
                    resp =
                        resp.with_header(tiny_http::Header::from_bytes("Location", loc).unwrap());
                }
                let _ = req.respond(resp);
            }
        }
    }

    const ENV: &str = "PASS=a&b<c>\n";

    async fn text(fs: &BrowserFs, url: &str) -> String {
        String::from_utf8_lossy(&fs.read(url).await.unwrap()).into_owned()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn renders_pages_and_captures_what_they_load() {
        let Some(chrome) = chrome() else { return };
        let port = serve();
        let base = format!("http://127.0.0.1:{port}");
        let fs = BrowserFs::crawl(
            &chrome,
            "test",
            &format!("{base}/"),
            10,
            2,
            Limits::default(),
        )
        .await
        .unwrap();
        let list = fs.list("/").await.unwrap();
        for path in ["/", "/b", "/app.js", "/app.js.map", "/api/config"] {
            let url = format!("{base}{path}");
            assert!(list.contains(&url), "{url} missing from {list:?}");
        }
        assert!(
            !list.iter().any(|u| u.contains("other.invalid")),
            "{list:?}"
        );
        assert_eq!(fs.host(), "127.0.0.1");
        assert!(text(&fs, &format!("{base}/b")).await.contains("b-text"));
        assert!(text(&fs, &format!("{base}/"))
            .await
            .contains("rendered-root"));
        assert!(text(&fs, &format!("{base}/app.js"))
            .await
            .contains("AKIA0123456789ABCDEF"));
        let note = fs.note();
        assert!(
            note.starts_with("rendered 2 page(s) with headless Chrome test: "),
            "{note}"
        );
        assert!(note.contains("1 source maps captured"), "{note}");
    }

    /// A Chrome that, like one in a container without user namespaces,
    /// cannot start its sandbox: it starts only with `--no-sandbox`.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_browser_without_a_usable_sandbox_runs_without_it_and_says_so() {
        use std::os::unix::fs::PermissionsExt;
        let Some(chrome) = chrome() else { return };
        if is_root() {
            println!("skipped: running as root, where the sandbox is always off");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let fake = dir.path().join("chrome");
        std::fs::write(
            &fake,
            format!(
                "#!/bin/sh\ncase \"$*\" in *--no-sandbox*) exec '{}' \"$@\";; esac\n\
                 echo 'FATAL: No usable sandbox!' >&2\nexit 1\n",
                chrome.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();

        let port = serve();
        let url = format!("http://127.0.0.1:{port}/b");
        let fs = BrowserFs::crawl(&fake, "test", &url, 1, 0, Limits::default())
            .await
            .unwrap();
        assert!(fs.list("/").await.unwrap().contains(&url));
        let notes = fs.notes().join("\n");
        assert!(notes.contains("without its sandbox"), "{notes}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn responses_over_the_limit_are_counted_not_stored() {
        let Some(chrome) = chrome() else { return };
        let port = serve();
        let base = format!("http://127.0.0.1:{port}");
        let limits = Limits {
            per_response: 16,
            ..Limits::default()
        };
        let fs = BrowserFs::crawl(&chrome, "test", &format!("{base}/"), 1, 0, limits)
            .await
            .unwrap();
        let list = fs.list("/").await.unwrap();
        assert!(!list.contains(&format!("{base}/app.js")), "{list:?}");
        assert!(fs.skipped_oversize() >= 1);
        // The rendered page itself is not a captured response.
        assert!(list.contains(&format!("{base}/")), "{list:?}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_redirect_off_host_is_not_followed() {
        let Some(chrome) = chrome() else { return };
        let port = serve();
        // `/hop` links to `/redirect`, which lands on 127.0.0.2: that page is
        // recorded, but nothing it links to is.
        let seed = format!("http://127.0.0.1:{port}/hop");
        let fs = BrowserFs::crawl(&chrome, "test", &seed, 10, 2, Limits::default())
            .await
            .unwrap();
        let list = fs.list("/").await.unwrap();
        let off = format!("http://127.0.0.2:{port}/b");
        assert!(!list.contains(&off), "followed a link off host: {list:?}");
        assert_eq!(fs.host(), "127.0.0.1");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_seed_that_redirects_to_another_host_crawls_that_host() {
        let Some(chrome) = chrome() else { return };
        let port = serve();
        let seed = format!("http://127.0.0.1:{port}/redirect");
        let fs = BrowserFs::crawl(&chrome, "test", &seed, 10, 2, Limits::default())
            .await
            .unwrap();
        let list = fs.list("/").await.unwrap();
        assert!(
            list.contains(&format!("http://127.0.0.2:{port}/b")),
            "{list:?}"
        );
        assert_eq!(fs.host(), "127.0.0.2");
        let notes = fs.notes().join("\n");
        assert!(notes.contains("redirected to 127.0.0.2"), "{notes}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_page_whose_load_never_finishes_is_still_recorded() {
        let Some(chrome) = chrome() else { return };
        let port = serve();
        let base = format!("http://127.0.0.1:{port}");
        let limits = Limits {
            page_timeout: Duration::from_secs(3),
            ..Limits::default()
        };
        let fs = BrowserFs::crawl(&chrome, "test", &format!("{base}/hang"), 10, 1, limits)
            .await
            .unwrap();
        let list = fs.list("/").await.unwrap();
        for path in ["/hang", "/b", "/app.js"] {
            let url = format!("{base}{path}");
            assert!(list.contains(&url), "{url} missing from {list:?}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn linked_files_that_are_not_html_are_kept_raw() {
        let Some(chrome) = chrome() else { return };
        let port = serve();
        let base = format!("http://127.0.0.1:{port}");
        let limits = Limits {
            page_timeout: Duration::from_secs(5),
            ..Limits::default()
        };
        let fs = BrowserFs::crawl(&chrome, "test", &format!("{base}/files"), 10, 1, limits)
            .await
            .unwrap();
        assert_eq!(
            fs.read(&format!("{base}/x.env")).await.unwrap(),
            ENV.as_bytes()
        );
        let bin = fs.read(&format!("{base}/x.bin")).await.unwrap();
        assert_eq!(bin, b"\x00\x01 AKIA0123456789ABCDEF");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_large_response_without_a_length_is_counted() {
        let Some(chrome) = chrome() else { return };
        let port = serve();
        let base = format!("http://127.0.0.1:{port}");
        let fs = BrowserFs::crawl(
            &chrome,
            "test",
            &format!("{base}/big-page"),
            1,
            0,
            Limits::default(),
        )
        .await
        .unwrap();
        let list = fs.list("/").await.unwrap();
        assert!(!list.contains(&format!("{base}/big")), "{list:?}");
        assert!(fs.skipped_oversize() >= 1, "{list:?}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_page_that_never_goes_idle_is_still_recorded() {
        let Some(chrome) = chrome() else { return };
        let port = serve();
        let url = format!("http://127.0.0.1:{port}/poll-page");
        let limits = Limits {
            page_timeout: Duration::from_secs(2),
            ..Limits::default()
        };
        // Without the page timeout this never returns. The bound is loose
        // so a busy machine doesn't fail it.
        let start = Instant::now();
        let fs = BrowserFs::crawl(&chrome, "test", &url, 1, 0, limits)
            .await
            .unwrap();
        assert!(
            start.elapsed() < Duration::from_secs(60),
            "{:?}",
            start.elapsed()
        );
        assert!(fs.list("/").await.unwrap().contains(&url));
    }
}
