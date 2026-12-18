//! Web crawling as a [`RemoteFs`] source.
//!
//! [`WebFs`] crawls a site breadth-first from a seed URL, following
//! same-origin links up to a page and depth cap, and caches each page body
//! for the normal pipeline to scan.
//!
//! The seed's `sitemap.xml` (and any `Sitemap:` in `robots.txt`) adds pages
//! links don't reach. `[plugins.web] delay-ms` spaces requests out.
//!
//! Best-effort: a fetch failure skips the page. Online; only crawl sites you
//! are authorized to. `robots.txt` is not honored as a rule list.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use async_trait::async_trait;
use exfil_engine::RemoteFs;
use regex::Regex;

/// The crawl's bounds, published as plugin settings (`exfil plugin get web`)
/// rather than `scan` flags, since they only apply to `http(s)://` targets.
pub const PLUGIN_SCHEMA: exfil_config::PluginSchema = exfil_config::PluginSchema {
    name: "web",
    fields: &[
        exfil_config::FieldSchema {
            key: "max-pages",
            description: "most pages to fetch when crawling a site",
            kind: exfil_config::FieldKind::Number {
                min: 1,
                max: 10_000,
            },
            default: "64",
        },
        exfil_config::FieldSchema {
            key: "max-depth",
            description: "how many links deep from the seed URL to follow",
            kind: exfil_config::FieldKind::Number { min: 1, max: 32 },
            default: "2",
        },
        exfil_config::FieldSchema {
            key: "render",
            description: "render pages in headless Chrome (false: plain HTTP, like --static)",
            kind: exfil_config::FieldKind::Bool,
            default: "true",
        },
        exfil_config::FieldSchema {
            key: "delay-ms",
            description: "least time between two requests of a crawl, in milliseconds",
            kind: exfil_config::FieldKind::Number {
                min: 0,
                max: 60_000,
            },
            default: "0",
        },
        exfil_config::FieldSchema {
            key: "sitemaps",
            description: "also crawl the pages the site's sitemap.xml lists",
            kind: exfil_config::FieldKind::Bool,
            default: "true",
        },
        exfil_config::FieldSchema {
            key: "browser",
            description: "Chrome/Chromium executable to render with (empty: download one)",
            kind: exfil_config::FieldKind::Text,
            default: "",
        },
    ],
};

/// The largest page body a crawl keeps. A page over it is skipped, not read
/// whole into memory.
const MAX_PAGE_BYTES: u64 = 8 << 20;
/// Bytes of pages one crawl keeps in all, the same as a rendered crawl.
const MAX_TOTAL_BYTES: usize = 256 << 20;

/// Default cap on pages fetched in one crawl.
const DEFAULT_MAX_PAGES: usize = 64;

/// Credentials for a logged-in crawl (`[plugins.web] cookies` and
/// `headers`). They go only to the site being crawled.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Login {
    /// `name=value` cookies.
    pub cookies: Vec<(String, String)>,
    /// Extra request headers, such as `Authorization`.
    pub headers: Vec<(String, String)>,
}

impl Login {
    /// Read `cookies` (`name=value`) and `headers` (`Name: value`).
    pub fn parse(cookies: &[String], headers: &[String]) -> Result<Login> {
        let mut login = Login::default();
        for c in cookies {
            let (name, value) = c.split_once('=').with_context(|| {
                "[plugins.web] cookies takes \"name=value\" entries".to_string()
            })?;
            login
                .cookies
                .push((name.trim().to_string(), value.trim().to_string()));
        }
        for h in headers {
            let (name, value) = h.split_once(':').with_context(|| {
                "[plugins.web] headers takes \"Name: value\" entries".to_string()
            })?;
            let name = name.trim();
            anyhow::ensure!(
                reqwest::header::HeaderName::from_bytes(name.as_bytes()).is_ok(),
                "[plugins.web] headers: {name:?} is not a header name"
            );
            login
                .headers
                .push((name.to_string(), value.trim().to_string()));
        }
        Ok(login)
    }

    /// Whether there's anything to send.
    pub fn is_empty(&self) -> bool {
        self.cookies.is_empty() && self.headers.is_empty()
    }
}

static LOGIN: std::sync::Mutex<Option<Login>> = std::sync::Mutex::new(None);

/// Set the credentials every crawl this process runs sends to its site.
pub fn set_login(login: Login) {
    *LOGIN.lock().unwrap_or_else(|e| e.into_inner()) = Some(login).filter(|l| !l.is_empty());
}

#[cfg(test)]
tokio::task_local! {
    /// A test's login, for that test's task only, so tests that crawl don't
    /// see each other's.
    pub(crate) static TEST_LOGIN: Option<Login>;
}

/// The credentials set with [`set_login`], if any.
pub(crate) fn login() -> Option<Login> {
    #[cfg(test)]
    if let Ok(login) = TEST_LOGIN.try_with(Clone::clone) {
        return login;
    }
    LOGIN.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// Least time between two crawl requests, in milliseconds.
static DELAY_MS: AtomicU64 = AtomicU64::new(0);
/// Whether crawls read the site's sitemaps.
static SITEMAPS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);

/// Set the least time between two crawl requests (`[plugins.web]
/// delay-ms`), for every crawl this process runs.
pub fn set_request_delay(delay: Duration) {
    DELAY_MS.store(delay.as_millis() as u64, Ordering::SeqCst);
}

/// Whether crawls also visit what the site's sitemaps list
/// (`[plugins.web] sitemaps`).
pub fn set_sitemaps(on: bool) {
    SITEMAPS.store(on, Ordering::SeqCst);
}

/// Wait until the delay since the last crawl request has passed.
pub(crate) async fn pace() {
    static LAST: std::sync::Mutex<Option<Instant>> = std::sync::Mutex::new(None);
    let delay = Duration::from_millis(DELAY_MS.load(Ordering::SeqCst));
    if delay.is_zero() {
        return;
    }
    let wait = {
        let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let next = last.map_or(now, |t| (t + delay).max(now));
        *last = Some(next);
        next - now
    };
    tokio::time::sleep(wait).await;
}

/// Most sitemap documents read per crawl (an index and what it points to).
const MAX_SITEMAPS: usize = 10;

/// Page URLs on `origin` that the site's sitemaps list: `/sitemap.xml` and
/// any `Sitemap:` lines in `/robots.txt`, following one level of sitemap
/// index.
pub(crate) async fn sitemap_pages(
    client: &reqwest::Client,
    base: &str,
    origin: &str,
    creds: Option<&str>,
    limit: usize,
) -> Vec<String> {
    if !SITEMAPS.load(Ordering::SeqCst) {
        return Vec::new();
    }
    let mut maps = vec![format!("{base}/sitemap.xml")];
    pace().await;
    if let Ok(Some((_, robots))) = fetch(client, &format!("{base}/robots.txt"), creds).await {
        for line in robots.lines() {
            let line = line.trim();
            if let Some((key, value)) = line.split_once(':') {
                if key.trim().eq_ignore_ascii_case("sitemap") {
                    let url = value.trim().to_string();
                    if host_of(&url).as_deref() == Some(origin) && !maps.contains(&url) {
                        maps.push(url);
                    }
                }
            }
        }
    }
    let mut pages = Vec::new();
    let mut listed = std::collections::HashSet::new();
    let mut read = 0;
    while let Some(map) = maps.pop() {
        if read >= MAX_SITEMAPS || pages.len() >= limit {
            break;
        }
        read += 1;
        pace().await;
        let Ok(Some((_, xml))) = fetch(client, &map, creds).await else {
            continue;
        };
        let index = xml.contains("<sitemapindex");
        for loc in sitemap_locs(&xml) {
            if host_of(&loc).as_deref() != Some(origin) {
                continue;
            }
            if index {
                maps.push(loc);
            } else if pages.len() < limit && listed.insert(loc.clone()) {
                pages.push(loc);
            }
        }
    }
    pages
}

/// The `<loc>` URLs in a sitemap or sitemap index.
fn sitemap_locs(xml: &str) -> Vec<String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"(?is)<loc>\s*(.*?)\s*</loc>").unwrap());
    re.captures_iter(xml)
        .map(|c| c[1].replace("&amp;", "&"))
        .filter(|u| u.starts_with("http://") || u.starts_with("https://"))
        .collect()
}

/// A crawled site: a map of URL -> page body, plus the origin host tag.
pub struct WebFs {
    host: String,
    pages: HashMap<String, Vec<u8>>,
}

impl WebFs {
    /// Crawl `seed` breadth-first (same host), following links up to `max_pages`
    /// pages and `max_depth` link hops, caching each page body.
    pub async fn crawl(seed: &str, max_pages: usize, max_depth: usize) -> Result<Self> {
        let mut origin = host_of(seed).context("seed URL has no host")?;
        // The login goes to the seed's own origin only, even when the seed
        // redirects elsewhere and the crawl follows it there.
        let mut creds = site_base(seed);
        let client = client(Duration::from_secs(10), creds.clone())?;
        let cap = if max_pages == 0 {
            DEFAULT_MAX_PAGES
        } else {
            max_pages
        };

        let mut pages = HashMap::new();
        let mut seen: HashSet<String> = HashSet::new();
        let mut queue: VecDeque<(String, usize)> = VecDeque::new();
        queue.push_back((seed.to_string(), 0));
        seen.insert(seed.to_string());

        let mut sitemaps_read = false;
        let mut total = 0usize;
        while let Some((url, depth)) = queue.pop_front() {
            if pages.len() >= cap {
                break;
            }
            pace().await;
            let Ok(Some((url, body))) = fetch(&client, &url, creds.as_deref()).await else {
                continue; // skip unreachable and oversized pages
            };
            // A seed that redirects (http -> https, apex -> www) names the site
            // by where it landed; any other page that lands off the site is
            // not the site's.
            let landed = host_of(&url);
            if depth == 0 && pages.is_empty() {
                if let Some(h) = landed.clone() {
                    origin = h;
                }
                // An http seed that moved to https keeps its login there.
                if is_upgrade(creds.as_deref(), site_base(&url).as_deref()) {
                    creds = site_base(&url);
                }
            } else if landed.as_deref() != Some(origin.as_str()) {
                continue;
            }
            if pages.contains_key(&url) {
                continue;
            }
            seen.insert(url.clone());
            // Enqueue same-origin links from this page (unless at max depth),
            // resolved against where it landed, not where it was asked for.
            if depth < max_depth {
                for link in extract_links(&url, &body) {
                    if host_of(&link).as_deref() == Some(origin.as_str())
                        && seen.insert(link.clone())
                    {
                        queue.push_back((link, depth + 1));
                    }
                }
            }
            // Once the site's address is settled, what its sitemaps list
            // joins the queue one link deep.
            if !sitemaps_read && max_depth > 0 {
                sitemaps_read = true;
                if let Some(base) = site_base(&url) {
                    let room = cap.saturating_sub(pages.len());
                    for page in sitemap_pages(&client, &base, &origin, creds.as_deref(), room).await
                    {
                        if seen.insert(page.clone()) {
                            queue.push_back((page, 1));
                        }
                    }
                }
            }
            // Kept in memory until the scan reads them, so the crawl stops
            // at a total, however many pages it may still visit.
            total += body.len();
            if total > MAX_TOTAL_BYTES {
                break;
            }
            pages.insert(url, body.into_bytes());
        }

        Ok(Self {
            host: origin,
            pages,
        })
    }
}

#[async_trait]
impl RemoteFs for WebFs {
    fn host(&self) -> &str {
        &self.host
    }

    async fn list(&self, _root: &str) -> Result<Vec<String>> {
        Ok(self.pages.keys().cloned().collect())
    }

    async fn read(&self, path: &str) -> Result<Vec<u8>> {
        self.pages
            .get(path)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("page not crawled: {path}"))
    }
}

/// GET `url`, following redirects: the URL it landed on and its body as
/// text. `Ok(None)` when the body is over [`MAX_PAGE_BYTES`].
///
/// The [`login`] credentials go only to `creds`, the seed's exact origin
/// (`scheme://host[:port]`), never to another host, scheme or port, and the
/// client from [`client`] won't follow a redirect that would carry them off.
pub(crate) async fn fetch(
    client: &reqwest::Client,
    url: &str,
    creds: Option<&str>,
) -> Result<Option<(String, String)>> {
    let mut req = client.get(url);
    if let (Some(login), Some(creds)) = (login(), creds) {
        if site_base(url).as_deref() == Some(creds) {
            for (name, value) in &login.headers {
                req = req.header(name.as_str(), value.as_str());
            }
            if !login.cookies.is_empty() {
                let jar: Vec<String> = login
                    .cookies
                    .iter()
                    .map(|(n, v)| format!("{n}={v}"))
                    .collect();
                req = req.header(reqwest::header::COOKIE, jar.join("; "));
            }
        }
    }
    let mut resp = req.send().await?.error_for_status()?;
    if resp.content_length().is_some_and(|n| n > MAX_PAGE_BYTES) {
        return Ok(None);
    }
    let landed = resp.url().to_string();
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        body.extend_from_slice(&chunk);
        if body.len() as u64 > MAX_PAGE_BYTES {
            return Ok(None);
        }
    }
    Ok(Some((landed, String::from_utf8_lossy(&body).into_owned())))
}

/// An HTTP client for crawling. With a login set, a request to the seed's
/// origin `creds` doesn't follow a redirect to any other origin: reqwest
/// strips only a few standard headers on a cross-host redirect, so an
/// `X-Api-Key` would go along. http to https on the same host is allowed.
pub(crate) fn client(timeout: Duration, creds: Option<String>) -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .timeout(timeout)
        .user_agent("exfil-crawler");
    if login().is_some() {
        builder = builder.redirect(reqwest::redirect::Policy::custom(move |attempt| {
            if attempt.previous().len() >= 10 {
                return attempt.error("too many redirects");
            }
            let from = attempt
                .previous()
                .first()
                .and_then(|u| site_base(u.as_str()));
            let to = site_base(attempt.url().as_str());
            let carried = from.is_some() && from == creds;
            if carried && to != creds && !is_upgrade(from.as_deref(), to.as_deref()) {
                attempt.stop()
            } else {
                attempt.follow()
            }
        }));
    }
    builder.build().context("build HTTP client")
}

/// `http://h` to `https://h`, the same site over TLS.
fn is_upgrade(from: Option<&str>, to: Option<&str>) -> bool {
    match (from.and_then(|f| f.strip_prefix("http://")), to) {
        (Some(host), Some(to)) => to == format!("https://{host}"),
        _ => false,
    }
}

/// `scheme://host[:port]` of a URL.
pub(crate) fn site_base(url: &str) -> Option<String> {
    let u = reqwest::Url::parse(url).ok()?;
    let port = u.port().map(|p| format!(":{p}")).unwrap_or_default();
    Some(format!("{}://{}{port}", u.scheme(), u.host_str()?))
}

/// The host portion of a URL (scheme://host/…), lowercased.
pub(crate) fn host_of(url: &str) -> Option<String> {
    // The URL parser, not a split on `:`: an IPv6 literal (`[2001:db8::1]`)
    // is full of colons, and userinfo and the port are its job too.
    let url = reqwest::Url::parse(url).ok()?;
    let host = url.host_str().filter(|h| !h.is_empty())?;
    Some(host.to_ascii_lowercase())
}

/// Extract absolute links from an HTML page's `href`/`src` attributes,
/// resolving root-relative and same-page relative URLs against `base`.
pub(crate) fn extract_links(base: &str, html: &str) -> Vec<String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r#"(?i)(?:href|src)\s*=\s*["']([^"']+)["']"#).unwrap());
    let mut out = Vec::new();
    for cap in re.captures_iter(html) {
        if let Some(link) = resolve(base, &cap[1]) {
            out.push(link);
        }
    }
    out
}

/// Resolve a possibly-relative `link` against `base` into an absolute http(s)
/// URL. Skips fragments, mailto:, javascript:, and other schemes.
pub(crate) fn resolve(base: &str, link: &str) -> Option<String> {
    let link = link.trim();
    if link.is_empty() || link.starts_with('#') {
        return None;
    }
    // RFC 3986 resolution: a base with no path, a protocol-relative
    // `//host/x`, `../` and a `/` inside the query are all the parser's to
    // get right, not a string split's.
    let mut url = reqwest::Url::parse(base).ok()?.join(link).ok()?;
    if !matches!(url.scheme(), "http" | "https") {
        return None;
    }
    url.set_fragment(None);
    Some(url.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_follows_url_rules() {
        let r = |b, l| resolve(b, l);
        assert_eq!(
            r("https://a.test", "p.html").as_deref(),
            Some("https://a.test/p.html")
        );
        assert_eq!(
            r("https://a.test/d/x?q=1/2", "p.js").as_deref(),
            Some("https://a.test/d/p.js")
        );
        assert_eq!(
            r("https://a.test/d/x", "//cdn.test/l.js").as_deref(),
            Some("https://cdn.test/l.js")
        );
        assert_eq!(
            r("https://a.test/d/e/x", "../p").as_deref(),
            Some("https://a.test/d/p")
        );
        assert_eq!(
            r("https://a.test/d/x", "/p#frag").as_deref(),
            Some("https://a.test/p")
        );
        assert_eq!(r("https://a.test/", "mailto:x@a.test"), None);
        assert_eq!(r("https://a.test/", "#top"), None);
    }
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn host_extraction() {
        assert_eq!(
            host_of("https://Example.com/x").as_deref(),
            Some("example.com")
        );
        assert_eq!(host_of("http://u@h:8080/p").as_deref(), Some("h"));
        assert_eq!(host_of("notaurl"), None);
        // An IPv6 literal is one host, not everything before its first `:`.
        assert_eq!(
            host_of("http://[2001:db8::10]:8080/").as_deref(),
            Some("[2001:db8::10]")
        );
        assert_ne!(
            host_of("http://[2001:db8::10]/"),
            host_of("http://[2001:db8::99]/")
        );
    }

    #[test]
    fn link_resolution() {
        let base = "http://site.test/dir/page.html";
        assert_eq!(
            resolve(base, "/abs").as_deref(),
            Some("http://site.test/abs")
        );
        assert_eq!(
            resolve(base, "next.html").as_deref(),
            Some("http://site.test/dir/next.html")
        );
        assert_eq!(
            resolve(base, "https://other/x").as_deref(),
            Some("https://other/x")
        );
        assert!(resolve(base, "#frag").is_none());
        assert!(resolve(base, "mailto:a@b.co").is_none());
        assert!(resolve(base, "javascript:void(0)").is_none());
    }

    #[test]
    fn extracts_href_and_src() {
        let html = r#"<a href="/a">A</a> <script src="app.js"></script> <a href="mailto:x">m</a>"#;
        let links = extract_links("http://h.test/", html);
        assert!(links.iter().any(|l| l == "http://h.test/a"), "{links:?}");
        assert!(
            links.iter().any(|l| l == "http://h.test/app.js"),
            "{links:?}"
        );
    }

    /// Serve `route(path) -> (status line, extra headers, body)` on 127.0.0.1.
    async fn serve(route: fn(&str, u16) -> (&'static str, String, Vec<u8>)) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
                let (status, headers, body) = route(&path, port);
                let head = format!(
                    "HTTP/1.0 {status}\r\nContent-Length: {}\r\n{headers}\r\n",
                    body.len()
                );
                let _ = sock.write_all(head.as_bytes()).await;
                let _ = sock.write_all(&body).await;
            }
        });
        port
    }

    /// Links resolve against where a redirect landed, the origin is the
    /// seed's final host, an off-origin redirect is not kept, and a page
    /// over the size cap is skipped rather than read whole.
    #[tokio::test]
    async fn crawl_follows_redirects_and_caps_bodies() {
        let port = serve(|path, port| match path {
            "/" => (
                "301 Moved",
                format!("Location: http://127.0.0.1:{port}/start/\r\n"),
                vec![],
            ),
            "/start/" => (
                "200 OK",
                String::new(),
                b"<a href=\"next.html\">n</a><a href=\"/big\">b</a><a href=\"/away\">a</a>"
                    .to_vec(),
            ),
            "/start/next.html" => ("200 OK", String::new(), b"marker-next".to_vec()),
            "/big" => (
                "200 OK",
                String::new(),
                vec![b'x'; MAX_PAGE_BYTES as usize + 1],
            ),
            "/away" => (
                "302 Found",
                format!("Location: http://localhost:{port}/elsewhere\r\n"),
                vec![],
            ),
            _ => ("200 OK", String::new(), b"off-origin".to_vec()),
        })
        .await;

        let web = WebFs::crawl(&format!("http://localhost:{port}/"), 10, 3)
            .await
            .unwrap();
        let mut pages = web.list("/").await.unwrap();
        pages.sort();
        assert!(
            pages.contains(&format!("http://127.0.0.1:{port}/start/next.html")),
            "{pages:?}"
        );
        for p in &pages {
            let body = web.read(p).await.unwrap();
            assert!(body.len() as u64 <= MAX_PAGE_BYTES, "{p} kept whole");
            assert_ne!(body, b"off-origin", "{p} redirected off-origin");
        }
    }

    /// A tiny hermetic HTTP/1.0 server serving two linked pages, so the crawl is
    /// tested without touching the network.
    #[tokio::test]
    async fn crawls_linked_pages_same_origin() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 1024];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req.split_whitespace().nth(1).unwrap_or("/");
                let body = if path == "/second.html" {
                    "<html>token AKIA0123456789ABCDEF here</html>".to_string()
                } else {
                    "<html><a href=\"/second.html\">next</a></html>".to_string()
                };
                let resp = format!(
                    "HTTP/1.0 200 OK\r\nContent-Length: {}\r\nContent-Type: text/html\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let seed = format!("http://{addr}/");
        let web = WebFs::crawl(&seed, 10, 2).await.unwrap();
        let pages = web.list("/").await.unwrap();
        // Both the seed and the linked page were crawled.
        assert_eq!(pages.len(), 2, "{pages:?}");
        let second = format!("http://{addr}/second.html");
        let body = web.read(&second).await.unwrap();
        assert!(String::from_utf8_lossy(&body).contains("AKIA0123456789ABCDEF"));
    }

    /// A page no link reaches is still crawled when a sitemap lists it,
    /// through an index named in robots.txt.
    #[tokio::test]
    async fn sitemaps_add_pages_links_do_not_reach() {
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let base = format!("http://{}", server.server_addr().to_ip().unwrap());
        let pages: HashMap<String, String> = HashMap::from([
            ("/".into(), "<html>home</html>".into()),
            ("/robots.txt".into(), format!("User-agent: *\nSitemap: {base}/maps.xml\n")),
            (
                "/maps.xml".into(),
                format!("<sitemapindex><sitemap><loc>{base}/pages.xml</loc></sitemap></sitemapindex>"),
            ),
            (
                "/pages.xml".into(),
                format!("<urlset><url><loc>{base}/hidden</loc></url><url><loc>https://elsewhere.test/x</loc></url></urlset>"),
            ),
            ("/hidden".into(), "<html>AKIA0123456789ABCDEF</html>".into()),
        ]);
        std::thread::spawn(move || {
            for req in server.incoming_requests() {
                let resp = match pages.get(req.url()) {
                    Some(b) => tiny_http::Response::from_string(b.clone()),
                    None => tiny_http::Response::from_string("").with_status_code(404),
                };
                let _ = req.respond(resp);
            }
        });
        let fs = WebFs::crawl(&format!("{base}/"), 10, 2).await.unwrap();
        let mut listed = fs.list("/").await.unwrap();
        listed.sort();
        assert_eq!(listed, [format!("{base}/"), format!("{base}/hidden")]);
    }

    #[test]
    fn sitemap_locs_are_read() {
        let xml = "<urlset><url><loc> https://a.test/x?y=1&amp;z=2 </loc></url><url><loc>ftp://a.test/f</loc></url></urlset>";
        assert_eq!(sitemap_locs(xml), ["https://a.test/x?y=1&z=2"]);
        assert_eq!(
            site_base("https://a.test:8443/p?q").as_deref(),
            Some("https://a.test:8443")
        );
    }

    #[tokio::test]
    async fn requests_are_spaced_out() {
        set_request_delay(Duration::from_millis(60));
        let t = Instant::now();
        pace().await;
        pace().await;
        pace().await;
        set_request_delay(Duration::ZERO);
        assert!(
            t.elapsed() >= Duration::from_millis(110),
            "{:?}",
            t.elapsed()
        );
    }

    #[test]
    fn login_settings_parse() {
        let l = Login::parse(
            &["session=abc".into()],
            &["Authorization: Bearer t0k3n".into()],
        )
        .unwrap();
        assert_eq!(l.cookies, [("session".to_string(), "abc".to_string())]);
        assert_eq!(l.headers[0].0, "Authorization");
        assert!(Login::parse(&["nocookie".into()], &[]).is_err());
        assert!(Login::parse(&[], &["Bad Header: x".into()]).is_err());
    }

    /// A page behind a login is crawled with the configured cookie and
    /// header, sent to the site's own address.
    #[tokio::test]
    async fn a_logged_in_crawl_sends_its_credentials_to_the_site() {
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let base = format!("http://{}", server.server_addr().to_ip().unwrap());
        std::thread::spawn(move || {
            for req in server.incoming_requests() {
                let headers: Vec<(String, String)> = req
                    .headers()
                    .iter()
                    .map(|h| {
                        (
                            h.field.as_str().as_str().to_ascii_lowercase(),
                            h.value.to_string(),
                        )
                    })
                    .collect();
                let has = |name: &str, want: &str| {
                    headers
                        .iter()
                        .any(|(n, v)| n == &name.to_ascii_lowercase() && v.contains(want))
                };
                let body = match req.url() {
                    "/" => "<a href=\"/account\">account</a>".to_string(),
                    "/account" if has("Cookie", "session=abc") && has("X-Api-Key", "k1") => {
                        "<html>signed in</html>".to_string()
                    }
                    "/account" => "<html>please log in</html>".to_string(),
                    _ => String::new(),
                };
                let _ = req.respond(tiny_http::Response::from_string(body));
            }
        });
        let login = Login::parse(&["session=abc".into()], &["X-Api-Key: k1".into()]).unwrap();
        let fs = TEST_LOGIN
            .scope(Some(login), WebFs::crawl(&format!("{base}/"), 5, 2))
            .await
            .unwrap();
        let page = fs.read(&format!("{base}/account")).await.unwrap();
        assert_eq!(String::from_utf8_lossy(&page), "<html>signed in</html>");
    }

    /// The login goes to the seed's own origin and nowhere else: not to the
    /// same host on another port by a link, nor to it by a redirect.
    #[tokio::test]
    async fn credentials_stay_with_the_seed_s_origin() {
        let other = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let other_base = format!("http://{}", other.server_addr().to_ip().unwrap());
        let leaked = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let saw = leaked.clone();
        std::thread::spawn(move || {
            for req in other.incoming_requests() {
                if req.headers().iter().any(|h| {
                    let n = h.field.as_str().as_str().to_ascii_lowercase();
                    n == "cookie" || n == "x-api-key"
                }) {
                    saw.store(true, std::sync::atomic::Ordering::SeqCst);
                }
                let _ = req.respond(tiny_http::Response::from_string("other"));
            }
        });
        let seed = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let seed_base = format!("http://{}", seed.server_addr().to_ip().unwrap());
        let to_other = other_base.clone();
        std::thread::spawn(move || {
            for req in seed.incoming_requests() {
                let resp = match req.url() {
                    "/" => tiny_http::Response::from_string(format!(
                        "<a href=\"{to_other}/linked\">x</a> <a href=\"/hop\">y</a>"
                    )),
                    "/hop" => tiny_http::Response::from_string("")
                        .with_status_code(302)
                        .with_header(
                            tiny_http::Header::from_bytes(
                                &b"Location"[..],
                                format!("{to_other}/redirected").as_bytes(),
                            )
                            .unwrap(),
                        ),
                    _ => tiny_http::Response::from_string(""),
                };
                let _ = req.respond(resp);
            }
        });
        let login = Login::parse(&["session=abc".into()], &["X-Api-Key: k1".into()]).unwrap();
        TEST_LOGIN
            .scope(Some(login), WebFs::crawl(&format!("{seed_base}/"), 10, 2))
            .await
            .unwrap();
        assert!(
            !leaked.load(std::sync::atomic::Ordering::SeqCst),
            "credentials reached {other_base}"
        );
    }
}
