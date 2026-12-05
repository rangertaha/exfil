//! Web crawling as a [`RemoteFs`] source.
//!
//! [`WebFs`] crawls a website starting from a seed URL — following same-origin
//! links breadth-first up to a page and depth cap — and caches each page body.
//! Presented as a [`RemoteFs`], the crawled pages flow through the normal
//! pipeline: the secret scanner finds leaked keys in HTML/JS, the PII scanner
//! finds exposed data, and the indicator/IOC checkers find bad domains and IPs.
//!
//! Crawling is bounded (page count, depth, same host only) and best-effort:
//! fetch failures skip a page rather than abort. It is online; only crawl sites
//! you are authorized to. `robots.txt` is not yet honored (a documented gap).

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::OnceLock;
use std::time::Duration;

use anyhow::{Context, Result};
use async_trait::async_trait;
use exfil_engine::RemoteFs;
use regex::Regex;

/// The crawl's bounds, published as settings rather than carried as flags on
/// `scan`.
///
/// They only ever applied to an `http(s)://` target, so as flags they cluttered
/// every other kind of scan with options that could not affect it. As settings
/// they live with the plugin they configure and are discoverable through
/// `exfil plugin get web`.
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

/// Default cap on pages fetched in one crawl.
const DEFAULT_MAX_PAGES: usize = 64;

/// A crawled site: a map of URL → page body, plus the origin host tag.
pub struct WebFs {
    host: String,
    pages: HashMap<String, Vec<u8>>,
}

impl WebFs {
    /// Crawl `seed` breadth-first (same host), following links up to `max_pages`
    /// pages and `max_depth` link hops, caching each page body.
    pub async fn crawl(seed: &str, max_pages: usize, max_depth: usize) -> Result<Self> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .user_agent("exfil-crawler")
            .build()
            .context("build HTTP client")?;
        let mut origin = host_of(seed).context("seed URL has no host")?;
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

        while let Some((url, depth)) = queue.pop_front() {
            if pages.len() >= cap {
                break;
            }
            let Ok(Some((url, body))) = fetch(&client, &url).await else {
                continue; // skip unreachable and oversized pages
            };
            // A seed that redirects (http → https, apex → www) names the site
            // by where it landed; any other page that lands off the site is
            // not the site's.
            let landed = host_of(&url);
            if depth == 0 && pages.is_empty() {
                if let Some(h) = landed.clone() {
                    origin = h;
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

/// Fetch a URL, following redirects: the URL it landed on and its body as
/// text. `Ok(None)` when the body is over [`MAX_PAGE_BYTES`].
async fn fetch(client: &reqwest::Client, url: &str) -> Result<Option<(String, String)>> {
    let mut resp = client.get(url).send().await?.error_for_status()?;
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
}
