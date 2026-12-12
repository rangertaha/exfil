//! Elasticsearch and OpenSearch as a scan target:
//! `es+http://[user:pass@]host:9200[/index]` or `es+https://…`. Each
//! document's source is scanned as a file, `…!<index>/<id>`.
//!
//! Documents are read with the scroll API, up to a cap, and the scroll is
//! cleared afterwards. Hidden indices (`.security`, `.kibana`) aren't read
//! unless named.

use std::collections::HashMap;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use exfil_engine::RemoteFs;
use serde_json::{json, Value};

/// Most documents read from one cluster.
const MAX_DOCS: usize = 10_000;
/// Most bytes of document source kept.
const MAX_TOTAL: usize = 256 << 20;
/// Documents per scroll page.
const PAGE: usize = 500;
/// Largest scroll page read.
const MAX_PAGE_BYTES: u64 = 64 << 20;

/// A cluster and, optionally, the index to read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cluster {
    /// `http://host:9200` or `https://…`, without credentials.
    pub base: String,
    /// Basic-auth user and password, when given in the URL.
    pub login: Option<(String, String)>,
    /// The index (or pattern) to read; every visible index when empty.
    pub index: String,
}

impl Cluster {
    /// Parse `es+http://…` or `es+https://…`. `None` for anything else.
    pub fn parse(spec: &str) -> Option<Result<Cluster>> {
        let rest = spec.strip_prefix("es+")?;
        Some((|| {
            let url = reqwest::Url::parse(rest).with_context(|| format!("{spec} is not a URL"))?;
            if !matches!(url.scheme(), "http" | "https") {
                bail!("{spec}: use es+http:// or es+https://");
            }
            let host = url.host_str().context("no host")?;
            let port = url.port().map(|p| format!(":{p}")).unwrap_or_default();
            let login = (!url.username().is_empty()).then(|| {
                (
                    url.username().to_string(),
                    url.password().unwrap_or_default().to_string(),
                )
            });
            let index = url.path().trim_matches('/').to_string();
            if index.contains('/') {
                bail!("{spec}: one index or pattern, after the host");
            }
            Ok(Cluster {
                base: format!("{}://{host}{port}", url.scheme()),
                login,
                index,
            })
        })())
    }

    /// `es+http://host:9200`: the prefix every document's path gets.
    pub fn display(&self) -> String {
        format!("es+{}", self.base)
    }
}

/// The documents read from a cluster.
pub struct SearchFs {
    root: String,
    docs: HashMap<String, Vec<u8>>,
    order: Vec<String>,
    truncated: bool,
}

impl SearchFs {
    /// Read up to [`MAX_DOCS`] documents from `cluster`.
    pub async fn open(cluster: &Cluster) -> Result<SearchFs> {
        let client = exfil_source::http::client(Duration::from_secs(120));
        let post = |path: String, body: Value| {
            let mut req = with_json(client.post(format!("{}{path}", cluster.base)), &body);
            if let Some((u, p)) = &cluster.login {
                req = req.basic_auth(u, Some(p));
            }
            req
        };
        let index = if cluster.index.is_empty() {
            "_all"
        } else {
            cluster.index.as_str()
        };
        let resp = post(
            format!("/{index}/_search?scroll=1m"),
            json!({ "size": PAGE, "query": { "match_all": {} }, "sort": ["_doc"] }),
        )
        .send()
        .await
        .with_context(|| format!("search {}", cluster.display()))?;
        let mut page = read(resp, cluster).await?;
        let root = cluster.display();
        let (mut docs, mut order, mut total) = (HashMap::new(), Vec::new(), 0usize);
        let mut truncated = false;
        let mut scroll_id = page["_scroll_id"].as_str().map(String::from);
        loop {
            let hits = page["hits"]["hits"].as_array().cloned().unwrap_or_default();
            if hits.is_empty() {
                break;
            }
            for hit in hits {
                let (Some(index), Some(id)) = (hit["_index"].as_str(), hit["_id"].as_str()) else {
                    continue;
                };
                let body = serde_json::to_vec_pretty(&hit["_source"]).unwrap_or_default();
                if order.len() >= MAX_DOCS || total + body.len() > MAX_TOTAL {
                    truncated = true;
                    break;
                }
                total += body.len();
                let path = format!("{root}!{index}/{id}");
                order.push(path.clone());
                docs.insert(path, body);
            }
            let Some(id) = scroll_id.clone().filter(|_| !truncated) else {
                break;
            };
            let resp = post(
                "/_search/scroll".into(),
                json!({ "scroll": "1m", "scroll_id": id }),
            )
            .send()
            .await
            .context("read the next page")?;
            page = read(resp, cluster).await?;
            scroll_id = page["_scroll_id"].as_str().map(String::from).or(scroll_id);
        }
        // Free the cluster's scroll context; not worth failing over.
        if let Some(id) = scroll_id {
            let mut req = with_json(
                client.delete(format!("{}/_search/scroll", cluster.base)),
                &json!({ "scroll_id": id }),
            );
            if let Some((u, p)) = &cluster.login {
                req = req.basic_auth(u, Some(p));
            }
            let _ = req.send().await;
        }
        Ok(SearchFs {
            root,
            docs,
            order,
            truncated,
        })
    }

    /// `es+http://host:9200`: the prefix of every path this cluster yields.
    pub fn root(&self) -> &str {
        &self.root
    }

    /// One line describing what was scanned.
    pub fn summary_line(&self) -> String {
        let mut line = format!("cluster {}: {} documents", self.root, self.order.len());
        if self.truncated {
            line.push_str(&format!(" (stopped at {MAX_DOCS} or 256 MiB)"));
        }
        line
    }
}

/// `req` with `body` as its JSON body.
fn with_json(req: reqwest::RequestBuilder, body: &Value) -> reqwest::RequestBuilder {
    req.header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(body.to_string())
}

/// A search or scroll response as JSON, with a readable error for refusals.
async fn read(resp: reqwest::Response, cluster: &Cluster) -> Result<Value> {
    let status = resp.status();
    if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
        bail!(
            "{} refused the search ({status}); put credentials in the URL (es+https://user:pass@host)",
            cluster.display()
        );
    }
    let resp = resp
        .error_for_status()
        .with_context(|| format!("search {}", cluster.display()))?;
    let body = exfil_source::http::read_capped(resp, MAX_PAGE_BYTES, "search page").await?;
    serde_json::from_slice(&body).context("the search response is not JSON")
}

#[async_trait]
impl RemoteFs for SearchFs {
    fn host(&self) -> &str {
        &self.root
    }

    async fn list(&self, _root: &str) -> Result<Vec<String>> {
        Ok(self.order.clone())
    }

    async fn read(&self, path: &str) -> Result<Vec<u8>> {
        self.docs
            .get(path)
            .cloned()
            .with_context(|| format!("not read from the cluster: {path}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cluster_specs_parse() {
        let c = Cluster::parse("es+https://elastic:pw@search.internal:9200/logs-*")
            .unwrap()
            .unwrap();
        assert_eq!(c.base, "https://search.internal:9200");
        assert_eq!(c.login, Some(("elastic".into(), "pw".into())));
        assert_eq!(c.index, "logs-*");
        assert_eq!(c.display(), "es+https://search.internal:9200");
        assert!(Cluster::parse("es+ftp://x").unwrap().is_err());
        assert!(Cluster::parse("http://x").is_none());
    }

    /// Two scroll pages from a fake cluster, then the scroll is cleared.
    #[tokio::test]
    async fn documents_are_read_page_by_page() {
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let base = format!("http://{}", server.server_addr().to_ip().unwrap());
        let cleared = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let seen = cleared.clone();
        std::thread::spawn(move || {
            let mut pages = 0;
            for req in server.incoming_requests() {
                let body = match (req.method().as_str(), req.url()) {
                    ("POST", "/users/_search?scroll=1m") => json!({
                        "_scroll_id": "s1",
                        "hits": {"hits": [
                            {"_index": "users", "_id": "1", "_source": {"email": "a@example.test", "api_key": "AKIA0123456789ABCDEF"}},
                        ]}
                    }),
                    ("POST", "/_search/scroll") => {
                        pages += 1;
                        if pages == 1 {
                            json!({"_scroll_id": "s1", "hits": {"hits": [
                                {"_index": "users", "_id": "2", "_source": {"name": "b"}},
                            ]}})
                        } else {
                            json!({"_scroll_id": "s1", "hits": {"hits": []}})
                        }
                    }
                    ("DELETE", "/_search/scroll") => {
                        seen.store(true, std::sync::atomic::Ordering::SeqCst);
                        json!({"succeeded": true})
                    }
                    _ => json!({}),
                };
                let _ = req.respond(tiny_http::Response::from_string(body.to_string()));
            }
        });
        let c = Cluster::parse(&format!("es+{base}/users"))
            .unwrap()
            .unwrap();
        let fs = SearchFs::open(&c).await.unwrap();
        let list = fs.list("").await.unwrap();
        assert_eq!(list.len(), 2, "{list:?}");
        let doc = String::from_utf8(fs.read(&list[0]).await.unwrap()).unwrap();
        assert!(doc.contains("AKIA0123456789ABCDEF"), "{doc}");
        assert!(list[0].ends_with("!users/1"), "{list:?}");
        assert!(cleared.load(std::sync::atomic::Ordering::SeqCst));
    }
}
