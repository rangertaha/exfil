//! Cloud storage as a scan target: an S3 bucket (`s3://bucket[/prefix]`), a
//! Google Cloud Storage bucket (`gs://bucket[/prefix]`) or an Azure blob
//! container (`az://account/container[/prefix]`).
//!
//! Read without credentials by default, so this finds what a bucket shows
//! the world: listing and reading need it to be public. With
//! `[plugins.cloud] credentials` on, requests are signed with the user's own
//! credentials instead (see [`sign`]). Objects are listed first, then read
//! one at a time as the scan asks for them.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

mod sign;
pub use sign::{Auth, AwsKey};

/// The `cloud` plugin's settings.
pub const PLUGIN_SCHEMA: exfil_config::PluginSchema = exfil_config::PluginSchema {
    name: "cloud",
    fields: &[exfil_config::FieldSchema {
        key: "credentials",
        description: "read buckets with your AWS, Google or Azure credentials (false: anonymously)",
        kind: exfil_config::FieldKind::Bool,
        default: "false",
    }],
};

static CREDENTIALS: AtomicBool = AtomicBool::new(false);

/// Whether bucket scans in this process sign their requests.
pub fn set_credentials(on: bool) {
    CREDENTIALS.store(on, Ordering::SeqCst);
}

use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use exfil_engine::RemoteFs;

/// One listing page: `(key, size)` pairs, and where the next page starts.
type Page = (Vec<(String, u64)>, Option<String>);

/// Most objects listed from one bucket.
const MAX_OBJECTS: usize = 10_000;
/// Objects bigger than this are listed but not read.
const MAX_OBJECT: u64 = 32 << 20;
/// Largest listing page read.
const MAX_LISTING: u64 = 16 << 20;

/// Which service a bucket is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provider {
    /// Amazon S3.
    S3,
    /// Google Cloud Storage.
    Gcs,
    /// Azure Blob Storage.
    Azure,
}

/// A bucket (or container) and the prefix to read under.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bucket {
    /// The service.
    pub provider: Provider,
    /// For Azure, the storage account; empty otherwise.
    pub account: String,
    /// The bucket or container.
    pub name: String,
    /// Only objects under this prefix.
    pub prefix: String,
}

impl Bucket {
    /// Parse `s3://`, `gs://` or `az://`. `None` when `spec` is none of them.
    pub fn parse(spec: &str) -> Option<Result<Bucket>> {
        let (provider, rest) = [
            (Provider::S3, "s3://"),
            (Provider::Gcs, "gs://"),
            (Provider::Azure, "az://"),
        ]
        .into_iter()
        .find_map(|(p, scheme)| spec.strip_prefix(scheme).map(|r| (p, r)))?;
        let ok = |s: &str| {
            !s.is_empty()
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
        };
        let mut parts = rest.splitn(if provider == Provider::Azure { 3 } else { 2 }, '/');
        let (account, name) = match provider {
            Provider::Azure => (
                parts.next().unwrap_or_default().to_string(),
                parts.next().unwrap_or_default().to_string(),
            ),
            _ => (String::new(), parts.next().unwrap_or_default().to_string()),
        };
        let prefix = parts.next().unwrap_or_default().to_string();
        Some(
            if ok(&name) && (provider != Provider::Azure || ok(&account)) {
                Ok(Bucket {
                    provider,
                    account,
                    name,
                    prefix,
                })
            } else if provider == Provider::Azure {
                Err(anyhow::anyhow!(
                    "{spec}: use az://ACCOUNT/CONTAINER[/PREFIX]"
                ))
            } else {
                Err(anyhow::anyhow!("{spec}: no bucket name"))
            },
        )
    }

    /// `s3://bucket/prefix`, the prefix every object's path gets.
    pub fn display(&self) -> String {
        match self.provider {
            Provider::S3 => format!("s3://{}", self.name),
            Provider::Gcs => format!("gs://{}", self.name),
            Provider::Azure => format!("az://{}/{}", self.account, self.name),
        }
    }

    /// The service's base URL for this bucket, overridable for tests. A
    /// signed S3 request goes to the bucket's own region, since a SigV4
    /// signature is only good there.
    fn base(&self, region: Option<&str>) -> String {
        let over = |var: &str| std::env::var(var).ok().filter(|v| !v.is_empty());
        match self.provider {
            Provider::S3 => over("EXFIL_S3_ENDPOINT")
                .map(|e| format!("{}/{}", e.trim_end_matches('/'), self.name))
                .unwrap_or_else(|| {
                    let host = match region {
                        Some(r) => format!("s3.{r}.amazonaws.com"),
                        None => "s3.amazonaws.com".into(),
                    };
                    // `*.s3.amazonaws.com` doesn't cover a name with a dot in
                    // it, so those go path-style.
                    if self.name.contains('.') {
                        format!("https://{host}/{}", self.name)
                    } else {
                        format!("https://{}.{host}", self.name)
                    }
                }),
            Provider::Gcs => over("EXFIL_GCS_ENDPOINT")
                .unwrap_or_else(|| "https://storage.googleapis.com".into())
                .trim_end_matches('/')
                .to_string(),
            Provider::Azure => over("EXFIL_AZURE_ENDPOINT")
                .map(|e| format!("{}/{}", e.trim_end_matches('/'), self.name))
                .unwrap_or_else(|| {
                    format!(
                        "https://{}.blob.core.windows.net/{}",
                        self.account, self.name
                    )
                }),
        }
    }

    /// The URL an object is read from, under `base` (from [`base`](Self::base)).
    fn object_url(&self, base: &str, key: &str) -> String {
        let key = encode_path(key);
        match self.provider {
            Provider::Gcs => format!("{base}/{}/{key}", self.name),
            _ => format!("{base}/{key}"),
        }
    }
}

/// A bucket's objects, listed and ready to read.
pub struct BucketFs {
    bucket: Bucket,
    /// The endpoint it was listed from, which reads go to too.
    base: String,
    root: String,
    client: reqwest::Client,
    auth: Auth,
    /// Listed path → object key.
    keys: std::collections::HashMap<String, String>,
    order: Vec<String>,
    oversize: usize,
    truncated: bool,
    /// Keys with a `.` or `..` segment, which would read a different object.
    skipped: usize,
}

impl BucketFs {
    /// List `bucket`, signed when `[plugins.cloud] credentials` is on and
    /// anonymously otherwise.
    pub async fn open(bucket: &Bucket) -> Result<BucketFs> {
        let client = exfil_source::http::client(Duration::from_secs(120));
        let auth = if CREDENTIALS.load(Ordering::SeqCst) {
            Auth::load(bucket, &client).await?
        } else {
            Auth::Anonymous
        };
        Self::open_as(bucket, auth, client).await
    }

    /// List `bucket` with `auth`.
    pub async fn open_as(bucket: &Bucket, auth: Auth, client: reqwest::Client) -> Result<BucketFs> {
        let base = bucket.base(auth.region());
        Self::open_at(bucket, auth, client, base).await
    }

    async fn open_at(
        bucket: &Bucket,
        auth: Auth,
        client: reqwest::Client,
        base: String,
    ) -> Result<BucketFs> {
        let (objects, truncated) = list(&client, &auth, bucket, &base).await?;
        let root = bucket.display();
        let mut keys = std::collections::HashMap::new();
        let mut order = Vec::new();
        let mut oversize = 0;
        let mut skipped = 0;
        for (key, size) in objects {
            if key.ends_with('/') {
                continue; // a "folder" marker
            }
            // URL parsing resolves `..`, so `a/../../other-bucket/x` would be
            // read from somewhere else, with your credentials.
            if key.split('/').any(|seg| seg == "." || seg == "..") {
                skipped += 1;
                continue;
            }
            if size > MAX_OBJECT {
                oversize += 1;
                continue;
            }
            let listed = format!("{root}!{key}");
            order.push(listed.clone());
            keys.insert(listed, key);
        }
        Ok(BucketFs {
            bucket: bucket.clone(),
            base,
            root,
            client,
            auth,
            keys,
            order,
            oversize,
            truncated,
            skipped,
        })
    }

    /// `s3://bucket`: the prefix of every path this bucket yields.
    pub fn root(&self) -> &str {
        &self.root
    }

    /// One line describing what was scanned.
    pub fn summary_line(&self) -> String {
        let mut line = format!(
            "bucket {}: {} objects listed, {} over 32 MiB not read",
            self.root,
            self.order.len(),
            self.oversize
        );
        if self.truncated {
            line.push_str(&format!(", listing stopped at {MAX_OBJECTS}"));
        }
        if self.skipped > 0 {
            line.push_str(&format!(
                ", {} with `.` or `..` in their keys not read",
                self.skipped
            ));
        }
        line
    }
}

#[async_trait]
impl RemoteFs for BucketFs {
    fn host(&self) -> &str {
        &self.root
    }

    fn listed_under(&self) -> Option<String> {
        (!self.truncated).then(|| format!("{}!{}", self.root, self.bucket.prefix))
    }

    async fn list(&self, _root: &str) -> Result<Vec<String>> {
        Ok(self.order.clone())
    }

    async fn read(&self, path: &str) -> Result<Vec<u8>> {
        let key = self
            .keys
            .get(path)
            .with_context(|| format!("not in the bucket: {path}"))?;
        let url = self.bucket.object_url(&self.base, key);
        let resp = self
            .auth
            .send(&self.client, &url)
            .await
            .with_context(|| format!("read {path}"))?;
        if !resp.status().is_success() {
            bail!("read {path}: {}", resp.status());
        }
        exfil_source::http::read_capped(resp, MAX_OBJECT, "object").await
    }
}

/// Every object under the bucket's prefix, as `(key, size)`, following the
/// service's paging up to [`MAX_OBJECTS`], and whether there were more.
async fn list(
    client: &reqwest::Client,
    auth: &Auth,
    b: &Bucket,
    base: &str,
) -> Result<(Vec<(String, u64)>, bool)> {
    let mut out = Vec::new();
    let mut token: Option<String> = None;
    loop {
        let url = match b.provider {
            Provider::S3 => {
                let mut u = format!("{}/?list-type=2&prefix={}", base, encode_query(&b.prefix));
                if let Some(t) = &token {
                    u.push_str(&format!("&continuation-token={}", encode_query(t)));
                }
                u
            }
            Provider::Gcs => {
                let mut u = format!(
                    "{}/storage/v1/b/{}/o?prefix={}&fields=items(name,size),nextPageToken",
                    base,
                    b.name,
                    encode_query(&b.prefix)
                );
                if let Some(t) = &token {
                    u.push_str(&format!("&pageToken={}", encode_query(t)));
                }
                u
            }
            Provider::Azure => {
                let mut u = format!(
                    "{}?restype=container&comp=list&prefix={}",
                    base,
                    encode_query(&b.prefix)
                );
                if let Some(t) = &token {
                    u.push_str(&format!("&marker={}", encode_query(t)));
                }
                u
            }
        };
        let resp = auth
            .send(client, &url)
            .await
            .with_context(|| format!("list {}", b.display()))?;
        let status = resp.status();
        if status == reqwest::StatusCode::FORBIDDEN || status == reqwest::StatusCode::UNAUTHORIZED {
            if matches!(auth, Auth::Anonymous) {
                bail!(
                    "{} can't be listed without credentials ({status}); to use yours, set [plugins.cloud] credentials = true",
                    b.display()
                );
            }
            bail!("{} refused your credentials ({status})", b.display());
        }
        if status == reqwest::StatusCode::NOT_FOUND {
            bail!("{} doesn't exist", b.display());
        }
        // A redirect too: S3 answers a request to the wrong region with a 301
        // and an error page, which isn't an empty listing.
        if !status.is_success() {
            bail!("list {}: {status}", b.display());
        }
        let body = exfil_source::http::read_capped(resp, MAX_LISTING, "bucket listing").await?;
        let body = String::from_utf8_lossy(&body);
        let (page, next) = match b.provider {
            Provider::S3 => s3_page(&body),
            Provider::Gcs => gcs_page(&body)?,
            Provider::Azure => azure_page(&body),
        };
        out.extend(page);
        let more = next.as_ref().is_some_and(|t| !t.is_empty());
        if out.len() >= MAX_OBJECTS {
            let truncated = out.len() > MAX_OBJECTS || more;
            out.truncate(MAX_OBJECTS);
            return Ok((out, truncated));
        }
        match next {
            // A server handing back the same page token would loop forever.
            Some(t) if more && token.as_ref() == Some(&t) => {
                bail!("{} repeated a page token", b.display())
            }
            Some(t) if more => token = Some(t),
            _ => break,
        }
    }
    Ok((out, false))
}

/// One S3 `ListObjectsV2` page: `(key, size)` pairs and the continuation
/// token, if there's more.
fn s3_page(xml: &str) -> Page {
    let objects = blocks(xml, "Contents")
        .into_iter()
        .filter_map(|c| {
            Some((
                unescape(&tag(c, "Key")?),
                tag(c, "Size")?.parse().unwrap_or(0),
            ))
        })
        .collect();
    let more = tag(xml, "IsTruncated").as_deref() == Some("true");
    (
        objects,
        more.then(|| tag(xml, "NextContinuationToken")).flatten(),
    )
}

/// One GCS JSON listing page.
fn gcs_page(json: &str) -> Result<Page> {
    let v: serde_json::Value = serde_json::from_str(json).context("GCS listing is not JSON")?;
    let objects = v["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|o| {
            let size = match &o["size"] {
                serde_json::Value::String(s) => s.parse().ok()?,
                n => n.as_u64()?,
            };
            Some((o["name"].as_str()?.to_string(), size))
        })
        .collect();
    Ok((objects, v["nextPageToken"].as_str().map(String::from)))
}

/// One Azure `List Blobs` page.
fn azure_page(xml: &str) -> Page {
    let objects = blocks(xml, "Blob")
        .into_iter()
        .filter_map(|b| {
            Some((
                unescape(&tag(b, "Name")?),
                tag(b, "Content-Length")?.parse().unwrap_or(0),
            ))
        })
        .collect();
    (objects, tag(xml, "NextMarker").filter(|m| !m.is_empty()))
}

/// The text of the first `<name>…</name>` in `xml`.
fn tag(xml: &str, name: &str) -> Option<String> {
    let open = format!("<{name}>");
    let at = xml.find(&open)? + open.len();
    let end = xml[at..].find(&format!("</{name}>"))?;
    Some(xml[at..at + end].trim().to_string())
}

/// Every `<name>…</name>` block's inside.
fn blocks<'a>(xml: &'a str, name: &str) -> Vec<&'a str> {
    let (open, close) = (format!("<{name}>"), format!("</{name}>"));
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(at) = rest.find(&open) {
        let inner = &rest[at + open.len()..];
        let Some(end) = inner.find(&close) else { break };
        out.push(&inner[..end]);
        rest = &inner[end + close.len()..];
    }
    out
}

fn unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// Percent-encode for a query value.
fn encode_query(s: &str) -> String {
    encode(s, "")
}

/// Percent-encode an object key for a URL path, keeping its `/`.
fn encode_path(s: &str) -> String {
    encode(s, "/")
}

fn encode(s: &str, keep: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) || keep.as_bytes().contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_specs_parse() {
        let b = Bucket::parse("s3://logs/2024/").unwrap().unwrap();
        assert_eq!((b.name.as_str(), b.prefix.as_str()), ("logs", "2024/"));
        let a = Bucket::parse("az://acct/backups").unwrap().unwrap();
        assert_eq!((a.account.as_str(), a.name.as_str()), ("acct", "backups"));
        assert!(Bucket::parse("az://acct").unwrap().is_err());
        assert!(Bucket::parse("s3://").unwrap().is_err());
        assert!(Bucket::parse("./x").is_none());
        assert_eq!(
            b.object_url("https://logs.s3.amazonaws.com", "a b/c.env"),
            "https://logs.s3.amazonaws.com/a%20b/c.env"
        );
    }

    #[test]
    fn listings_parse() {
        let s3 = "<ListBucketResult><IsTruncated>true</IsTruncated>\
            <Contents><Key>a&amp;b.env</Key><Size>12</Size></Contents>\
            <Contents><Key>dir/</Key><Size>0</Size></Contents>\
            <NextContinuationToken>tok</NextContinuationToken></ListBucketResult>";
        let (objs, next) = s3_page(s3);
        assert_eq!(objs, [("a&b.env".to_string(), 12), ("dir/".to_string(), 0)]);
        assert_eq!(next.as_deref(), Some("tok"));

        let (objs, next) =
            gcs_page(r#"{"items":[{"name":"x.sql","size":"40"}],"nextPageToken":"p2"}"#).unwrap();
        assert_eq!(objs, [("x.sql".to_string(), 40)]);
        assert_eq!(next.as_deref(), Some("p2"));

        let az = "<EnumerationResults><Blobs><Blob><Name>db.bak</Name><Properties>\
            <Content-Length>7</Content-Length></Properties></Blob></Blobs><NextMarker /></EnumerationResults>";
        let (objs, next) = azure_page(az);
        assert_eq!(objs, [("db.bak".to_string(), 7)]);
        assert_eq!(next, None);
    }

    /// A public S3-style bucket over a local server, paged, read back.
    #[tokio::test]
    async fn a_public_bucket_is_listed_and_read() {
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let base = format!("http://{}", server.server_addr().to_ip().unwrap());
        std::thread::spawn(move || {
            for req in server.incoming_requests() {
                let url = req.url().to_string();
                let body = if url.starts_with("/b/?list-type=2") && !url.contains("continuation") {
                    "<ListBucketResult><IsTruncated>true</IsTruncated><Contents><Key>.env</Key>\
                     <Size>27</Size></Contents><Contents><Key>../other/x.env</Key>\
                     <Size>5</Size></Contents><NextContinuationToken>t2</NextContinuationToken>\
                     </ListBucketResult>"
                        .to_string()
                } else if url.starts_with("/b/?list-type=2") {
                    "<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>big.iso</Key>\
                     <Size>999999999</Size></Contents></ListBucketResult>"
                        .to_string()
                } else if url == "/b/.env" {
                    "AWS=AKIA0123456789ABCDEF\n".to_string()
                } else {
                    String::new()
                };
                let _ = req.respond(tiny_http::Response::from_string(body));
            }
        });
        std::env::set_var("EXFIL_S3_ENDPOINT", &base);
        let b = Bucket::parse("s3://b").unwrap().unwrap();
        let fs = BucketFs::open(&b).await;
        std::env::remove_var("EXFIL_S3_ENDPOINT");
        let fs = fs.unwrap();
        assert_eq!(fs.list("").await.unwrap(), ["s3://b!.env"]);
        assert!(
            fs.summary_line().contains("1 over 32 MiB"),
            "{}",
            fs.summary_line()
        );
        // `..` would have read an object outside the bucket.
        assert!(
            fs.summary_line()
                .contains("1 with `.` or `..` in their keys not read"),
            "{}",
            fs.summary_line()
        );
        assert_eq!(
            fs.read("s3://b!.env").await.unwrap(),
            b"AWS=AKIA0123456789ABCDEF\n"
        );
    }

    /// A private bucket answers only signed requests; the listing and the
    /// read both carry the signature.
    #[tokio::test]
    async fn a_signed_bucket_is_listed_and_read() {
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let base = format!("http://{}", server.server_addr().to_ip().unwrap());
        std::thread::spawn(move || {
            for req in server.incoming_requests() {
                let signed = req.headers().iter().any(|h| {
                    h.field.equiv("authorization")
                        && h.value
                            .as_str()
                            .starts_with("AWS4-HMAC-SHA256 Credential=AKID/")
                });
                let url = req.url().to_string();
                let (code, body) = if !signed {
                    (403, String::new())
                } else if url.starts_with("/p/?list-type=2") {
                    (200, "<ListBucketResult><Contents><Key>k.env</Key><Size>5</Size></Contents></ListBucketResult>".into())
                } else {
                    (200, "token".into())
                };
                let _ = req.respond(tiny_http::Response::from_string(body).with_status_code(code));
            }
        });
        let b = Bucket::parse("s3://p").unwrap().unwrap();
        let key = AwsKey {
            id: "AKID".into(),
            secret: "s".into(),
            token: None,
            region: "us-east-1".into(),
        };
        // A full URL for the base, so the test doesn't touch EXFIL_S3_ENDPOINT,
        // which the anonymous test sets.
        let client = exfil_source::http::client(Duration::from_secs(10));
        let fs = BucketFs::open_at(&b, Auth::Aws(key), client, format!("{base}/p"))
            .await
            .unwrap();
        assert_eq!(fs.list("").await.unwrap(), ["s3://p!k.env"]);
        assert_eq!(fs.read("s3://p!k.env").await.unwrap(), b"token");

        let anon = BucketFs::open_at(
            &b,
            Auth::Anonymous,
            exfil_source::http::client(Duration::from_secs(10)),
            format!("{base}/p"),
        )
        .await;
        let err = anon.err().unwrap().to_string();
        assert!(err.contains("[plugins.cloud] credentials"), "{err}");
    }
}
