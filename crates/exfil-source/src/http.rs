//! The HTTP client every download uses, and body readers with a size cap.
//!
//! A dataset server is trusted to be honest about content, not about size: a
//! broken or hostile one could stream until memory or the disk runs out, so
//! every download has a ceiling well above what the real data needs.

use std::time::Duration;

use anyhow::{Context, Result};

/// A dataset fetched as a whole file: rule packs, IOC feeds.
pub const MAX_DATASET: u64 = 512 * 1024 * 1024;
/// One page of a TAXII collection.
pub const MAX_TAXII_PAGE: u64 = 64 * 1024 * 1024;
/// MITRE's CWE catalog zip (a few MB).
pub const MAX_CWE: u64 = 64 * 1024 * 1024;
/// CISA KEV and FIRST EPSS (a few MB each).
pub const MAX_EXPLOIT: u64 = 256 * 1024 * 1024;
/// A published manifest or other small file.
pub const MAX_SMALL: u64 = 16 * 1024 * 1024;
/// One OSV ecosystem export, streamed to disk (Ubuntu's is about 920 MB).
pub const MAX_OSV: u64 = 4 * 1024 * 1024 * 1024;

/// A client that gives up connecting after 30 s and fails a request that
/// goes `read` without receiving a byte. Slow but live downloads continue.
pub fn client(read: Duration) -> reqwest::Client {
    builder().read_timeout(read).build().unwrap_or_default()
}

/// A client whose requests also fail after `total`, start to finish.
pub fn client_with_deadline(total: Duration) -> Result<reqwest::Client> {
    builder()
        .timeout(total)
        .build()
        .context("build HTTP client")
}

fn builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(30))
        .user_agent(concat!("exfil/", env!("CARGO_PKG_VERSION")))
}

/// GET `url` and fail on a non-success status.
pub async fn get(client: &reqwest::Client, url: &str) -> Result<reqwest::Response> {
    client
        .get(url)
        .send()
        .await
        .with_context(|| format!("GET {url}"))?
        .error_for_status()
        .with_context(|| format!("fetch {url}"))
}

/// A response body, read in full unless it runs past `max` bytes.
pub async fn read_capped(resp: reqwest::Response, max: u64, what: &str) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    stream_capped(resp, max, what, |chunk| {
        body.extend_from_slice(chunk);
        Ok(())
    })
    .await?;
    Ok(body)
}

/// Hand a response body to `sink` chunk by chunk, failing once it passes
/// `max` bytes. Returns how many bytes there were.
pub async fn stream_capped(
    mut resp: reqwest::Response,
    max: u64,
    what: &str,
    mut sink: impl FnMut(&[u8]) -> Result<()>,
) -> Result<u64> {
    let over = || anyhow::anyhow!("{what} is over {max} bytes");
    if resp.content_length().is_some_and(|n| n > max) {
        return Err(over());
    }
    let mut seen = 0u64;
    while let Some(chunk) = resp.chunk().await.with_context(|| format!("read {what}"))? {
        seen += chunk.len() as u64;
        if seen > max {
            return Err(over());
        }
        sink(&chunk)?;
    }
    Ok(seen)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Serve `body` once on a local port, with or without a Content-Length.
    fn serve(body: Vec<u8>, length: bool) -> String {
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", server.server_addr().to_ip().unwrap());
        std::thread::spawn(move || {
            if let Ok(req) = server.recv() {
                let len = length.then_some(body.len());
                let resp = tiny_http::Response::new(
                    tiny_http::StatusCode(200),
                    vec![],
                    std::io::Cursor::new(body),
                    len,
                    None,
                );
                let _ = req.respond(resp);
            }
        });
        url
    }

    #[tokio::test]
    async fn bodies_past_the_cap_are_refused() {
        let c = client(Duration::from_secs(10));
        for length in [true, false] {
            let url = serve(vec![b'x'; 1000], length);
            let err = read_capped(get(&c, &url).await.unwrap(), 999, "test body")
                .await
                .unwrap_err();
            assert!(err.to_string().contains("over 999 bytes"), "{err}");
            let url = serve(vec![b'x'; 1000], length);
            let body = read_capped(get(&c, &url).await.unwrap(), 1000, "test body")
                .await
                .unwrap();
            assert_eq!(body.len(), 1000);
        }
    }
}
