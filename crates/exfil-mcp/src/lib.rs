//! A [Model Context Protocol](https://modelcontextprotocol.io) server exposing
//! exfil to AI agents over stdio.
//!
//! It speaks JSON-RPC 2.0 with newline-delimited messages (MCP's stdio
//! transport), in both protocol eras: the legacy `initialize` handshake
//! (2024-11-05 to 2025-11-25) and the stateless 2026-07-28 protocol
//! (`server/discover`, a version in each request's `_meta`). Methods:
//! `initialize`, `ping`, `server/discover`, `tools/list`, `tools/call`,
//! `resources/list`, `resources/templates/list`, `resources/read`, `prompts/list`
//! and `prompts/get` (see [`resources`]). The tools are
//! exfil's whole surface — scanning, catalog management, post-scan passes, and
//! store maintenance as well as read-only queries over the findings graph — so
//! an agent can do anything the CLI can, driving the same library calls. See
//! [`tools`] for the catalog and [`ops`] for what each one runs.
//!
//! The protocol logic is a pure [`handle`] function (testable without any I/O);
//! [`serve`] is the thin stdio loop around it.
//!
//! # Rust notes
//!
//! Tool *failures* come back as `isError` content rather than JSON-RPC errors,
//! per the MCP convention: the agent is meant to read the message and adapt, so
//! it belongs in the result the model sees, not in the transport's error slot.
//! Only malformed protocol (an unknown method or tool, bad params, an
//! unsupported version) is a JSON-RPC error.

pub mod error;
pub mod ops;
pub mod output;
pub mod resources;
pub mod tools;

pub use ops::Ctx;

use anyhow::Result;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

/// The `initialize`-era protocol versions this server negotiates.
const LEGACY_VERSIONS: &[&str] = &["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"];

/// The stateless protocol version, where each request names its version.
const MODERN_VERSION: &str = "2026-07-28";

/// Every version this server speaks, newest first, as `server/discover` lists
/// them.
const SUPPORTED_VERSIONS: &[&str] = &[
    "2026-07-28",
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
];

/// How long a client may cache the tool list. It never changes while a
/// process runs, and is the same for every client.
pub(crate) const LIST_TTL_MS: u64 = 3_600_000;

const META_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
const META_CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";
const META_SERVER_INFO: &str = "io.modelcontextprotocol/serverInfo";

const METHOD_NOT_FOUND: i64 = -32601;
pub(crate) const INVALID_PARAMS: i64 = -32602;
const UNSUPPORTED_PROTOCOL_VERSION: i64 = -32022;

/// How exfil is meant to be used, sent to every client on connect.
pub fn instructions() -> &'static str {
    "exfil is an offline scanner for secrets, vulnerable dependencies, malware and \
misconfiguration. Every scan's findings are kept in a local store that the other tools read.
Usual flow: `scan` a target, then `search` its findings (worst first; scan's `next` gives the \
query), then `get` or `neighbors` on a finding's id, and `analyze` for a report in json, \
sarif, markdown or junit.
Query syntax (search, graph, analyze): field=value with rule, cwe, severity, path or run \
(e.g. severity=high, run=<name>); any other text matches rule names; empty means all.
Paging: search returns `limit` findings; pass `next_cursor` back as `cursor` with the same query.
A scan's `coverage.complete` false means it is not evidence that a target is clean. Read every \
entry in its `warnings`: each says what happened, and `remedy` names the call that fixes it.
If vulnerability data is missing or stale, call `pull` with the reference the warning names.
Findings carry `known_exploited` (CISA KEV) and `epss` when their CVE has them: rank by these.
Tools that reach the network: `scan` of a remote target (host:port, CIDR, URL, image), \
`pull`, `check_dns` and `check_whois`. Scan remote systems for authorized testing only.
Snippets are redacted. A snippet stored unredacted by a CLI `exfil scan --show-secrets` run is \
withheld from every result, and credentials and query values in indicator URLs are masked. \
Other indicators (emails, domains, IPs, hashes) are shown as found."
}

/// A JSON-RPC error reply.
pub(crate) struct RpcError {
    code: i64,
    message: String,
    data: Option<Value>,
}

impl RpcError {
    pub(crate) fn new(code: i64, message: impl Into<String>) -> Self {
        RpcError {
            code,
            message: message.into(),
            data: None,
        }
    }
}

/// This server's name, title and version.
fn server_info() -> Value {
    json!({ "name": "exfil", "title": "exfil", "version": env!("CARGO_PKG_VERSION") })
}

/// What this server offers.
fn capabilities() -> Value {
    json!({ "tools": {}, "resources": {}, "prompts": {} })
}

/// Handle one JSON-RPC request, returning the response value — or `None` for
/// notifications (requests without an `id`), which get no reply.
///
/// Each request is answered on its own merits: a legacy client's `initialize`
/// and a 2026-07-28 client's per-request `_meta` version are both honoured, and
/// nothing is remembered between requests.
pub async fn handle(ctx: &Ctx, req: &Value) -> Option<Value> {
    let id = req.get("id")?.clone();
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let params = req.get("params");

    let result = match check_version(params) {
        Err(e) => Err(e),
        Ok(()) => match method {
            "initialize" => Ok(initialize(params)),
            "ping" => Ok(json!({})),
            "server/discover" => Ok(json!({
                "supportedVersions": SUPPORTED_VERSIONS,
                "capabilities": capabilities(),
                "instructions": instructions(),
                "ttlMs": LIST_TTL_MS,
                "cacheScope": "public",
                "_meta": { META_SERVER_INFO: server_info() },
            })),
            "tools/list" => Ok(json!({
                "tools": tools::definitions(),
                "ttlMs": LIST_TTL_MS,
                "cacheScope": "public",
            })),
            "tools/call" => call_tool(ctx, params).await,
            "resources/list" => Ok(resources::list()),
            "resources/templates/list" => Ok(resources::templates()),
            "resources/read" => match params.and_then(|p| p.get("uri")).and_then(Value::as_str) {
                Some(uri) => resources::read(ctx, uri).await,
                None => Err(RpcError::new(INVALID_PARAMS, "missing uri")),
            },
            "prompts/list" => Ok(resources::prompts()),
            "prompts/get" => match params.and_then(|p| p.get("name")).and_then(Value::as_str) {
                Some(name) => resources::get_prompt(
                    name,
                    params
                        .and_then(|p| p.get("arguments"))
                        .unwrap_or(&Value::Null),
                ),
                None => Err(RpcError::new(INVALID_PARAMS, "missing prompt name")),
            },
            other => Err(RpcError::new(
                METHOD_NOT_FOUND,
                format!("unknown method {other:?}"),
            )),
        },
    };

    Some(match result {
        Ok(mut value) => {
            value["resultType"] = json!("complete");
            json!({ "jsonrpc": "2.0", "id": id, "result": value })
        }
        Err(e) => {
            let mut error = json!({ "code": e.code, "message": e.message });
            if let Some(data) = e.data {
                error["data"] = data;
            }
            json!({ "jsonrpc": "2.0", "id": id, "error": error })
        }
    })
}

/// A request naming a protocol version in `_meta` must name one this server
/// speaks, and a 2026-07-28 request must declare its client capabilities.
fn check_version(params: Option<&Value>) -> Result<(), RpcError> {
    let Some(meta) = params.and_then(|p| p.get("_meta")) else {
        return Ok(());
    };
    let Some(version) = meta.get(META_VERSION) else {
        return Ok(());
    };
    let requested = match version.as_str() {
        Some(v) if SUPPORTED_VERSIONS.contains(&v) => v,
        _ => {
            let requested = version
                .as_str()
                .map_or_else(|| version.to_string(), str::to_string);
            return Err(RpcError {
                code: UNSUPPORTED_PROTOCOL_VERSION,
                message: "unsupported protocol version".into(),
                data: Some(json!({ "supported": SUPPORTED_VERSIONS, "requested": requested })),
            });
        }
    };
    if requested == MODERN_VERSION && !meta.get(META_CAPABILITIES).is_some_and(Value::is_object) {
        return Err(RpcError::new(
            INVALID_PARAMS,
            format!("a {MODERN_VERSION} request must carry _meta[{META_CAPABILITIES:?}]"),
        ));
    }
    Ok(())
}

/// The legacy handshake: echo the client's version when it is one this server
/// speaks, otherwise offer the newest legacy version.
fn initialize(params: Option<&Value>) -> Value {
    let requested = params
        .and_then(|p| p.get("protocolVersion"))
        .and_then(Value::as_str)
        .filter(|v| LEGACY_VERSIONS.contains(v))
        .unwrap_or("2025-11-25");
    json!({
        "protocolVersion": requested,
        "capabilities": capabilities(),
        "serverInfo": server_info(),
        "instructions": instructions(),
    })
}

/// Dispatch a `tools/call` to the named tool, wrapping the output as MCP text
/// content. Tool errors, bad arguments included, are returned as typed
/// `isError` results, not JSON-RPC errors, so the agent sees and can fix them.
async fn call_tool(ctx: &Ctx, params: Option<&Value>) -> Result<Value, RpcError> {
    let params = params.ok_or_else(|| RpcError::new(INVALID_PARAMS, "missing params"))?;
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::new(INVALID_PARAMS, "missing tool name"))?;
    let args = params.get("arguments").cloned().unwrap_or(json!({}));

    // An unknown tool is a protocol-level mistake, not a failed operation.
    if !tools::exists(name) {
        return Err(RpcError::new(
            INVALID_PARAMS,
            format!("unknown tool {name:?}"),
        ));
    }

    let args = match tools::validate(name, &args) {
        Ok(args) => args,
        Err(e) => return Ok(e.to_result()),
    };
    Ok(match tools::dispatch(ctx, name, &args).await {
        Ok(data) => json!({
            "content": [{ "type": "text", "text": data.to_string() }],
            "structuredContent": data,
        }),
        Err(e) => e.to_result(),
    })
}

/// Serve the MCP protocol over stdio until stdin closes.
pub async fn serve(ctx: Ctx) -> Result<()> {
    serve_io(ctx, tokio::io::stdin(), tokio::io::stdout()).await
}

/// The stdio loop, generic over its reader and writer so it can be driven from
/// a test with in-memory pipes. Each input line is one JSON-RPC message; each
/// response is written as one line. Blank and malformed lines are skipped.
async fn serve_io<R, W>(ctx: Ctx, reader: R, mut writer: W) -> Result<()>
where
    R: tokio::io::AsyncRead + Unpin,
    W: AsyncWriteExt + Unpin,
{
    let mut lines = BufReader::new(reader).lines();
    while let Some(line) = lines.next_line().await? {
        if line.trim().is_empty() {
            continue;
        }
        let req: Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(_) => continue, // ignore malformed lines
        };
        if let Some(resp) = handle(&ctx, &req).await {
            let mut s = serde_json::to_string(&resp)?;
            s.push('\n');
            writer.write_all(s.as_bytes()).await?;
            writer.flush().await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    use exfil_core::{FileMeta, Match, Severity, Snippet};
    use exfil_store::Store;

    fn meta(hash: &str, path: &str) -> FileMeta {
        FileMeta {
            path: path.into(),
            abs: path.into(),
            host: "h".into(),
            mode: 0,
            uid: 0,
            gid: 0,
            user: String::new(),
            group: String::new(),
            size: 1,
            mtime: String::new(),
            hash: hash.into(),
        }
    }

    fn finding(rule: &str, path: &str) -> Match {
        Match {
            rule: rule.into(),
            path: path.into(),
            line: 1,
            col: 1,
            snippet: Snippet::verbatim("hit"),
            severity: Some(Severity::High),
            cwe: Some("CWE-798".into()),
            cve: None,
            known_exploited: None,
            epss: None,
        }
    }

    /// Point the catalog at a temp directory for this test process, once, so no
    /// test reads or writes the user's real catalog (several add and remove
    /// datasets and feeds).
    fn isolate_catalog() {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            let dir =
                std::env::temp_dir().join(format!("exfil-mcp-catalog-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::env::set_var("EXFIL_CATALOG_DIR", &dir);
        });
    }

    /// A context over a fresh store seeded with one finding. The config path
    /// points at a written file and the catalog at a temp directory, so no
    /// test touches the user's real config or catalog.
    async fn ctx_with_finding() -> (Ctx, std::path::PathBuf) {
        isolate_catalog();
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let base = std::env::temp_dir().join(format!(
            "exfil-mcp-{}-{}",
            std::process::id(),
            N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let store_dir = base.join("store");

        let store = Store::open_findings(&store_dir).await.unwrap();
        store.upsert_file(&meta("aaa", "a.env")).await.unwrap();
        store
            .add_finding(&finding("aws-key", "a.env"), "aaa")
            .await
            .unwrap();
        drop(store);

        let config = base.join("config.toml");
        std::fs::write(&config, "store = \".exfil\"\n").unwrap();
        let ctx = Ctx {
            store_dir,
            config: Some(config),
        };
        (ctx, base)
    }

    /// Call a tool and return its text content.
    async fn call(ctx: &Ctx, name: &str, args: Value) -> Value {
        handle(
            ctx,
            &json!({"jsonrpc":"2.0","id":1,"method":"tools/call",
                    "params":{"name":name,"arguments":args}}),
        )
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn initialize_and_tools_list() {
        let (ctx, base) = ctx_with_finding().await;

        let init = handle(&ctx, &json!({"jsonrpc":"2.0","id":1,"method":"initialize"}))
            .await
            .unwrap();
        assert_eq!(init["result"]["serverInfo"]["name"], "exfil");
        assert_eq!(init["result"]["protocolVersion"], "2025-11-25");

        let list = handle(&ctx, &json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}))
            .await
            .unwrap();
        let names: Vec<&str> = list["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        // The graph queries, and the wider surface beyond them.
        for expected in ["search", "graph", "scan", "rules", "pull", "gc", "clean"] {
            assert!(names.contains(&expected), "missing {expected}: {names:?}");
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn tools_call_search_and_graph() {
        let (ctx, base) = ctx_with_finding().await;

        let search = call(&ctx, "search", json!({"query": ""})).await;
        let sc = &search["result"]["structuredContent"];
        assert_eq!(sc["total"], json!(1), "{search}");
        assert_eq!(sc["findings"][0]["rule"], "aws-key");

        let graph = call(&ctx, "graph", json!({})).await;
        let gtext = graph["result"]["content"][0]["text"].as_str().unwrap();
        assert!(gtext.contains("\"nodes\""));

        let _ = std::fs::remove_dir_all(&base);
    }

    async fn rpc(ctx: &Ctx, method: &str, params: Value) -> Value {
        handle(
            ctx,
            &json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}),
        )
        .await
        .unwrap()
    }

    fn modern_meta() -> Value {
        json!({"io.modelcontextprotocol/protocolVersion": "2026-07-28",
               "io.modelcontextprotocol/clientCapabilities": {}})
    }

    const SUPPORTED: [&str; 5] = [
        "2026-07-28",
        "2025-11-25",
        "2025-06-18",
        "2025-03-26",
        "2024-11-05",
    ];

    #[tokio::test]
    async fn initialize_negotiates_legacy_versions() {
        let (ctx, base) = ctx_with_finding().await;
        for v in ["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"] {
            let r = rpc(&ctx, "initialize", json!({"protocolVersion": v})).await;
            assert_eq!(r["result"]["protocolVersion"], v);
        }
        let r = rpc(&ctx, "initialize", json!({"protocolVersion": "1999-01-01"})).await;
        assert_eq!(r["result"]["protocolVersion"], "2025-11-25");
        let r = handle(
            &ctx,
            &json!({"jsonrpc": "2.0", "id": 1, "method": "initialize"}),
        )
        .await
        .unwrap();
        let r = &r["result"];
        assert_eq!(r["protocolVersion"], "2025-11-25");
        assert_eq!(r["instructions"], instructions());
        assert_eq!(r["serverInfo"]["title"], "exfil");
        assert_eq!(r["resultType"], "complete");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn discover_describes_the_server() {
        let (ctx, base) = ctx_with_finding().await;
        let r = rpc(&ctx, "server/discover", json!({})).await;
        let r = &r["result"];
        assert_eq!(r["supportedVersions"], json!(SUPPORTED));
        assert_eq!(r["cacheScope"], "public");
        assert_eq!(r["ttlMs"], json!(3_600_000));
        assert_eq!(
            r["_meta"]["io.modelcontextprotocol/serverInfo"]["name"],
            "exfil"
        );
        assert!(!r["instructions"].as_str().unwrap().is_empty());
        assert_eq!(r["resultType"], "complete");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn modern_requests_need_a_known_version_and_capabilities() {
        let (ctx, base) = ctx_with_finding().await;
        let r = rpc(
            &ctx,
            "tools/list",
            json!({"_meta": {"io.modelcontextprotocol/protocolVersion": "2030-01-01",
                             "io.modelcontextprotocol/clientCapabilities": {}}}),
        )
        .await;
        assert_eq!(r["error"]["code"], -32022, "{r}");
        assert_eq!(r["error"]["data"]["requested"], "2030-01-01");
        assert_eq!(r["error"]["data"]["supported"], json!(SUPPORTED));

        let r = rpc(
            &ctx,
            "tools/list",
            json!({"_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}}),
        )
        .await;
        assert_eq!(r["error"]["code"], -32602, "{r}");

        let r = rpc(
            &ctx,
            "tools/call",
            json!({"name": "search", "arguments": {"query": ""}, "_meta": modern_meta()}),
        )
        .await;
        assert_eq!(r["result"]["resultType"], "complete", "{r}");
        assert!(r["result"].get("isError").is_none(), "{r}");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn non_string_meta_version_is_unsupported() {
        let (ctx, base) = ctx_with_finding().await;
        let r = rpc(
            &ctx,
            "tools/list",
            json!({"_meta": {"io.modelcontextprotocol/protocolVersion": 20260728}}),
        )
        .await;
        assert_eq!(r["error"]["code"], -32022, "{r}");
        assert_eq!(r["error"]["data"]["requested"], "20260728");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn unknown_method_is_method_not_found() {
        let (ctx, base) = ctx_with_finding().await;
        let r = rpc(&ctx, "nope", json!({})).await;
        assert_eq!(r["error"]["code"], -32601, "{r}");
        assert!(r["error"]["message"]
            .as_str()
            .unwrap()
            .contains("unknown method"));

        // A notification (no id) gets no response.
        let none = handle(
            &ctx,
            &json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        )
        .await;
        assert!(none.is_none());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn malformed_tools_call_is_invalid_params() {
        let (ctx, base) = ctx_with_finding().await;
        let r = handle(
            &ctx,
            &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call"}),
        )
        .await
        .unwrap();
        assert_eq!(r["error"]["code"], -32602, "{r}");
        let r = rpc(&ctx, "tools/call", json!({"name": 7})).await;
        assert_eq!(r["error"]["code"], -32602, "{r}");
        let r = rpc(&ctx, "tools/call", json!({"name": "frobnicate"})).await;
        assert_eq!(r["error"]["code"], -32602, "{r}");
        assert!(r["error"]["message"]
            .as_str()
            .unwrap()
            .contains("unknown tool"));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn ping_and_every_result_carry_result_type() {
        let (ctx, base) = ctx_with_finding().await;
        let r = rpc(&ctx, "ping", json!({})).await;
        assert_eq!(r["result"], json!({"resultType": "complete"}));
        let r = rpc(&ctx, "tools/list", json!({})).await;
        assert_eq!(r["result"]["cacheScope"], "public");
        assert_eq!(r["result"]["ttlMs"], json!(3_600_000));
        assert_eq!(r["result"]["resultType"], "complete");
        let r = call(&ctx, "search", json!({"query": "bogus=1"})).await;
        assert_eq!(r["result"]["isError"], json!(true));
        assert_eq!(r["result"]["resultType"], "complete");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn instructions_state_the_withholding_rule() {
        assert!(instructions().contains("--show-secrets"));
        assert!(instructions().contains("withheld"));
    }

    #[tokio::test]
    async fn no_mcp_output_carries_an_unredacted_snippet() {
        let (ctx, base) = ctx_with_finding().await;
        seed(&ctx, "zzz", "token=SEEDED-VALUE-123", false).await;
        let store = Store::open_findings(&ctx.store_dir).await.unwrap();
        // An indicator URL carrying credentials and a token in its query.
        store
            .upsert_indicators(
                "zzz",
                &json!({"emails": [], "domains": [], "ips": [], "hashes": [],
                        "urls": ["https://u:SEEDED-VALUE-123@h.example/p?token=SEEDED-VALUE-123"]}),
            )
            .await
            .unwrap();
        let id = store
            .search_stored("")
            .await
            .unwrap()
            .into_iter()
            .find(|f| f.m.rule == "rule-zzz")
            .unwrap()
            .id;
        drop(store);

        let mut replies = vec![
            ("search", call(&ctx, "search", json!({})).await),
            ("get", call(&ctx, "get", json!({"id": id})).await),
            ("graph", call(&ctx, "graph", json!({})).await),
            (
                "neighbors",
                call(&ctx, "neighbors", json!({"id": id})).await,
            ),
            (
                "neighbors file",
                call(&ctx, "neighbors", json!({"id": "file:zzz"})).await,
            ),
            ("export", call(&ctx, "export", json!({})).await),
            (
                "get indicators",
                call(&ctx, "get", json!({"id": "indicators:zzz"})).await,
            ),
            (
                "resource finding",
                rpc(
                    &ctx,
                    "resources/read",
                    json!({"uri": format!("exfil://finding/{id}")}),
                )
                .await,
            ),
        ];
        for format in ["text", "json", "markdown", "junit", "sarif"] {
            replies.push((
                "analyze",
                call(&ctx, "analyze", json!({"format": format})).await,
            ));
        }
        for (tool, reply) in &replies {
            assert!(reply.get("result").is_some(), "{tool}: {reply}");
            assert!(
                !reply.to_string().contains("SEEDED-VALUE-123"),
                "{tool} leaked: {reply}"
            );
        }
        assert!(replies[0].1.to_string().contains(output::WITHHELD));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn instructions_cover_the_usual_flow() {
        let text = instructions();
        for word in [
            "offline",
            "secrets",
            "vulnerable dependencies",
            "local store",
            "not evidence",
            "authorized",
            "redacted",
            "field=value",
            "scan",
            "search",
            "get",
            "neighbors",
            "analyze",
            "pull",
            "check_dns",
            "check_whois",
            "cursor",
            "coverage",
            "warnings",
            "withheld",
        ] {
            assert!(text.contains(word), "instructions lack {word:?}");
        }
        assert!(text.lines().count() <= 20, "{} lines", text.lines().count());
    }

    #[tokio::test]
    async fn tools_call_analyze_renders_report() {
        let (ctx, base) = ctx_with_finding().await;
        let resp = call(&ctx, "analyze", json!({})).await;
        let text = resp["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("finding(s)"), "{text}");
        assert!(text.contains("risk score"), "{text}");

        // A named format is honored.
        let sarif = call(&ctx, "analyze", json!({"format": "sarif"})).await;
        let stext = sarif["result"]["content"][0]["text"].as_str().unwrap();
        assert!(stext.contains("\"version\""), "{stext}");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn tool_failure_is_a_typed_error() {
        let (ctx, base) = ctx_with_finding().await;
        let resp = call(&ctx, "search", json!({"query": "bogus=1"})).await;
        let r = &resp["result"];
        assert_eq!(r["isError"], json!(true), "{resp}");
        assert_eq!(r["structuredContent"]["error"]["kind"], "failed");
        assert!(r["structuredContent"]["error"]["message"]
            .as_str()
            .unwrap()
            .contains("bogus"));
        // The text block is the same JSON.
        let text: Value = serde_json::from_str(r["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(text, r["structuredContent"]);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn bad_argument_comes_back_as_invalid_argument() {
        let (ctx, base) = ctx_with_finding().await;
        let resp = call(&ctx, "scan", json!({"path": "/x"})).await;
        let r = &resp["result"];
        assert_eq!(r["isError"], json!(true), "{resp}");
        assert_eq!(r["structuredContent"]["error"]["kind"], "invalid_argument");
        assert_eq!(r["structuredContent"]["error"]["field"], "path");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// The id of the first stored finding, worst first.
    async fn first_id(ctx: &Ctx) -> String {
        let store = Store::open_findings(&ctx.store_dir).await.unwrap();
        let id = store.search_stored("").await.unwrap()[0].id.clone();
        drop(store);
        id
    }

    /// Assert `structured` conforms to `tool`'s published `outputSchema`.
    fn assert_conforms(tool: &str, structured: &Value) {
        let defs = tools::definitions();
        let schema = defs
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["name"] == tool)
            .unwrap()["outputSchema"]
            .clone();
        assert!(schema.is_object(), "{tool} has no outputSchema");
        let validator = jsonschema::validator_for(&schema).unwrap();
        let errors: Vec<String> = validator
            .iter_errors(structured)
            .map(|e| e.to_string())
            .collect();
        assert!(errors.is_empty(), "{tool}: {errors:?}\n{structured}");
    }

    #[tokio::test]
    async fn get_is_typed_and_conforms() {
        let (ctx, base) = ctx_with_finding().await;
        let id = first_id(&ctx).await;
        let r = call(&ctx, "get", json!({"id": id})).await;
        let sc = &r["result"]["structuredContent"];
        assert_eq!(sc["id"], json!(id), "{r}");
        assert_eq!(sc["record"]["rule"], "aws-key");
        // Seeded through add_finding, so it reads as unredacted and is withheld.
        assert_eq!(sc["record"]["snippet"], output::WITHHELD);
        let text: Value =
            serde_json::from_str(r["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(&text, sc);
        assert_conforms("get", sc);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn missing_record_is_not_found_and_conforms() {
        let (ctx, base) = ctx_with_finding().await;
        let r = call(&ctx, "get", json!({"id": "finding:nope"})).await;
        assert_eq!(
            r["result"]["structuredContent"]["error"]["kind"], "not_found",
            "{r}"
        );
        assert_conforms("get", &r["result"]["structuredContent"]);
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Store one finding in its own file through the scan write path.
    async fn seed(ctx: &Ctx, hash: &str, snippet: &str, redacted: bool) {
        let store = Store::open_findings(&ctx.store_dir).await.unwrap();
        let path = format!("{hash}.env");
        let mut m = finding(&format!("rule-{hash}"), &path);
        m.snippet = Snippet::verbatim(snippet);
        store
            .write_file(&exfil_store::FileWrite {
                meta: &meta(hash, &path),
                matches: &[m],
                ast: None,
                indicators: None,
                contained_in: None,
                redacted,
                ruleset: "",
            })
            .await
            .unwrap();
        drop(store);
    }

    #[tokio::test]
    async fn search_is_typed_paged_and_round_trips_to_get() {
        let (ctx, base) = ctx_with_finding().await;
        seed(&ctx, "bbb", "masked", true).await;
        seed(&ctx, "ccc", "masked", true).await;

        let p1 = call(&ctx, "search", json!({"query": "", "limit": 2})).await;
        let sc = &p1["result"]["structuredContent"];
        assert_eq!(
            (sc["total"].clone(), sc["returned"].clone()),
            (json!(3), json!(2)),
            "{p1}"
        );
        assert_conforms("search", sc);
        let cursor = sc["next_cursor"].as_str().unwrap();
        let p2 = call(
            &ctx,
            "search",
            json!({"query": "", "limit": 2, "cursor": cursor}),
        )
        .await;
        let sc2 = &p2["result"]["structuredContent"];
        assert_eq!(sc2["returned"], json!(1), "{p2}");
        assert!(sc2.get("next_cursor").is_none());
        assert_conforms("search", sc2);

        let id = sc["findings"][0]["id"].as_str().unwrap();
        let got = call(&ctx, "get", json!({"id": id})).await;
        assert_eq!(got["result"]["structuredContent"]["id"], json!(id));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn paging_edges() {
        let (ctx, base) = ctx_with_finding().await;
        seed(&ctx, "bbb", "masked", true).await;
        seed(&ctx, "ccc", "masked", true).await;
        let all = call(&ctx, "search", json!({"limit": 3})).await;
        assert!(all["result"]["structuredContent"]
            .get("next_cursor")
            .is_none());

        let past = output::encode_cursor(10, "");
        let r = call(&ctx, "search", json!({"cursor": past})).await;
        let sc = &r["result"]["structuredContent"];
        assert_eq!(sc["findings"], json!([]), "{r}");
        assert_eq!(
            (sc["returned"].clone(), sc["total"].clone()),
            (json!(0), json!(3))
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn bad_cursor_is_invalid_argument() {
        let (ctx, base) = ctx_with_finding().await;
        let other_query = output::encode_cursor(0, "rule=aws");
        for c in ["zz", "abc", "ff", other_query.as_str()] {
            let r = call(&ctx, "search", json!({"query": "", "cursor": c})).await;
            let e = &r["result"]["structuredContent"]["error"];
            assert_eq!(e["kind"], "invalid_argument", "{c}: {r}");
            assert_eq!(e["field"], "cursor", "{c}");
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn search_withholds_unredacted_and_shows_redacted() {
        let (ctx, base) = ctx_with_finding().await;
        seed(&ctx, "bbb", "shown-masked", true).await;
        seed(&ctx, "ccc", "stored-in-the-clear", false).await;
        let r = call(&ctx, "search", json!({})).await;
        let findings = r["result"]["structuredContent"]["findings"]
            .as_array()
            .unwrap()
            .clone();
        let snippet =
            |rule: &str| findings.iter().find(|f| f["rule"] == rule).unwrap()["snippet"].clone();
        assert_eq!(snippet("rule-bbb"), "shown-masked");
        assert_eq!(snippet("rule-ccc"), output::WITHHELD);
        assert!(!r.to_string().contains("stored-in-the-clear"));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn stats_is_typed() {
        let (ctx, base) = ctx_with_finding().await;
        let r = call(&ctx, "stats", json!({})).await;
        let sc = &r["result"]["structuredContent"];
        assert_eq!(sc["findings"], json!(1), "{r}");
        assert_eq!(sc["files"], json!(1));
        assert_eq!(sc["by_severity"]["high"], json!(1));
        assert_eq!(sc["by_severity"]["unrated"], json!(0));
        assert_conforms("stats", sc);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn analyze_report_is_an_object_for_json_and_sarif() {
        let (ctx, base) = ctx_with_finding().await;
        for format in ["json", "sarif"] {
            let r = call(&ctx, "analyze", json!({"format": format})).await;
            let sc = &r["result"]["structuredContent"];
            assert_eq!(sc["format"], format, "{r}");
            assert!(sc["report"].is_object(), "{format}: {r}");
            assert_conforms("analyze", sc);
        }
        let r = call(&ctx, "analyze", json!({})).await;
        let sc = &r["result"]["structuredContent"];
        assert_eq!(sc["format"], "text");
        assert!(sc["report"].as_str().unwrap().contains("risk score"), "{r}");
        assert_conforms("analyze", sc);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn rules_are_typed_and_limited() {
        let (ctx, base) = ctx_with_finding().await;
        let r = call(&ctx, "rules", json!({"filter": "aws"})).await;
        let sc = &r["result"]["structuredContent"];
        let rule = sc["rules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["name"] == "aws-access-key-id")
            .unwrap_or_else(|| panic!("{r}"))
            .clone();
        assert_eq!(rule["dataset"], "builtin");
        assert_conforms("rules", sc);
        let r = call(&ctx, "rules", json!({"limit": 1})).await;
        let sc = &r["result"]["structuredContent"];
        assert_eq!(sc["returned"], json!(1));
        assert!(sc["total"].as_u64().unwrap() > 1);
        assert_conforms("rules", sc);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn cwe_missing_names_the_pull_that_fixes_it() {
        // These tests share the user's catalog, which may or may not hold CWE
        // data; an id no catalog has is missing either way.
        let (ctx, base) = ctx_with_finding().await;
        let r = call(&ctx, "cwe", json!({"id": "99999999"})).await;
        let e = &r["result"]["structuredContent"]["error"];
        assert!(e["kind"] == "not_found" || e["kind"] == "not_ready", "{r}");
        assert!(e["hint"].as_str().unwrap().contains("mitre://cwe"), "{r}");
        assert_conforms("cwe", &r["result"]["structuredContent"]);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn cwe_missing_is_not_ready_only_when_the_catalog_is_empty() {
        assert_eq!(
            ops::cwe_missing("CWE-1", true).kind,
            error::ErrorKind::NotReady
        );
        assert_eq!(
            ops::cwe_missing("CWE-1", false).kind,
            error::ErrorKind::NotFound
        );
    }

    #[tokio::test]
    async fn datasets_is_a_typed_list() {
        let (ctx, base) = ctx_with_finding().await;
        let r = call(&ctx, "datasets", json!({})).await;
        let sc = &r["result"]["structuredContent"];
        assert!(sc["datasets"].is_array(), "{r}");
        assert_conforms("datasets", sc);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn graph_neighbors_and_export_are_typed() {
        let (ctx, base) = ctx_with_finding().await;
        let id = first_id(&ctx).await;

        let r = call(&ctx, "graph", json!({})).await;
        let sc = &r["result"]["structuredContent"];
        let nodes = sc["nodes"].as_array().expect("nodes");
        assert!(nodes.iter().any(|n| n["kind"] == "finding"), "{r}");
        assert!(
            sc["edges"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["rel"] == "in_file"),
            "{r}"
        );
        assert_conforms("graph", sc);

        let r = call(&ctx, "neighbors", json!({"id": id})).await;
        let sc = &r["result"]["structuredContent"];
        assert_eq!(sc["id"], json!(id), "{r}");
        assert_eq!(sc["neighbors"][0]["kind"], "file", "{r}");
        assert_conforms("neighbors", sc);

        let r = call(&ctx, "export", json!({})).await;
        let sc = &r["result"]["structuredContent"];
        assert!(sc["snapshot"]["tables"].is_object(), "{r}");
        assert_conforms("export", sc);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn catalog_reads_are_typed() {
        let (ctx, base) = ctx_with_finding().await;

        let r = call(&ctx, "feeds", json!({})).await;
        assert!(r["result"]["structuredContent"]["feeds"].is_array(), "{r}");
        assert_conforms("feeds", &r["result"]["structuredContent"]);

        let r = call(&ctx, "sources", json!({})).await;
        let sc = &r["result"]["structuredContent"];
        assert!(
            sc["sources"]
                .as_array()
                .unwrap()
                .iter()
                .any(|s| s["name"] == "builtin"),
            "{r}"
        );
        assert_conforms("sources", sc);

        let r = call(&ctx, "plugin_settings", json!({"plugin": "web"})).await;
        let sc = &r["result"]["structuredContent"];
        assert_eq!(sc["plugin"], "web", "{r}");
        assert!(sc["settings"].is_array(), "{r}");
        assert_conforms("plugin_settings", sc);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn config_masks_secrets() {
        let (ctx, base) = ctx_with_finding().await;
        std::fs::write(
            ctx.config.as_ref().unwrap(),
            "store = \".exfil\"\n[database]\nendpoint = \"ws://x\"\npassword = \"hunter2-db\"\n[plugins.web]\napi-token = \"tok-abc\"\n",
        )
        .unwrap();
        let r = call(&ctx, "config", json!({})).await;
        let all = r.to_string();
        assert!(!all.contains("hunter2-db"), "{r}");
        assert!(!all.contains("tok-abc"), "{r}");
        let sc = &r["result"]["structuredContent"];
        let contents = sc["contents"].as_str().expect("contents");
        assert!(contents.contains("password = \"••••\""), "{contents}");
        assert!(contents.contains("endpoint = \"ws://x\""), "{contents}");
        assert!(
            sc["path"]
                .as_str()
                .is_some_and(|p| p.ends_with("config.toml")),
            "{r}"
        );
        assert_conforms("config", sc);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn runs_are_typed() {
        let (ctx, base) = ctx_with_finding().await;
        let tree = base.join("tree");
        std::fs::create_dir_all(&tree).unwrap();
        std::fs::write(tree.join("notes.txt"), "nothing here\n").unwrap();
        let r = call(
            &ctx,
            "scan",
            json!({"target": tree.to_str().unwrap(), "name": "r1"}),
        )
        .await;
        assert!(r["result"]["structuredContent"]["run"].is_string(), "{r}");

        let r = call(&ctx, "run_list", json!({})).await;
        let sc = &r["result"]["structuredContent"];
        assert!(
            sc["runs"]
                .as_array()
                .unwrap()
                .iter()
                .any(|x| x["name"] == "r1"),
            "{r}"
        );
        assert_conforms("run_list", sc);

        let r = call(&ctx, "run_get", json!({"name": "r1"})).await;
        let sc = &r["result"]["structuredContent"];
        assert_eq!(sc["name"], "r1", "{r}");
        assert_conforms("run_get", sc);

        let r = call(&ctx, "run_get", json!({"name": "nope"})).await;
        let sc = &r["result"]["structuredContent"];
        assert_eq!(sc["error"]["kind"], "not_found", "{r}");
        assert_conforms("run_get", sc);

        let r = call(&ctx, "run_remove", json!({"name": "r1"})).await;
        let sc = &r["result"]["structuredContent"];
        assert_eq!(sc["changed"], json!(true), "{r}");
        assert_eq!(sc["removed"], json!(1), "{r}");
        assert_conforms("run_remove", sc);
        let r = call(&ctx, "run_remove", json!({"name": "r1"})).await;
        let sc = &r["result"]["structuredContent"];
        assert_eq!(sc["changed"], json!(false), "{r}");
        assert!(r["result"].get("isError").is_none(), "{r}");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn model_tools_say_not_ready_without_data() {
        let (ctx, base) = ctx_with_finding().await;
        // One file, and it carries a finding: one class only.
        let r = call(&ctx, "train", json!({})).await;
        let sc = &r["result"]["structuredContent"];
        assert_eq!(sc["error"]["kind"], "not_ready", "{r}");
        assert!(
            sc["error"]["hint"].as_str().is_some_and(|h| !h.is_empty()),
            "{r}"
        );
        assert_conforms("train", sc);

        let r = call(&ctx, "model_eval", json!({})).await;
        let sc = &r["result"]["structuredContent"];
        assert_eq!(sc["error"]["kind"], "not_ready", "{r}");
        assert_conforms("model_eval", sc);

        // The catalog is the user's own and may hold a model: either answer
        // must conform, and the missing-model error is pinned below.
        for (tool, args) in [
            ("model_get", json!({})),
            ("model_score", json!({"path": "a/b.env"})),
        ] {
            let r = call(&ctx, tool, args).await;
            assert_conforms(tool, &r["result"]["structuredContent"]);
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn no_model_names_train() {
        let e = ops::no_model();
        assert_eq!(e.kind, error::ErrorKind::NotReady);
        assert_eq!(e.hint.as_deref(), Some("call train first"));
    }

    #[tokio::test]
    async fn model_list_is_a_typed_list() {
        let (ctx, base) = ctx_with_finding().await;
        let r = call(&ctx, "model_list", json!({})).await;
        let sc = &r["result"]["structuredContent"];
        assert!(sc["models"].is_array(), "{r}");
        assert_conforms("model_list", sc);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn removals_are_idempotent() {
        let (ctx, base) = ctx_with_finding().await;
        // The catalog is the user's own: a name no one would choose, removed
        // again below.
        let feed = format!("exfil-test-feed-{}", std::process::id());
        let r = call(
            &ctx,
            "feed_add",
            json!({"name": feed, "url": "https://x.example"}),
        )
        .await;
        assert_eq!(
            r["result"]["structuredContent"]["changed"],
            json!(true),
            "{r}"
        );
        assert_conforms("feed_add", &r["result"]["structuredContent"]);
        for expect in [true, false] {
            let r = call(&ctx, "feed_rm", json!({"name": feed})).await;
            let sc = &r["result"]["structuredContent"];
            assert_eq!(sc["changed"], json!(expect), "{r}");
            assert!(r["result"].get("isError").is_none(), "{r}");
            assert_conforms("feed_rm", sc);
        }
        let r = call(&ctx, "dataset_rm", json!({"name": feed})).await;
        assert_eq!(
            r["result"]["structuredContent"]["changed"],
            json!(false),
            "{r}"
        );
        assert_conforms("dataset_rm", &r["result"]["structuredContent"]);
        for expect in [1, 0] {
            let r = call(&ctx, "clean", json!({})).await;
            let sc = &r["result"]["structuredContent"];
            assert_eq!(sc["removed"], json!(expect), "{r}");
            assert_conforms("clean", sc);
        }
        assert!(!ctx.store_dir.exists());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn plugin_set_names_the_bad_argument() {
        let (ctx, base) = ctx_with_finding().await;
        for (tool, args, field) in [
            (
                "plugin_set",
                json!({"plugin": "web", "key": "nope", "value": "1"}),
                "key",
            ),
            (
                "plugin_set",
                json!({"plugin": "nope", "key": "max-pages", "value": "1"}),
                "plugin",
            ),
            (
                "plugin_set",
                json!({"plugin": "web", "key": "max-pages", "value": "99999"}),
                "value",
            ),
            ("plugin_remove", json!({"plugin": "nope"}), "plugin"),
        ] {
            let r = call(&ctx, tool, args).await;
            let sc = &r["result"]["structuredContent"];
            assert_eq!(sc["error"]["kind"], "invalid_argument", "{r}");
            assert_eq!(sc["error"]["field"], field, "{r}");
            assert_conforms(tool, sc);
        }
        let r = call(
            &ctx,
            "plugin_set",
            json!({"plugin": "web", "key": "max-pages", "value": "99999"}),
        )
        .await;
        let msg = r["result"]["structuredContent"]["error"]["message"]
            .as_str()
            .unwrap();
        assert!(msg.contains("out of range"), "{msg}");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn passes_report_counts() {
        let (ctx, base) = ctx_with_finding().await;
        let r = call(&ctx, "normalize", json!({})).await;
        let sc = &r["result"]["structuredContent"];
        assert_eq!(sc["count"], json!(1), "{r}");
        assert_eq!(sc["changed"], json!(true), "{r}");
        assert_conforms("normalize", sc);
        let r = call(&ctx, "gc", json!({})).await;
        assert!(r["result"]["structuredContent"]["findings"].is_u64(), "{r}");
        assert_conforms("gc", &r["result"]["structuredContent"]);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn pull_reports_per_dataset() {
        let (ctx, base) = ctx_with_finding().await;
        let r = call(&ctx, "pull", json!({"reference": "browser://firefox"})).await;
        assert!(r["result"].get("isError").is_none(), "{r}");
        let sc = &r["result"]["structuredContent"];
        assert_eq!(sc["datasets"][0]["reference"], "browser://firefox", "{r}");
        assert_eq!(sc["datasets"][0]["ok"], json!(false), "{r}");
        assert!(
            sc["datasets"][0]["message"]
                .as_str()
                .unwrap()
                .contains("browser://chrome"),
            "{r}"
        );
        assert_conforms("pull", sc);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn every_tool_publishes_an_output_schema() {
        let defs = tools::definitions();
        let tools = defs.as_array().unwrap();
        assert_eq!(tools.len(), 36);
        for t in tools {
            assert_eq!(t["outputSchema"]["type"], "object", "{}", t["name"]);
        }
    }

    /// Read a resource and return the reply's `result`.
    async fn read(ctx: &Ctx, uri: &str) -> Value {
        rpc(ctx, "resources/read", json!({"uri": uri})).await
    }

    #[tokio::test]
    async fn resources_are_listed_and_readable() {
        let (ctx, base) = ctx_with_finding().await;
        let r = rpc(&ctx, "resources/list", json!({})).await;
        let uris: Vec<&str> = r["result"]["resources"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x["uri"].as_str().unwrap())
            .collect();
        assert!(uris.contains(&"exfil://docs/query-syntax"), "{r}");
        assert!(uris.contains(&"exfil://rules"), "{r}");
        assert_eq!(r["result"]["cacheScope"], "public");
        assert_eq!(r["result"]["ttlMs"], json!(3_600_000));

        let r = rpc(&ctx, "resources/templates/list", json!({})).await;
        let templates: Vec<&str> = r["result"]["resourceTemplates"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x["uriTemplate"].as_str().unwrap())
            .collect();
        assert_eq!(
            templates,
            ["exfil://finding/{id}", "exfil://run/{name}"],
            "{r}"
        );
        assert_eq!(r["result"]["cacheScope"], "public");

        let r = read(&ctx, "exfil://docs/query-syntax").await;
        let c = &r["result"]["contents"][0];
        assert_eq!(c["mimeType"], "text/markdown", "{r}");
        assert!(c["text"].as_str().unwrap().contains("run="), "{r}");
        assert_eq!(r["result"]["cacheScope"], "public");

        let r = read(&ctx, "exfil://rules").await;
        let rules: Value =
            serde_json::from_str(r["result"]["contents"][0]["text"].as_str().unwrap()).unwrap();
        assert!(
            rules["rules"].as_array().is_some_and(|x| !x.is_empty()),
            "{r}"
        );

        let id = first_id(&ctx).await;
        let r = read(&ctx, &format!("exfil://finding/{id}")).await;
        let c = &r["result"]["contents"][0];
        assert_eq!(c["mimeType"], "application/json", "{r}");
        let rec: Value = serde_json::from_str(c["text"].as_str().unwrap()).unwrap();
        assert_eq!(rec["record"]["rule"], "aws-key", "{r}");
        assert_eq!(rec["record"]["snippet"], output::WITHHELD, "{r}");
        assert_eq!(r["result"]["ttlMs"], json!(0));
        assert_eq!(r["result"]["cacheScope"], "private");
        // A bare key gets its table.
        let key = id.strip_prefix("finding:").unwrap();
        let r = read(&ctx, &format!("exfil://finding/{key}")).await;
        assert!(r["result"]["contents"].is_array(), "{r}");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn resource_ids_may_be_percent_encoded() {
        let (ctx, base) = ctx_with_finding().await;
        let id = first_id(&ctx).await;
        let r = read(&ctx, &format!("exfil://finding/{}", id.replace(':', "%3A"))).await;
        let text = r["result"]["contents"][0]["text"]
            .as_str()
            .unwrap_or_else(|| panic!("{r}"));
        assert!(text.contains("aws-key"), "{r}");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn stored_urls_are_masked_in_feeds_and_pull() {
        let (ctx, base) = ctx_with_finding().await;
        let feed = format!("exfil-test-feed-mask-{}", std::process::id());
        call(
            &ctx,
            "feed_add",
            json!({"name": feed, "url": "https://h.example/f?token=SEEDED-FEED-1"}),
        )
        .await;
        let r = call(&ctx, "feeds", json!({})).await;
        call(&ctx, "feed_rm", json!({"name": feed})).await;
        assert!(r.to_string().contains(&feed), "{r}");
        assert!(!r.to_string().contains("SEEDED-FEED-1"), "{r}");

        std::fs::write(
            ctx.config.as_ref().unwrap(),
            "store = \".exfil\"\n[[update]]\nname = \"x\"\nref = \"file:///nonexistent/x.yaml?token=SEEDED-REF-2\"\n",
        )
        .unwrap();
        let r = call(&ctx, "pull", json!({})).await;
        assert!(
            r["result"]["structuredContent"]["datasets"].is_array(),
            "{r}"
        );
        assert!(!r.to_string().contains("SEEDED-REF-2"), "{r}");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn bad_resource_uris_are_invalid_params() {
        let (ctx, base) = ctx_with_finding().await;
        for uri in [
            "exfil://nope",
            "exfil://finding/",
            "exfil://finding/finding:nope",
            "exfil://run/nope",
            "http://x",
        ] {
            let r = read(&ctx, uri).await;
            assert_eq!(r["error"]["code"], json!(-32602), "{uri}: {r}");
        }
        let r = rpc(&ctx, "resources/read", json!({})).await;
        assert_eq!(r["error"]["code"], json!(-32602), "{r}");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn prompts_are_listed_and_filled() {
        let (ctx, base) = ctx_with_finding().await;
        let r = rpc(&ctx, "prompts/list", json!({})).await;
        let names: Vec<&str> = r["result"]["prompts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["triage", "explain_finding"], "{r}");
        assert_eq!(r["result"]["cacheScope"], "public");

        let r = rpc(
            &ctx,
            "prompts/get",
            json!({"name": "triage", "arguments": {"target": "/srv/app"}}),
        )
        .await;
        let text = r["result"]["messages"][0]["content"]["text"]
            .as_str()
            .unwrap();
        for word in ["/srv/app", "scan", "known_exploited", "coverage"] {
            assert!(text.contains(word), "{word}: {text}");
        }
        assert_eq!(r["result"]["messages"][0]["role"], "user");

        let r = rpc(
            &ctx,
            "prompts/get",
            json!({"name": "explain_finding", "arguments": {"id": "finding:abc"}}),
        )
        .await;
        let text = r["result"]["messages"][0]["content"]["text"]
            .as_str()
            .unwrap();
        assert!(
            text.contains("finding:abc") && text.contains("neighbors"),
            "{text}"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn prompt_needs_its_argument() {
        let (ctx, base) = ctx_with_finding().await;
        for args in [json!({}), json!({"target": ""}), json!({"target": 3})] {
            let r = rpc(
                &ctx,
                "prompts/get",
                json!({"name": "triage", "arguments": args}),
            )
            .await;
            assert_eq!(r["error"]["code"], json!(-32602), "{r}");
            assert!(
                r["error"]["message"].as_str().unwrap().contains("target"),
                "{r}"
            );
        }
        let r = rpc(&ctx, "prompts/get", json!({"name": "nope"})).await;
        assert_eq!(r["error"]["code"], json!(-32602), "{r}");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn capabilities_advertise_resources_and_prompts() {
        let (ctx, base) = ctx_with_finding().await;
        for r in [
            rpc(&ctx, "initialize", json!({})).await,
            rpc(&ctx, "server/discover", json!({})).await,
        ] {
            let caps = &r["result"]["capabilities"];
            assert!(caps["tools"].is_object(), "{r}");
            assert!(caps["resources"].is_object(), "{r}");
            assert!(caps["prompts"].is_object(), "{r}");
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn read_only_tools_over_the_wider_surface() {
        let (ctx, base) = ctx_with_finding().await;

        let rules = call(&ctx, "rules", json!({"filter": "aws"})).await;
        let text = rules["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("aws-access-key-id"), "{text}");

        let stats = call(&ctx, "stats", json!({})).await;
        assert_eq!(
            stats["result"]["structuredContent"]["findings"],
            json!(1),
            "{stats}"
        );

        let sources = call(&ctx, "sources", json!({})).await;
        let text = sources["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("builtin://"), "{text}");

        let config = call(&ctx, "config", json!({})).await;
        let path = config["result"]["structuredContent"]["path"].as_str();
        assert!(path.is_some(), "{config}");

        let export = call(&ctx, "export", json!({})).await;
        let text = export["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("\"tables\""), "{text}");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn scan_is_typed_with_coverage_warnings_and_run() {
        let (ctx, base) = ctx_with_finding().await;
        let tree = base.join("tree");
        std::fs::create_dir_all(&tree).unwrap();
        std::fs::write(tree.join("leak.env"), "AWS=AKIA0123456789ABCDEF\n").unwrap();
        let r = call(
            &ctx,
            "scan",
            json!({"target": tree.to_str().unwrap(), "name": "t1"}),
        )
        .await;
        let sc = &r["result"]["structuredContent"];
        assert_eq!(sc["run"], "t1", "{r}");
        assert_eq!(sc["coverage"]["complete"], json!(true), "{r}");
        assert_eq!(sc["next"], "search with query \"run=t1\"");
        let by = &sc["by_severity"];
        assert!(
            by["critical"].as_u64().unwrap() + by["high"].as_u64().unwrap() >= 1,
            "{r}"
        );
        assert_conforms("scan", sc);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn budgeted_scan_is_not_complete() {
        let (ctx, base) = ctx_with_finding().await;
        let tree = base.join("tree");
        std::fs::create_dir_all(&tree).unwrap();
        for i in 0..3 {
            std::fs::write(tree.join(format!("f{i}.txt")), format!("file {i}\n")).unwrap();
        }
        let r = call(
            &ctx,
            "scan",
            json!({"target": tree.to_str().unwrap(), "budget": "1"}),
        )
        .await;
        let sc = &r["result"]["structuredContent"];
        assert_eq!(sc["coverage"]["complete"], json!(false), "{r}");
        let kinds: Vec<&str> = sc["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|w| w["kind"].as_str().unwrap())
            .collect();
        assert!(kinds.contains(&"partial_coverage"), "{kinds:?}");
        assert_conforms("scan", sc);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn scan_result_without_a_run_validates() {
        let result = output::ScanResult {
            run: None,
            target: "x".into(),
            unit: "files".into(),
            mode: "passive".into(),
            files: 0,
            unchanged: 0,
            matches: 0,
            unreadable: 0,
            by_severity: output::BySeverity::default(),
            coverage: output::Coverage {
                complete: true,
                examined: 0,
                candidates: 0,
                percent: 100.0,
                ranking: "walk-order".into(),
            },
            warnings: vec![],
            next: None,
        };
        assert_conforms("scan", &serde_json::to_value(result).unwrap());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn scan_tool_walks_a_tree_into_the_store() {
        let (ctx, base) = ctx_with_finding().await;
        let tree = base.join("tree");
        std::fs::create_dir_all(&tree).unwrap();
        std::fs::write(tree.join("leak.env"), "AWS=AKIA0123456789ABCDEF\n").unwrap();

        let resp = call(&ctx, "scan", json!({"target": tree.to_str().unwrap()})).await;
        let sc = &resp["result"]["structuredContent"];
        assert_eq!(sc["files"], json!(1), "{resp}");
        assert_eq!(sc["mode"], "passive", "{resp}");

        // The finding is queryable straight afterwards.
        let search = call(&ctx, "search", json!({"query": "aws"})).await;
        let stext = search["result"]["content"][0]["text"].as_str().unwrap();
        assert!(stext.contains("aws-access-key-id"), "{stext}");

        let _ = std::fs::remove_dir_all(&base);
    }

    /// The MCP scan walks the tree the CLI would: the configured
    /// `[plugins.scan] skip-dirs` applies to both.
    #[tokio::test(flavor = "multi_thread")]
    async fn scan_tool_honours_configured_skip_dirs() {
        let (ctx, base) = ctx_with_finding().await;
        std::fs::write(
            ctx.config.as_ref().unwrap(),
            "store = \".exfil\"\n[plugins.scan]\nskip-dirs = [\"private\"]\n",
        )
        .unwrap();
        let tree = base.join("tree");
        std::fs::create_dir_all(tree.join("private")).unwrap();
        std::fs::write(tree.join("private/notes.txt"), "x\n").unwrap();
        std::fs::write(tree.join("ok.txt"), "fine\n").unwrap();

        let resp = call(&ctx, "scan", json!({"target": tree.to_str().unwrap()})).await;
        assert_eq!(
            resp["result"]["structuredContent"]["files"],
            json!(1),
            "{resp}"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn normalize_then_gc_then_clean() {
        let (ctx, base) = ctx_with_finding().await;

        let norm = call(&ctx, "normalize", json!({})).await;
        let msg = norm["result"]["structuredContent"]["message"]
            .as_str()
            .unwrap();
        assert!(msg.contains("normalized 1 finding(s)"), "{msg}");

        let gc = call(&ctx, "gc", json!({})).await;
        assert!(gc["result"]["structuredContent"]["scans"].is_u64(), "{gc}");

        // clean deletes the store directory outright.
        assert!(ctx.store_dir.exists());
        let clean = call(&ctx, "clean", json!({})).await;
        assert_eq!(clean["result"]["structuredContent"]["changed"], json!(true));
        assert!(!ctx.store_dir.exists());

        // A second clean is a no-op, not an error.
        let again = call(&ctx, "clean", json!({})).await;
        let msg = again["result"]["structuredContent"]["message"]
            .as_str()
            .unwrap();
        assert!(msg.starts_with("no store at"), "{msg}");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn serve_io_processes_lines_and_skips_junk() {
        let (ctx, base) = ctx_with_finding().await;
        // Blank line and malformed line are skipped; the real request answered.
        let input = "\n\
                     not json\n\
                     {\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"tools/list\"}\n";
        let mut output = Vec::new();
        serve_io(ctx, input.as_bytes(), &mut output).await.unwrap();
        let out = String::from_utf8(output).unwrap();
        assert_eq!(
            out.lines().count(),
            1,
            "only the valid request replies: {out}"
        );
        assert!(out.contains("\"tools\""), "{out}");
        let _ = std::fs::remove_dir_all(&base);
    }
}
