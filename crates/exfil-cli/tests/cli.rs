//! End-to-end tests driving the real `exfil` binary through every wired
//! command: scan a seeded tree, query it back, fetch records, and clean up.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const SECRET_LINE: &str = "export AWS_ACCESS_KEY_ID=AKIA0123456789ABCDEF\n";

fn exfil(store: &Path, args: &[&str]) -> Output {
    // Point the catalog at a non-existent dir so scans use only the built-in
    // rules — never the developer's real ~/.config/exfil/catalog.
    let no_catalog = store.parent().unwrap_or(store).join("no-catalog");
    Command::new(env!("CARGO_BIN_EXE_exfil"))
        .arg("--store")
        .arg(store)
        .args(args)
        .env("EXFIL_CATALOG_DIR", no_catalog)
        .output()
        .expect("run exfil")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// A per-test sandbox: a tree with one secret and one clean file, plus a
/// store directory beside it.
struct Sandbox {
    base: PathBuf,
    tree: PathBuf,
    store: PathBuf,
}

impl Sandbox {
    fn new(name: &str) -> Self {
        let base = std::env::temp_dir().join(format!("exfil-cli-{}-{name}", std::process::id()));
        let tree = base.join("tree");
        let store = base.join("store");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&tree).unwrap();
        std::fs::write(tree.join("leak.env"), SECRET_LINE).unwrap();
        std::fs::write(tree.join("clean.rs"), "fn main() {}\n").unwrap();
        Self { base, tree, store }
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.base);
    }
}

#[test]
fn scan_search_get_clean_roundtrip() {
    let sb = Sandbox::new("roundtrip");

    // scan: finds the secret, streams it, and prints a summary.
    let out = exfil(&sb.store, &["scan", sb.tree.to_str().unwrap()]);
    assert!(out.status.success(), "scan failed: {}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("aws-access-key-id"), "{text}");
    assert!(
        text.contains("scanned 2 files (0 unchanged): 1 new matches"),
        "{text}"
    );

    // Rescan: unchanged files take the stat fast-path, findings don't duplicate.
    let out = exfil(&sb.store, &["scan", sb.tree.to_str().unwrap()]);
    assert!(out.status.success(), "rescan failed: {}", stderr(&out));
    let text = stdout(&out);
    assert!(
        text.contains("scanned 2 files (2 unchanged): 0 new matches"),
        "{text}"
    );

    // search with no query lists the finding.
    let out = exfil(&sb.store, &["search"]);
    assert!(out.status.success());
    assert!(stdout(&out).contains("1 finding(s)"), "{}", stdout(&out));

    // field filter narrows; a non-matching filter returns zero.
    let out = exfil(&sb.store, &["search", "severity=critical"]);
    assert!(stdout(&out).contains("1 finding(s)"));
    let out = exfil(&sb.store, &["search", "severity=low"]);
    assert!(stdout(&out).contains("0 finding(s)"));

    // an unknown field is a hard error.
    let out = exfil(&sb.store, &["search", "bogus=1"]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("unknown search field"),
        "{}",
        stderr(&out)
    );

    // analyze: renders a report over the graph in each format.
    let out = exfil(&sb.store, &["analyze"]);
    assert!(out.status.success(), "analyze failed: {}", stderr(&out));
    assert!(
        stdout(&out).contains("1 finding(s) across"),
        "{}",
        stdout(&out)
    );
    let out = exfil(&sb.store, &["report", "--format", "json"]);
    assert!(out.status.success());
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).expect("valid json report");
    assert_eq!(v["summary"]["findings"], 1);
    let out = exfil(&sb.store, &["report", "-f", "xml"]);
    assert!(!out.status.success(), "unknown format must error");

    // get: the file record is addressable by its id, the blake3 of its
    // absolute path and content hash.
    let content = blake3::hash(SECRET_LINE.as_bytes()).to_hex().to_string();
    let abs = std::fs::canonicalize(sb.tree.join("leak.env")).unwrap();
    let mut h = blake3::Hasher::new();
    h.update(abs.display().to_string().as_bytes());
    h.update(b"\0");
    h.update(content.as_bytes());
    let hash = h.finalize().to_hex().to_string();
    let out = exfil(&sb.store, &["get", &format!("file:{hash}")]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stdout(&out).contains("leak.env"), "{}", stdout(&out));

    // get: missing record and malformed id.
    let out = exfil(&sb.store, &["get", "file:doesnotexist"]);
    assert!(out.status.success());
    assert!(stdout(&out).contains("no record"));
    let out = exfil(&sb.store, &["get", "garbage"]);
    assert!(!out.status.success());

    // gc runs and reports.
    let out = exfil(&sb.store, &["store", "gc"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stdout(&out).contains("gc: removed"), "{}", stdout(&out));

    // clean removes the store; a second clean is a no-op.
    let out = exfil(&sb.store, &["store", "clean"]);
    assert!(out.status.success());
    assert!(stdout(&out).contains("removed store"));
    assert!(!sb.store.exists());
    let out = exfil(&sb.store, &["store", "clean"]);
    assert!(stdout(&out).contains("no store"));
}

#[test]
fn scan_ports_without_a_target_is_rejected() {
    // `--ports` only makes sense sweeping a host/CIDR target; without one it
    // must error, not silently fall through to a plain local directory scan.
    let sb = Sandbox::new("ports-no-target");
    let out = exfil(&sb.store, &["scan", "--ports", "22,80"]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("TARGET"),
        "expected a missing-target error, got:\n{}",
        stderr(&out)
    );
}

#[test]
fn config_shows_explicit_file_and_errors_when_missing() {
    let sb = Sandbox::new("config");
    let cfg = sb.base.join("exfil.toml");
    std::fs::write(
        &cfg,
        "store = \".exfil\"\n[plugins.regex]\ndatasets = []\n\n[[update]]\nname = \"security\"\nref = \"builtin://security\"\n",
    )
    .unwrap();

    let out = exfil(&sb.store, &["--config", cfg.to_str().unwrap(), "config"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let text = stdout(&out);
    // `config` prints the resolved path then the file's actual contents.
    assert!(text.contains("# config:"), "{text}");
    assert!(text.contains("[plugins.regex]"), "{text}");
    assert!(text.contains("ref = \"builtin://security\""), "{text}");

    let out = exfil(
        &sb.store,
        &["--config", "/nonexistent/exfil.toml", "config"],
    );
    assert!(!out.status.success());
    assert!(stderr(&out).contains("read config"), "{}", stderr(&out));
}

#[test]
fn export_round_trips_the_stored_findings() {
    let sb = Sandbox::new("export");
    let out = exfil(&sb.store, &["scan", sb.tree.to_str().unwrap()]);
    assert!(out.status.success(), "{}", stderr(&out));

    // export --format json round-trips the stored findings.
    let out = exfil(&sb.store, &["store", "export", "--format", "json"]);
    assert!(out.status.success());
    let snap: serde_json::Value = serde_json::from_str(&stdout(&out)).expect("json snapshot");
    let rule = snap["tables"]["finding"][0]["rule"].as_str().unwrap_or("");
    assert_eq!(rule, "aws-access-key-id");
}

#[test]
fn mcp_server_answers_over_stdio() {
    use std::io::Write;
    use std::process::Stdio;

    let sb = Sandbox::new("mcp");
    let out = exfil(&sb.store, &["scan", sb.tree.to_str().unwrap()]);
    assert!(out.status.success(), "{}", stderr(&out));

    let mut child = Command::new(env!("CARGO_BIN_EXE_exfil"))
        .arg("--store")
        .arg(&sb.store)
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn mcp");
    let requests = concat!(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"search","arguments":{"query":""}}}"#,
        "\n",
    );
    child
        .stdin
        .take()
        .unwrap()
        .write_all(requests.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    let mut lines = text.lines();
    let init: serde_json::Value = serde_json::from_str(lines.next().unwrap()).unwrap();
    assert_eq!(init["result"]["serverInfo"]["name"], "exfil");
    let call: serde_json::Value = serde_json::from_str(lines.next().unwrap()).unwrap();
    assert!(call["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("aws-access-key-id"));
}

/// Both MCP protocol eras end to end over stdio: a legacy client on the
/// `initialize` handshake, and a 2026-07-28 client naming its version in each
/// request's `_meta`.
#[test]
fn mcp_legacy_and_modern_sessions() {
    use serde_json::{json, Value};
    use std::io::Write;
    use std::process::Stdio;

    let sb = Sandbox::new("mcp-eras");
    let catalog = sb.base.join("catalog");
    let out = exfil(&sb.store, &["scan", sb.tree.to_str().unwrap()]);
    assert!(out.status.success(), "{}", stderr(&out));

    let session = |requests: &[Value]| -> Vec<Value> {
        let mut child = Command::new(env!("CARGO_BIN_EXE_exfil"))
            .arg("--store")
            .arg(&sb.store)
            .arg("mcp")
            .env("EXFIL_CATALOG_DIR", &catalog)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn mcp");
        let input: String = requests.iter().map(|r| format!("{r}\n")).collect();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        let done = child.wait_with_output().unwrap();
        String::from_utf8_lossy(&done.stdout)
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    };
    let call = |id: u64, name: &str, args: Value| {
        json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
               "params": {"name": name, "arguments": args}})
    };
    let text = |v: &Value| {
        v["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_default()
            .to_string()
    };

    // Legacy: initialize → initialized → tools/list → scan → search → a typo.
    let legacy = session(&[
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
               "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                          "clientInfo": {"name": "t", "version": "0"}}}),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
        call(3, "scan", json!({"target": sb.tree.to_str().unwrap()})),
        call(4, "search", json!({"query": "aws"})),
        call(5, "scan", json!({"path": "x"})),
    ]);
    assert_eq!(
        legacy.len(),
        5,
        "the notification gets no reply: {legacy:?}"
    );
    assert_eq!(legacy[0]["result"]["protocolVersion"], "2025-06-18");
    assert!(legacy[0]["result"]["instructions"].is_string());
    let tools = legacy[1]["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 36);
    for t in tools {
        assert!(t["annotations"].is_object(), "{t}");
        assert_eq!(t["outputSchema"]["type"], "object", "{t}");
        assert_eq!(
            t["inputSchema"]["additionalProperties"],
            json!(false),
            "{t}"
        );
    }
    assert!(
        legacy[2]["result"].get("isError").is_none(),
        "{}",
        legacy[2]
    );
    assert!(
        text(&legacy[3]).contains("aws-access-key-id"),
        "{}",
        legacy[3]
    );
    assert_eq!(legacy[4]["result"]["isError"], json!(true));
    assert_eq!(
        legacy[4]["result"]["structuredContent"]["error"]["field"],
        "path"
    );

    // A finding's id from search is what get takes.
    let id = legacy[3]["result"]["structuredContent"]["findings"][0]["id"]
        .as_str()
        .unwrap_or_else(|| panic!("{}", legacy[3]))
        .to_string();
    let got = session(&[call(1, "get", json!({"id": id}))]);
    assert_eq!(
        got[0]["result"]["structuredContent"]["id"],
        json!(id),
        "{}",
        got[0]
    );

    // Modern: discover → a call carrying its version and capabilities → a
    // version this server does not speak.
    let meta = |v: &str| {
        json!({"io.modelcontextprotocol/protocolVersion": v,
                                "io.modelcontextprotocol/clientCapabilities": {}})
    };
    let modern = session(&[
        json!({"jsonrpc": "2.0", "id": 1, "method": "server/discover"}),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
               "params": {"name": "search", "arguments": {"query": ""}, "_meta": meta("2026-07-28")}}),
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
               "params": {"name": "search", "arguments": {"query": ""}, "_meta": meta("2030-01-01")}}),
        json!({"jsonrpc": "2.0", "id": 4, "method": "resources/read",
               "params": {"uri": "exfil://docs/query-syntax", "_meta": meta("2026-07-28")}}),
        json!({"jsonrpc": "2.0", "id": 5, "method": "prompts/get",
               "params": {"name": "triage", "arguments": {"target": "."}, "_meta": meta("2026-07-28")}}),
    ]);
    assert_eq!(modern.len(), 5, "{modern:?}");
    assert!(modern[0]["result"]["capabilities"]["resources"].is_object());
    assert!(
        modern[3]["result"]["contents"][0]["text"]
            .as_str()
            .is_some_and(|t| t.contains("run=")),
        "{}",
        modern[3]
    );
    assert!(
        modern[4]["result"]["messages"][0]["content"]["text"]
            .as_str()
            .is_some_and(|t| t.contains("scan")),
        "{}",
        modern[4]
    );
    assert!(modern[0]["result"]["supportedVersions"]
        .as_array()
        .unwrap()
        .contains(&json!("2026-07-28")));
    assert_eq!(modern[1]["result"]["resultType"], "complete");
    assert!(
        text(&modern[1]).contains("aws-access-key-id"),
        "{}",
        modern[1]
    );
    assert_eq!(modern[2]["error"]["code"], -32022, "{}", modern[2]);
}

/// Run exfil with an isolated catalog dir (so tests never touch the real one).
fn exfil_catalog(store: &Path, catalog: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_exfil"))
        .arg("--store")
        .arg(store)
        .args(args)
        .env("EXFIL_CATALOG_DIR", catalog)
        .output()
        .expect("run exfil")
}

#[test]
fn sources_and_datasets_flow() {
    let sb = Sandbox::new("catalog");
    let catalog = sb.base.join("catalog");

    // sources lists the plugins.
    let out = exfil_catalog(&sb.store, &catalog, &["sources"]);
    assert!(out.status.success());
    let text = stdout(&out);
    assert!(text.contains("builtin") && text.contains("file") && text.contains("http"));

    // datasets is empty before anything is added.
    let out = exfil_catalog(&sb.store, &catalog, &["dataset"]);
    assert!(stdout(&out).contains("no datasets"), "{}", stdout(&out));

    // add the built-in security dataset to the catalog.
    let out = exfil_catalog(
        &sb.store,
        &catalog,
        &["dataset", "add", "security", "builtin://security"],
    );
    assert!(out.status.success(), "add failed: {}", stderr(&out));
    assert!(
        stdout(&out).contains("added dataset \"security\""),
        "{}",
        stdout(&out)
    );

    // add a custom dataset from a JSON file.
    let ds = sb.base.join("custom.json");
    std::fs::write(
        &ds,
        r#"{"name":"custom","rules":[{"name":"acme-token","pattern":"ACME-[0-9]{6}","severity":"high"}]}"#,
    )
    .unwrap();
    let out = exfil_catalog(
        &sb.store,
        &catalog,
        &["dataset", "add", "custom", ds.to_str().unwrap()],
    );
    assert!(out.status.success(), "{}", stderr(&out));

    // datasets now lists both.
    let out = exfil_catalog(&sb.store, &catalog, &["dataset"]);
    let text = stdout(&out);
    assert!(
        text.contains("security") && text.contains("custom"),
        "{text}"
    );
    assert!(text.contains("2 dataset(s)"), "{text}");

    // A scan now applies the custom rule from the catalog.
    std::fs::write(sb.tree.join("token.txt"), "key = ACME-123456\n").unwrap();
    let out = exfil_catalog(&sb.store, &catalog, &["scan", sb.tree.to_str().unwrap()]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stdout(&out).contains("acme-token"), "{}", stdout(&out));
}

#[test]
fn ioc_hash_and_content_scanning() {
    let sb = Sandbox::new("ioc");
    let catalog = sb.base.join("catalog");

    // A "malware" file (match by hash) and a config referencing a bad domain.
    let payload = b"malicious payload\n";
    std::fs::write(sb.tree.join("mal.bin"), payload).unwrap();
    std::fs::write(sb.tree.join("cfg.txt"), "c2 = evil-c2.example\n").unwrap();

    // IOC dataset: one sha256 hash IOC + one content (domain) IOC.
    use sha2::{Digest, Sha256};
    let sha = hex_encode(&Sha256::digest(payload));
    let ds = sb.base.join("iocs.json");
    std::fs::write(
        &ds,
        format!(
            r#"{{"name":"iocs","rules":[
                {{"name":"bad-file","pattern":"sha256:{sha}","severity":"critical"}},
                {{"name":"bad-domain","pattern":"evil-c2\\.example","severity":"high"}}
            ]}}"#
        ),
    )
    .unwrap();

    let out = exfil_catalog(
        &sb.store,
        &catalog,
        &["dataset", "add", "iocs", ds.to_str().unwrap()],
    );
    assert!(out.status.success(), "{}", stderr(&out));

    let out = exfil_catalog(&sb.store, &catalog, &["scan", sb.tree.to_str().unwrap()]);
    assert!(out.status.success(), "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("bad-file"), "hash IOC missing:\n{text}");
    assert!(text.contains("bad-domain"), "content IOC missing:\n{text}");
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn clamav_signatures_from_config() {
    let sb = Sandbox::new("clam");

    // A file whose sha256 we'll list as a hash signature, and a file with a
    // literal body signature ("MALSTRING" = 4d414c535452494e47).
    let payload = b"clamav sample payload\n";
    std::fs::write(sb.tree.join("mal.bin"), payload).unwrap();
    std::fs::write(sb.tree.join("body.txt"), "junk MALSTRING junk\n").unwrap();

    use sha2::{Digest, Sha256};
    let sha = hex_encode(&Sha256::digest(payload));
    let sigs = sb.base.join("sigs.hdb");
    std::fs::write(
        &sigs,
        format!(
            "{sha}:{}:Test.Sample.Hash\nTest.Body.Sig:0:*:4d414c535452494e47\n",
            payload.len()
        ),
    )
    .unwrap();
    let cfg = sb.base.join("exfil.toml");
    std::fs::write(
        &cfg,
        format!(
            "store = \".exfil\"\n[plugins.clamav]\nsignatures = [{:?}]\n",
            sigs.to_str().unwrap()
        ),
    )
    .unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_exfil"))
        .arg("--store")
        .arg(&sb.store)
        .arg("--config")
        .arg(&cfg)
        .args(["scan", sb.tree.to_str().unwrap()])
        .output()
        .expect("run exfil");
    assert!(out.status.success(), "{}", stderr(&out));
    let text = stdout(&out);
    assert!(
        text.contains("clamav:Test.Sample.Hash"),
        "hash sig:\n{text}"
    );
    assert!(text.contains("clamav:Test.Body.Sig"), "body sig:\n{text}");
}

/// The MCP server exposes exfil's whole surface, not just graph queries: an
/// agent can run a scan and then read the findings it just produced.
#[test]
fn mcp_server_scans_and_lists_the_wider_surface() {
    use std::io::Write;
    use std::process::Stdio;

    let sb = Sandbox::new("mcp-surface");
    let catalog = sb.base.join("catalog");

    let mut child = Command::new(env!("CARGO_BIN_EXE_exfil"))
        .arg("--store")
        .arg(&sb.store)
        .arg("mcp")
        .env("EXFIL_CATALOG_DIR", &catalog)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn mcp");

    let scan = format!(
        r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"scan","arguments":{{"target":{:?}}}}}}}"#,
        sb.tree.to_str().unwrap()
    );
    let requests = format!(
        "{}\n{}\n{}\n",
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
        scan,
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"stats","arguments":{}}}"#,
    );
    child
        .stdin
        .take()
        .unwrap()
        .write_all(requests.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    let mut lines = text.lines();

    // The catalog advertises the mutating and destructive tools, each tagged.
    let list: serde_json::Value = serde_json::from_str(lines.next().unwrap()).unwrap();
    let tools = list["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    for expected in ["scan", "pull", "normalize", "gc", "clean", "check_dns"] {
        assert!(names.contains(&expected), "missing {expected}: {names:?}");
    }
    let clean = tools.iter().find(|t| t["name"] == "clean").unwrap();
    assert!(
        clean["description"]
            .as_str()
            .unwrap()
            .contains("DESTRUCTIVE"),
        "{clean}"
    );

    // The scan ran and wrote to the store.
    let scanned: serde_json::Value = serde_json::from_str(lines.next().unwrap()).unwrap();
    assert!(
        scanned["result"]["structuredContent"]["files"]
            .as_u64()
            .is_some_and(|n| n > 0),
        "{scanned}"
    );

    // …and the very next tool call sees its findings.
    let stats: serde_json::Value = serde_json::from_str(lines.next().unwrap()).unwrap();
    assert_eq!(
        stats["result"]["structuredContent"]["findings"],
        serde_json::json!(1),
        "{stats}"
    );
}

#[test]
fn yara_rules_from_config() {
    let sb = Sandbox::new("yara");
    std::fs::write(sb.tree.join("suspect.bin"), "has EVILMARKER in it\n").unwrap();

    let rules = sb.base.join("rules.yar");
    std::fs::write(
        &rules,
        "rule Detect_Evil {\n  meta:\n    severity = \"critical\"\n  strings:\n    $a = \"EVILMARKER\"\n  condition:\n    $a\n}\n",
    )
    .unwrap();
    let cfg = sb.base.join("exfil.toml");
    std::fs::write(
        &cfg,
        format!(
            "store = \".exfil\"\n[plugins.yara]\nrules = [{:?}]\n",
            rules.to_str().unwrap()
        ),
    )
    .unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_exfil"))
        .arg("--store")
        .arg(&sb.store)
        .arg("--config")
        .arg(&cfg)
        .args(["scan", sb.tree.to_str().unwrap()])
        .output()
        .expect("run exfil");
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(
        stdout(&out).contains("yara:Detect_Evil"),
        "{}",
        stdout(&out)
    );
}

/// A tree where the risky files share a directory, so either kind of model has
/// something to learn.
fn seeded_tree(sb: &Sandbox) {
    for i in 0..8 {
        let d = sb.tree.join("secrets");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(
            d.join(format!("k{i}.env")),
            format!("AWS_ACCESS_KEY_ID=AKIA{i}0ZZZZZZZZZZZZZZ\n"),
        )
        .unwrap();
        let d = sb.tree.join("docs");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join(format!("d{i}.md")), format!("page {i}\n")).unwrap();
    }
}

#[test]
fn both_model_kinds_train_store_and_rank() {
    let sb = Sandbox::new("kinds");
    let catalog = sb.base.join("catalog");
    seeded_tree(&sb);
    let out = exfil_catalog(&sb.store, &catalog, &["scan", sb.tree.to_str().unwrap()]);
    assert!(out.status.success(), "{}", stderr(&out));

    // The sequence model is the default…
    let out = exfil_catalog(&sb.store, &catalog, &["train"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stdout(&out).contains("(path-hmm)"), "{}", stdout(&out));

    // …and the directory prior is a flag away, stored under its own name.
    let out = exfil_catalog(
        &sb.store,
        &catalog,
        &["train", "--model", "dir-prior", "--name", "cheap"],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stdout(&out).contains("(dir-prior)"), "{}", stdout(&out));

    // Each loads back as the kind it was written as — the tag survives a round
    // trip through the catalog, which is the whole point of storing it.
    let out = exfil_catalog(&sb.store, &catalog, &["model", "get", "cheap"]);
    let text = stdout(&out);
    assert!(text.contains("kind          dir-prior"), "{text}");
    assert!(text.contains("directories"), "{text}");
    let out = exfil_catalog(&sb.store, &catalog, &["model", "get", "default"]);
    let text = stdout(&out);
    assert!(text.contains("kind          path-hmm"), "{text}");
    assert!(text.contains("states"), "{text}");

    // A scan can rank with either.
    for name in ["default", "cheap"] {
        let out = exfil_catalog(
            &sb.store,
            &catalog,
            &[
                "scan",
                sb.tree.to_str().unwrap(),
                "--model",
                name,
                "--budget",
                "50%",
            ],
        );
        assert!(out.status.success(), "{name}: {}", stderr(&out));
        assert!(
            stdout(&out).contains("probability-ranked"),
            "{name} did not rank: {}",
            stdout(&out)
        );
    }

    // Naming a model that is not there is an error, not a silent fall back to
    // walk order: the caller asked for a ranking and would not have got one.
    let out = exfil_catalog(
        &sb.store,
        &catalog,
        &[
            "scan",
            sb.tree.to_str().unwrap(),
            "--model",
            "typo",
            "--ranked",
        ],
    );
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(err.contains("no model \"typo\""), "{err}");
    assert!(err.contains("cheap"), "it should list what is there: {err}");

    // An unknown *kind* is refused by the parser, with the choices.
    let out = exfil_catalog(&sb.store, &catalog, &["train", "--model", "neural-net"]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("path-hmm|dir-prior"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn dataset_crud_subcommands() {
    let sb = Sandbox::new("dscrud");
    let catalog = sb.base.join("catalog");

    // add a named dataset from a builtin reference.
    let out = exfil_catalog(
        &sb.store,
        &catalog,
        &["dataset", "add", "sec", "builtin://security"],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(
        stdout(&out).contains("added dataset \"sec\""),
        "{}",
        stdout(&out)
    );

    // show lists its rules.
    let out = exfil_catalog(&sb.store, &catalog, &["dataset", "get", "sec"]);
    let text = stdout(&out);
    assert!(text.contains("aws-access-key-id"), "{text}");

    // show of a missing dataset is graceful.
    let out = exfil_catalog(&sb.store, &catalog, &["dataset", "get", "nope"]);
    assert!(stdout(&out).contains("no dataset"), "{}", stdout(&out));

    // rm removes it; a second rm reports absence.
    let out = exfil_catalog(&sb.store, &catalog, &["dataset", "remove", "sec"]);
    assert!(stdout(&out).contains("removed dataset"), "{}", stdout(&out));
    let out = exfil_catalog(&sb.store, &catalog, &["dataset", "remove", "sec"]);
    assert!(stdout(&out).contains("no dataset"), "{}", stdout(&out));
}

#[test]
fn datasets_update_reads_the_configured_entries() {
    let sb = Sandbox::new("dsupdate");
    let catalog = sb.base.join("catalog");

    // A config with no [[update]] entries says so rather than silently doing
    // nothing.
    let bare = sb.base.join("bare.toml");
    std::fs::write(&bare, "store = \".exfil\"\n").unwrap();
    let out = exfil_catalog(
        &sb.store,
        &catalog,
        &["--config", bare.to_str().unwrap(), "dataset", "update"],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(
        stdout(&out).contains("nothing to update"),
        "{}",
        stdout(&out)
    );

    // With an entry configured, a bare `update` fetches it and stores it under
    // the *config's* name, not the source's.
    let cfg = sb.base.join("exfil.toml");
    std::fs::write(
        &cfg,
        "store = \".exfil\"\n\n[[update]]\nname = \"house-rules\"\nref = \"builtin://security\"\n",
    )
    .unwrap();
    let out = exfil_catalog(
        &sb.store,
        &catalog,
        &["--config", cfg.to_str().unwrap(), "dataset", "update"],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(
        stdout(&out).contains("updated \"house-rules\""),
        "{}",
        stdout(&out)
    );

    // The name resolves against the config, so `update house-rules` is that
    // entry — not a source called "house-rules", which does not exist.
    let out = exfil_catalog(
        &sb.store,
        &catalog,
        &[
            "--config",
            cfg.to_str().unwrap(),
            "dataset",
            "update",
            "house-rules",
        ],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(
        stdout(&out).contains("updated \"house-rules\""),
        "{}",
        stdout(&out)
    );

    // An unconfigured target is fetched as a reference instead.
    let out = exfil_catalog(
        &sb.store,
        &catalog,
        &[
            "--config",
            cfg.to_str().unwrap(),
            "dataset",
            "update",
            "builtin://security",
        ],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stdout(&out).contains("updated"), "{}", stdout(&out));

    // A reference that resolves to nothing is reported, and the command still
    // exits zero — one dead feed must not fail the whole update.
    let out = exfil_catalog(
        &sb.store,
        &catalog,
        &[
            "--config",
            cfg.to_str().unwrap(),
            "dataset",
            "update",
            "builtin://no-such-set",
        ],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("failed to update"),
        "{}",
        stderr(&out)
    );

    // Both datasets are in the catalog under the names chosen for them.
    let out = exfil_catalog(&sb.store, &catalog, &["dataset"]);
    let text = stdout(&out);
    assert!(
        text.contains("house-rules") && text.contains("security"),
        "{text}"
    );
}

#[test]
fn report_writes_a_file_and_validates_the_format_first() {
    let sb = Sandbox::new("report");
    let out = exfil(&sb.store, &["scan", sb.tree.to_str().unwrap()]);
    assert!(out.status.success(), "{}", stderr(&out));

    // A report lands in the file it was asked for.
    let path = sb.base.join("report.md");
    let out = exfil(
        &sb.store,
        &["report", "-f", "markdown", "-o", path.to_str().unwrap()],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    let body = std::fs::read_to_string(&path).unwrap();
    assert!(body.contains("aws-access-key-id"), "{body}");

    // An unknown format is rejected *before* the file is touched, so a typo
    // cannot truncate a good report from a previous run.
    let out = exfil(
        &sb.store,
        &["report", "-f", "nope", "-o", path.to_str().unwrap()],
    );
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("unknown report format"),
        "{}",
        stderr(&out)
    );
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        body,
        "the existing report must survive a bad format"
    );

    // With no --out it writes to stdout, so it is a superset of `analyze`.
    let out = exfil(&sb.store, &["report", "-f", "json"]);
    assert!(out.status.success());
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).expect("valid json report");
    assert_eq!(v["summary"]["findings"], 1);
}

#[test]
fn fail_on_gates_only_the_scanned_tree_and_exits_two() {
    let sb = Sandbox::new("failon");
    // A second tree in the same store, holding the only critical.
    let other = sb.base.join("other");
    std::fs::create_dir_all(&other).unwrap();
    std::fs::write(other.join("leak.env"), SECRET_LINE).unwrap();
    let clean = sb.base.join("clean");
    std::fs::create_dir_all(&clean).unwrap();
    std::fs::write(clean.join("ok.rs"), "fn main() {}\n").unwrap();

    let out = exfil(&sb.store, &["scan", other.to_str().unwrap()]);
    assert!(out.status.success(), "{}", stderr(&out));

    // Scanning the clean tree must not fail on the other tree's critical.
    let out = exfil(
        &sb.store,
        &["scan", clean.to_str().unwrap(), "--fail-on", "critical"],
    );
    assert!(
        out.status.success(),
        "gated on a tree it did not scan:\n{}",
        stderr(&out)
    );

    // Scanning the tree that does hold one trips the gate, with code 2 —
    // distinguishable from code 1, which means exfil itself failed.
    let out = exfil(
        &sb.store,
        &["scan", other.to_str().unwrap(), "--fail-on", "critical"],
    );
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(stderr(&out).contains("at or above"), "{}", stderr(&out));

    // And a real error still exits 1, so the two stay distinguishable.
    let out = exfil(&sb.store, &["search", "bogus=1"]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
}

/// The gate's tree and the stored paths must be compared in the same form.
/// Scanning through a symlink (macOS's `/var` → `/private/var`, where every
/// temp dir lives) stores the paths as walked, so a gate scoped to the
/// canonical path saw nothing and passed.
#[cfg(unix)]
#[test]
fn fail_on_gates_a_tree_scanned_through_a_symlink() {
    let sb = Sandbox::new("failon-symlink");
    let real = sb.base.join("real");
    std::fs::create_dir_all(&real).unwrap();
    std::fs::write(real.join("leak.env"), SECRET_LINE).unwrap();
    let link = sb.base.join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();

    let out = exfil(
        &sb.store,
        &["scan", link.to_str().unwrap(), "--fail-on", "critical"],
    );
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
}

/// `--from-source` is accepted: the error that comes back is about the
/// reference, not the flag (and nothing touches the network).
#[test]
fn dataset_update_accepts_from_source() {
    let dir = std::env::temp_dir().join(format!("exfil-cli-from-source-{}", std::process::id()));
    let out = exfil(
        &dir.join("store"),
        &["dataset", "update", "--from-source", "cisa://nope"],
    );
    let _ = std::fs::remove_dir_all(&dir);
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(err.contains("unknown CISA dataset"), "{err}");
}

/// The path-model tools over MCP, on a catalog of the test's own: a model is
/// trained, described, applied, measured and removed, each as typed data.
#[test]
fn mcp_path_model_tools_are_typed() {
    use serde_json::{json, Value};
    use std::io::Write;
    use std::process::Stdio;

    let sb = Sandbox::new("mcp-model");
    let catalog = sb.base.join("catalog");
    seeded_tree(&sb);
    let out = exfil_catalog(&sb.store, &catalog, &["scan", sb.tree.to_str().unwrap()]);
    assert!(out.status.success(), "{}", stderr(&out));

    let calls = [
        ("train", json!({})),
        ("model_get", json!({})),
        ("model_score", json!({"path": "secrets/k9.env"})),
        ("model_eval", json!({"holdout": 0.5})),
        ("model_remove", json!({"name": "default"})),
        ("model_remove", json!({"name": "default"})),
    ];
    let input: String = calls
        .iter()
        .enumerate()
        .map(|(i, (name, args))| {
            format!(
                "{}\n",
                json!({"jsonrpc": "2.0", "id": i, "method": "tools/call",
                       "params": {"name": name, "arguments": args}})
            )
        })
        .collect();
    let mut child = Command::new(env!("CARGO_BIN_EXE_exfil"))
        .arg("--store")
        .arg(&sb.store)
        .arg("mcp")
        .env("EXFIL_CATALOG_DIR", &catalog)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn mcp");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let done = child.wait_with_output().unwrap();
    let replies: Vec<Value> = String::from_utf8_lossy(&done.stdout)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let sc = |i: usize| replies[i]["result"]["structuredContent"].clone();

    assert_eq!(sc(0)["changed"], json!(true), "{}", replies[0]);
    // The sandbox tree's own leak plus the eight seeded keys.
    assert!(
        sc(0)["positives"].as_u64().is_some_and(|p| p >= 8),
        "{}",
        replies[0]
    );
    assert_eq!(sc(1)["kind"], "path-hmm", "{}", replies[1]);
    assert_eq!(sc(1)["stale"], json!(false), "{}", replies[1]);
    let score = sc(2)["score"].as_f64().expect("score");
    assert!((0.0..=1.0).contains(&score), "{}", replies[2]);
    assert!(
        sc(2)["components"]
            .as_array()
            .is_some_and(|c| !c.is_empty()),
        "{}",
        replies[2]
    );
    // The split may or may not leave something to measure; either answer is typed.
    let eval = sc(3);
    assert!(
        eval["verdict"].is_string() || eval["error"]["kind"] == "not_ready",
        "{}",
        replies[3]
    );
    assert_eq!(sc(4)["changed"], json!(true), "{}", replies[4]);
    assert_eq!(sc(5)["changed"], json!(false), "{}", replies[5]);
    assert!(
        replies[5]["result"].get("isError").is_none(),
        "{}",
        replies[5]
    );
}
