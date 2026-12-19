//! End-to-end journeys through the real `exfil` binary.
//!
//! `cli.rs` tests commands one at a time; these test sequences of them (a run
//! named by one command and used by the next, a model trained on stored scans
//! then used to rank, a gate reading earlier scans).
//!
//! Fixtures are built in a temp directory rather than read from `e2e/files`,
//! so the suite doesn't depend on `python3 e2e/generate.py`.

use std::path::PathBuf;
use std::process::{Command, Output};

/// Run `exfil` with an isolated store and catalog, so the real
/// `~/.local/share/exfil` is never touched.
fn exfil(sb: &Journey, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_exfil"))
        .arg("--store")
        .arg(&sb.store)
        .args(args)
        .env("EXFIL_CATALOG_DIR", &sb.catalog)
        .output()
        .expect("run exfil")
}

fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}
fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

/// The `n` from a trailing `"{n} finding(s)"` line. Assert on the number:
/// the phrase is printed even for 0.
fn finding_count(text: &str) -> u64 {
    text.lines()
        .rev()
        .find_map(|l| l.strip_suffix(" finding(s)"))
        .and_then(|n| n.trim().parse().ok())
        .unwrap_or_else(|| panic!("no `N finding(s)` line in:\n{text}"))
}

/// The `m` from a scan summary's `"({m} unchanged)"`. The word is always
/// printed, so assert on the number.
fn unchanged_count(text: &str) -> u64 {
    text.lines()
        .find_map(|l| l.split_once(" unchanged)"))
        .and_then(|(head, _)| head.rsplit_once('(')?.1.trim().parse().ok())
        .unwrap_or_else(|| panic!("no `(N unchanged)` in:\n{text}"))
}

/// A varied scan target: secrets in some places, clean files in others,
/// several directories.
struct Journey {
    base: PathBuf,
    tree: PathBuf,
    store: PathBuf,
    catalog: PathBuf,
}

impl Journey {
    fn new(name: &str) -> Self {
        let base = std::env::temp_dir().join(format!("exfil-e2e-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let tree = base.join("tree");

        // Risky material, concentrated in one directory.
        let secrets = tree.join("deploy/secrets");
        std::fs::create_dir_all(&secrets).unwrap();
        std::fs::write(
            secrets.join("aws.env"),
            "export AWS_ACCESS_KEY_ID=AKIA0123456789ABCDEF\n",
        )
        .unwrap();
        std::fs::write(
            secrets.join("id_rsa"),
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEow==\n-----END RSA PRIVATE KEY-----\n",
        )
        .unwrap();

        // Source with a dangerous call, caught from the parse tree.
        let src = tree.join("src/handlers");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(
            src.join("run.py"),
            "def handle(req):\n    return os.system(req)\n",
        )
        .unwrap();

        // A secret inside an archive, so files and records aren't one-to-one
        // and an archive losing its contents on rescan would show.
        {
            use std::io::Write;
            let mut buf = Vec::new();
            {
                let mut w = zip::ZipWriter::new(std::io::Cursor::new(&mut buf));
                let opts: zip::write::FileOptions<()> = zip::write::FileOptions::default();
                w.start_file("app/.env", opts).unwrap();
                w.write_all(b"AWS_ACCESS_KEY_ID=AKIA9999999999ZZZZZZ\n")
                    .unwrap();
                w.finish().unwrap();
            }
            std::fs::write(tree.join("deploy/bundle.zip"), &buf).unwrap();
        }

        // Clean bulk that should produce nothing.
        let docs = tree.join("docs/guide");
        std::fs::create_dir_all(&docs).unwrap();
        for i in 0..12 {
            std::fs::write(
                docs.join(format!("page{i}.md")),
                "# Docs\n\nNothing here.\n",
            )
            .unwrap();
        }

        Self {
            store: base.join("store"),
            catalog: base.join("catalog"),
            tree,
            base,
        }
    }
}

impl Drop for Journey {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.base);
    }
}

/// scan -> the run is addressable -> every read path agrees on what it found.
#[test]
fn a_named_scan_is_addressable_by_every_read_path() {
    let j = Journey::new("named");

    let o = exfil(&j, &["scan", "-n", "nightly", j.tree.to_str().unwrap()]);
    assert!(o.status.success(), "{}", err(&o));
    assert!(out(&o).contains("aws-access-key-id"), "{}", out(&o));

    // The run's own findings, reached three different ways, must agree.
    let by_filter = exfil(&j, &["search", "run=nightly"]);
    assert!(by_filter.status.success(), "{}", err(&by_filter));
    // Check the count: a broken `run=` filter prints `0 finding(s)`.
    let searched = finding_count(&out(&by_filter));
    assert!(
        searched > 0,
        "`search run=nightly` found nothing:\n{}",
        out(&by_filter)
    );

    let reported = exfil(&j, &["report", "-n", "nightly", "-f", "json"]);
    let a: serde_json::Value = serde_json::from_str(&out(&reported)).expect("json report");
    assert_eq!(
        searched,
        a["summary"]["findings"].as_u64().unwrap(),
        "search and report disagree about the same run"
    );

    // `analyze` counts for the same run must match the report's.
    let glance = exfil(&j, &["analyze", "-n", "nightly"]);
    assert!(glance.status.success(), "{}", err(&glance));
    let n = a["summary"]["findings"].as_u64().unwrap();
    assert!(
        out(&glance).contains(&format!("{n} finding(s)")),
        "analyze and report disagree about the same run:\n{}",
        out(&glance)
    );
    assert!(
        !out(&glance).contains("aws-access-key-id"),
        "analyze should summarize, not list findings:\n{}",
        out(&glance)
    );
    assert!(
        a["summary"]["findings"].as_u64().unwrap() >= 3,
        "expected the seeded secrets and the os.system call: {a}"
    );

    // A run that was never created matches nothing, not everything.
    let empty = exfil(&j, &["report", "-n", "no-such-run", "-f", "json"]);
    let e: serde_json::Value = serde_json::from_str(&out(&empty)).expect("json report");
    assert_eq!(e["summary"]["findings"], 0, "{e}");
}

/// A second scan of an unchanged tree must not duplicate findings, and must
/// take the stat fast-path.
#[test]
fn rescanning_an_unchanged_tree_adds_nothing() {
    let j = Journey::new("rescan");

    let first = exfil(&j, &["scan", j.tree.to_str().unwrap()]);
    assert!(first.status.success(), "{}", err(&first));
    let count = |o: &Output| -> u64 {
        let v: serde_json::Value = serde_json::from_str(&out(o)).unwrap();
        v["summary"]["findings"].as_u64().unwrap()
    };
    let before = count(&exfil(&j, &["report", "-f", "json"]));

    let first_unchanged = unchanged_count(&out(&first));
    assert_eq!(
        first_unchanged, 0,
        "nothing can be unchanged on a first scan"
    );

    let second = exfil(&j, &["scan", j.tree.to_str().unwrap()]);
    assert!(second.status.success(), "{}", err(&second));
    // Check M in `"scanned N files (M unchanged)"`, not the word.
    assert!(
        unchanged_count(&out(&second)) > 0,
        "the stat fast-path did not fire:\n{}",
        out(&second)
    );
    assert_eq!(
        before,
        count(&exfil(&j, &["report", "-f", "json"])),
        "a no-op rescan changed the finding count"
    );

    // The rescan must reference the same records as the first: `gc` deletes
    // anything the latest scan doesn't reference.
    let files = |o: &Output| -> u64 {
        let v: serde_json::Value = serde_json::from_str(&out(o)).unwrap();
        v["summary"]["files"].as_u64().unwrap()
    };
    let before_files = files(&exfil(&j, &["report", "-f", "json"]));
    assert!(exfil(&j, &["store", "gc"]).status.success());
    assert_eq!(
        before_files,
        files(&exfil(&j, &["report", "-f", "json"])),
        "gc collected records the rescan should have kept alive"
    );
    assert_eq!(
        before,
        count(&exfil(&j, &["report", "-f", "json"])),
        "gc collected findings the rescan should have kept alive"
    );
}

/// Every report format renders the same scan without erroring, and the file
/// formats produce something recognisable as that format.
#[test]
fn every_report_format_renders_the_same_scan() {
    let j = Journey::new("formats");
    let o = exfil(&j, &["scan", j.tree.to_str().unwrap()]);
    assert!(o.status.success(), "{}", err(&o));

    for format in ["text", "json", "markdown", "junit", "sarif", "pdf"] {
        let path = j.base.join(format!("report.{format}"));
        let o = exfil(&j, &["report", "-f", format, "-o", path.to_str().unwrap()]);
        assert!(o.status.success(), "{format}: {}", err(&o));
        let bytes = std::fs::read(&path).unwrap();
        assert!(!bytes.is_empty(), "{format} produced an empty file");

        match format {
            "json" => {
                serde_json::from_slice::<serde_json::Value>(&bytes).expect("valid json");
            }
            // Each format is checked against its own marker.
            "junit" => {
                let text = String::from_utf8_lossy(&bytes);
                assert!(
                    text.contains("<testsuite"),
                    "junit is not JUnit XML:\n{text}"
                );
                assert!(!text.contains("\"runs\""), "junit emitted SARIF");
            }
            "sarif" => {
                let doc: serde_json::Value =
                    serde_json::from_slice(&bytes).expect("sarif is not valid json");
                assert!(
                    doc["runs"].is_array(),
                    "sarif lacks its `runs` array: {doc}"
                );
                assert!(
                    doc["$schema"].as_str().is_some_and(|s| s.contains("sarif"))
                        || doc["version"].is_string(),
                    "sarif lacks a version/schema: {doc}"
                );
            }
            "pdf" => {
                assert!(bytes.starts_with(b"%PDF-"), "pdf lacks its header");
                assert!(
                    bytes.windows(5).any(|w| w == b"%%EOF"),
                    "pdf lacks its EOF marker"
                );
            }
            _ => {}
        }
    }
}

/// train -> the model is stored, describable, and usable to rank the next scan.
#[test]
fn a_trained_model_ranks_the_next_scan() {
    let j = Journey::new("model");
    let o = exfil(&j, &["scan", j.tree.to_str().unwrap()]);
    assert!(o.status.success(), "{}", err(&o));

    let trained = exfil(&j, &["train"]);
    assert!(trained.status.success(), "{}", err(&trained));

    // The tree has both labels, so training must produce a model.
    let listed = exfil(&j, &["model", "list"]);
    assert!(
        out(&listed).contains("default"),
        "no model was stored:\n{}\n{}",
        out(&trained),
        out(&listed)
    );
    assert!(out(&exfil(&j, &["model", "get"])).contains("states"));

    // A budgeted scan reports its coverage, so it doesn't read as clean.
    let budgeted = exfil(&j, &["scan", "--budget", "30%", j.tree.to_str().unwrap()]);
    assert!(budgeted.status.success(), "{}", err(&budgeted));
    assert!(
        out(&budgeted).contains("coverage"),
        "a budgeted scan must state its coverage:\n{}",
        out(&budgeted)
    );

    // It also refuses `--fail-on`.
    let both = exfil(
        &j,
        &[
            "scan",
            "--budget",
            "30%",
            "--fail-on",
            "high",
            j.tree.to_str().unwrap(),
        ],
    );
    assert!(!both.status.success(), "a partial scan certified a tree");
}

/// MCP reads the same store the CLI just wrote and agrees with it.
#[test]
fn mcp_sees_what_the_cli_just_scanned() {
    use std::io::Write;
    use std::process::Stdio;

    let j = Journey::new("mcp");
    let o = exfil(&j, &["scan", "-n", "shared", j.tree.to_str().unwrap()]);
    assert!(o.status.success(), "{}", err(&o));

    let mut child = Command::new(env!("CARGO_BIN_EXE_exfil"))
        .arg("--store")
        .arg(&j.store)
        .arg("mcp")
        .env("EXFIL_CATALOG_DIR", &j.catalog)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn mcp");
    let requests = concat!(
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"run_list","arguments":{}}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"search","arguments":{"query":"run=shared"}}}"#,
        "\n",
    );
    child
        .stdin
        .take()
        .unwrap()
        .write_all(requests.as_bytes())
        .unwrap();
    let mcp = child.wait_with_output().unwrap();
    let text = String::from_utf8_lossy(&mcp.stdout);
    let mut lines = text.lines();

    let runs: serde_json::Value = serde_json::from_str(lines.next().expect("run_list")).unwrap();
    let listed = runs["result"]["content"][0]["text"].as_str().unwrap();
    assert!(listed.contains("shared"), "{listed}");

    let found: serde_json::Value = serde_json::from_str(lines.next().expect("search")).unwrap();
    let hits = found["result"]["content"][0]["text"].as_str().unwrap();
    assert!(hits.contains("aws-access-key-id"), "{hits}");
}

/// Piped output is never fitted to a window, so `path:line:col` stays whole.
#[test]
fn piped_output_is_never_truncated() {
    let j = Journey::new("pipe");
    let o = exfil(&j, &["scan", j.tree.to_str().unwrap()]);
    assert!(o.status.success(), "{}", err(&o));

    // stdout here is a pipe, so full absolute paths must survive intact.
    // Compare against the path as given, not canonicalized: macOS maps `/tmp`
    // to `/private/tmp` and Windows adds a `\\?\` prefix.
    let listed = out(&exfil(&j, &["search", ""]));
    let root = j.tree.display().to_string();
    assert!(
        listed.lines().any(|l| l.contains(&root)),
        "an absolute path was truncated in piped output:\n{listed}"
    );
    // Only the location must be unfitted; a snippet from a long line can
    // still carry an ellipsis.
    for line in listed.lines().filter(|l| l.contains(&root)) {
        let location = line.split_whitespace().next().unwrap_or_default();
        assert!(
            !location.contains('…'),
            "a location prefix was elided in piped output: {location}"
        );
    }
}

/// The store directory is never scanned into itself.
#[test]
fn a_scan_does_not_ingest_its_own_store() {
    let j = Journey::new("selfscan");
    // Put the store inside the tree.
    let store = j.tree.join(".exfil");
    let run = |args: &[&str]| -> Output {
        Command::new(env!("CARGO_BIN_EXE_exfil"))
            .arg("--store")
            .arg(&store)
            .args(args)
            .env("EXFIL_CATALOG_DIR", &j.catalog)
            .output()
            .expect("run exfil")
    };
    assert!(run(&["scan", j.tree.to_str().unwrap()]).status.success());
    let first: serde_json::Value =
        serde_json::from_str(&out(&run(&["report", "-f", "json"]))).unwrap();
    assert!(run(&["scan", j.tree.to_str().unwrap()]).status.success());
    let second: serde_json::Value =
        serde_json::from_str(&out(&run(&["report", "-f", "json"]))).unwrap();

    assert_eq!(
        first["summary"]["files"], second["summary"]["files"],
        "the store's own files were scanned back into it"
    );
}

/// A target string alone can't make exfil reach a remote system. Nothing here
/// opens a socket: the refusal comes before any connection.
#[test]
fn network_targets_are_refused_without_active() {
    let j = Journey::new("permission");

    for target in ["example.invalid:22", "https://example.invalid/"] {
        let o = exfil(&j, &["scan", target]);
        assert!(!o.status.success(), "{target} was scanned without --active");
        assert!(err(&o).contains("--active"), "{target}: {}", err(&o));
    }

    // `--passive` gets its own error.
    let o = exfil(&j, &["scan", "--passive", "example.invalid:22"]);
    assert!(!o.status.success());
    assert!(err(&o).contains("not local"), "{}", err(&o));

    // A local tree is unaffected, with or without `--passive`.
    let o = exfil(&j, &["scan", "--passive", j.tree.to_str().unwrap()]);
    assert!(o.status.success(), "{}", err(&o));
}

/// Plugin settings can be scripted, are validated, and report where each
/// value came from.
#[test]
fn plugin_settings_round_trip_without_a_prompt() {
    let j = Journey::new("plugin");

    assert!(out(&exfil(&j, &["plugin", "list"])).contains("scan"));

    // A fresh setting reports itself as coming from the built-in default.
    let before = out(&exfil(&j, &["plugin", "get", "scan"]));
    assert!(before.contains("top-ports"), "{before}");
    assert!(before.contains("[default]"), "{before}");

    // Setting it stores an override, and the provenance changes to say so.
    let set = exfil(&j, &["plugin", "set", "scan", "top-ports", "500"]);
    assert!(set.status.success(), "{}", err(&set));
    let after = out(&exfil(&j, &["plugin", "get", "scan"]));
    assert!(after.contains("500"), "{after}");
    assert!(after.contains("[override]"), "{after}");

    // An out-of-range value is refused, not stored and ignored at read time.
    let bad = exfil(&j, &["plugin", "set", "scan", "top-ports", "99999"]);
    assert!(!bad.status.success());
    assert!(err(&bad).contains("out of range"), "{}", err(&bad));
    assert!(
        out(&exfil(&j, &["plugin", "get", "scan"])).contains("500"),
        "a rejected value disturbed the stored one"
    );

    // Unknown names are rejected by name.
    assert!(!exfil(&j, &["plugin", "set", "scan", "nope", "1"])
        .status
        .success());
    assert!(!exfil(&j, &["plugin", "get", "nosuch"]).status.success());

    // Removing restores the layer underneath; removing twice is not an error.
    let rm = exfil(&j, &["plugin", "remove", "scan", "top-ports"]);
    assert!(rm.status.success(), "{}", err(&rm));
    assert!(out(&exfil(&j, &["plugin", "get", "scan"])).contains("[default]"));
    assert!(out(&exfil(&j, &["plugin", "remove", "scan", "top-ports"])).contains("no override"));
}

/// MCP plugin overrides are validated against the same schemas as the CLI,
/// and can be removed.
#[test]
fn mcp_plugin_settings_validate_and_can_be_undone() {
    use std::io::Write;
    use std::process::Stdio;

    let j = Journey::new("mcpplugin");

    // One MCP session per step: the store can only be inspected between
    // sessions.
    let session = |requests: String| -> Vec<String> {
        let mut child = Command::new(env!("CARGO_BIN_EXE_exfil"))
            .arg("--store")
            .arg(&j.store)
            .arg("mcp")
            .env("EXFIL_CATALOG_DIR", &j.catalog)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn mcp");
        child
            .stdin
            .take()
            .unwrap()
            .write_all(requests.as_bytes())
            .unwrap();
        let done = child.wait_with_output().unwrap();
        String::from_utf8_lossy(&done.stdout)
            .lines()
            .map(str::to_string)
            .collect()
    };
    let call = |name: &str, args: &str| {
        format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"{name}","arguments":{args}}}}}"#
        )
    };

    let replies = session(format!(
        "{}\n{}\n",
        call(
            "plugin_set",
            r#"{"plugin":"web","key":"max-pages","value":"99999"}"#
        ),
        call(
            "plugin_set",
            r#"{"plugin":"web","key":"max-pages","value":"200"}"#
        ),
    ));
    // Out of range is refused.
    assert!(replies[0].contains("out of range"), "{}", replies[0]);
    assert!(replies[0].contains(r#""field":"value""#), "{}", replies[0]);
    assert!(replies[1].contains("200"), "{}", replies[1]);

    // The CLI sees what the agent wrote.
    let seen = out(&exfil(&j, &["plugin", "get", "web"]));
    assert!(
        seen.contains("[override]") && seen.contains("200"),
        "{seen}"
    );

    // The agent can remove it again.
    let replies = session(format!(
        "{}\n",
        call("plugin_remove", r#"{"plugin":"web","key":"max-pages"}"#)
    ));
    assert!(replies[0].contains("removed"), "{}", replies[0]);
    assert!(out(&exfil(&j, &["plugin", "get", "web"])).contains("[default]"));
}

/// A closed reader ends the pipeline without a panic (`exfil search | head -1`
/// used to print a backtrace, since Rust ignores SIGPIPE).
#[test]
fn a_closed_pipe_is_not_a_crash() {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;

    let j = Journey::new("pipe-close");
    assert!(exfil(&j, &["scan", j.tree.to_str().unwrap()])
        .status
        .success());

    let mut child = Command::new(env!("CARGO_BIN_EXE_exfil"))
        .arg("--store")
        .arg(&j.store)
        .arg("search")
        .env("EXFIL_CATALOG_DIR", &j.catalog)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn exfil");

    // Read one line, then drop the pipe, like `head -1`.
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let mut first = String::new();
    reader.read_line(&mut first).unwrap();
    drop(reader);

    let done = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&done.stderr);
    assert!(
        !stderr.contains("panicked"),
        "a closed pipe panicked instead of ending quietly:\n{stderr}"
    );
    assert!(
        done.status.success(),
        "closed pipe exited {:?}:\n{stderr}",
        done.status.code()
    );
}

/// If stdout closes before `--fail-on` is evaluated, the scan must not exit 0.
#[test]
fn a_closed_pipe_does_not_pass_the_gate() {
    use std::process::Stdio;

    let j = Journey::new("pipe-gate");
    let mut child = Command::new(env!("CARGO_BIN_EXE_exfil"))
        .arg("--store")
        .arg(&j.store)
        .args(["scan", "--fail-on", "info", j.tree.to_str().unwrap()])
        .env("EXFIL_CATALOG_DIR", &j.catalog)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn exfil");
    drop(child.stdout.take());

    let done = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&done.stderr);
    assert!(!stderr.contains("panicked"), "{stderr}");
    assert_ne!(done.status.code(), Some(0), "{stderr}");
}

/// The `--fail-on` gate is bounded by the scanned tree on a path boundary,
/// not a string prefix a sibling directory shares.
#[test]
fn fail_on_does_not_match_a_sibling_by_prefix() {
    let j = Journey::new("gate-prefix");

    // `app-legacy` shares a string prefix with `app` but is a different tree.
    let legacy = j.base.join("app-legacy");
    std::fs::create_dir_all(&legacy).unwrap();
    std::fs::write(
        legacy.join("leak.env"),
        "export AWS_ACCESS_KEY_ID=AKIA0123456789ABCDEF\n",
    )
    .unwrap();
    let app = j.base.join("app");
    std::fs::create_dir_all(&app).unwrap();
    std::fs::write(app.join("ok.rs"), "fn main() {}\n").unwrap();

    assert!(exfil(&j, &["scan", legacy.to_str().unwrap()])
        .status
        .success());

    let o = exfil(
        &j,
        &["scan", app.to_str().unwrap(), "--fail-on", "critical"],
    );
    assert!(
        o.status.success(),
        "gated on a sibling that merely shares a prefix:\n{}",
        err(&o)
    );
}

/// A missing target is an error, not an empty tree that passes the gate.
#[test]
fn a_missing_target_is_an_error_not_a_clean_scan() {
    let j = Journey::new("missing");
    let missing = j.base.join("does-not-exist");

    let o = exfil(
        &j,
        &["scan", missing.to_str().unwrap(), "--fail-on", "critical"],
    );
    assert!(
        !o.status.success(),
        "a missing path scanned clean:\n{}",
        out(&o)
    );
    assert!(err(&o).contains("does not exist"), "{}", err(&o));
}

// Dependency vulnerability matching (OSV)

/// Run `exfil` with an explicit config file, so the real config (and its
/// `[[update]]` entries) can't affect the test.
fn exfil_cfg(sb: &Journey, cfg: &std::path::Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_exfil"))
        .arg("--store")
        .arg(&sb.store)
        .arg("--config")
        .arg(cfg)
        .args(args)
        .env("EXFIL_CATALOG_DIR", &sb.catalog)
        .output()
        .expect("run exfil")
}

/// A config file in the sandbox; `osv` adds an `[[update]]` entry for OSV.
fn write_config(sb: &Journey, osv: bool) -> PathBuf {
    let path = sb.base.join(if osv { "osv.toml" } else { "plain.toml" });
    let mut text = String::from("[[update]]\nname = \"security\"\nref = \"builtin://security\"\n");
    if osv {
        text.push_str("\n[[update]]\nname = \"osv\"\nref = \"osv://all\"\n");
    }
    std::fs::write(&path, text).unwrap();
    path
}

/// A fixture OSV index for npm in the sandbox catalog: lodash < 4.17.19 is
/// vulnerable (GHSA-p6mc-m468-83gw / CVE-2020-8203).
fn write_npm_index(sb: &Journey) {
    write_npm_index_at(&sb.catalog.join("osv"));
}

/// [`write_npm_index`] into any OSV directory.
fn write_npm_index_at(dir: &std::path::Path) {
    use exfil_scan::vuln::{
        write_index, Advisory, Ecosystem, Event, Index, IndexMeta, Range, RangeKind,
    };
    let index = Index {
        ecosystem: Ecosystem::Npm,
        by_package: std::collections::HashMap::from([(
            "lodash".to_string(),
            vec![Advisory {
                id: "GHSA-p6mc-m468-83gw".into(),
                aliases: vec!["CVE-2020-8203".into()],
                summary: "Prototype Pollution in lodash".into(),
                severity: Some(exfil_core::Severity::High),
                cvss: None,
                cwe: vec![],
                ranges: vec![Range {
                    kind: RangeKind::Semver,
                    events: vec![
                        Event::Introduced("0".into()),
                        Event::Fixed("4.17.19".into()),
                    ],
                }],
                versions: vec![],
            }],
        )]),
    };
    let meta = IndexMeta {
        ecosystem: "npm".into(),
        downloaded_unix: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
        advisories: 1,
    };
    write_index(dir, &index, &meta).unwrap();
}

/// A project directory holding a lockfile that pins vulnerable lodash.
fn lockfile_project(sb: &Journey) -> PathBuf {
    let app = sb.base.join("web");
    std::fs::create_dir_all(&app).unwrap();
    std::fs::write(
        app.join("package-lock.json"),
        r#"{
  "lockfileVersion": 3,
  "packages": {
    "": { "name": "web" },
    "node_modules/lodash": { "version": "4.17.15" }
  }
}"#,
    )
    .unwrap();
    app
}

#[test]
fn a_vulnerable_lockfile_is_reported_offline() {
    let j = Journey::new("osv-match");
    let cfg = write_config(&j, true);
    write_npm_index(&j);
    let app = lockfile_project(&j);

    let o = exfil_cfg(&j, &cfg, &["scan", app.to_str().unwrap()]);
    assert!(o.status.success(), "{}", err(&o));

    let s = exfil_cfg(&j, &cfg, &["search", "rule=vulnerable-dependency"]);
    assert_eq!(finding_count(&out(&s)), 1, "{}", out(&s));
    assert!(
        out(&s).contains("npm install lodash@4.17.19"),
        "{}",
        out(&s)
    );
}

#[test]
fn fail_on_refuses_unchecked_lockfiles_once_opted_in() {
    let j = Journey::new("osv-gate-optin");
    let cfg = write_config(&j, true);
    let app = lockfile_project(&j);

    let o = exfil_cfg(
        &j,
        &cfg,
        &["scan", app.to_str().unwrap(), "--fail-on", "critical"],
    );
    assert_eq!(
        o.status.code(),
        Some(2),
        "stdout:\n{}\nstderr:\n{}",
        out(&o),
        err(&o)
    );
    assert!(
        err(&o).contains("not checked for vulnerabilities"),
        "{}",
        err(&o)
    );
}

#[test]
fn fail_on_warns_but_passes_before_opting_in() {
    let j = Journey::new("osv-gate-plain");
    let cfg = write_config(&j, false);
    let app = lockfile_project(&j);

    let o = exfil_cfg(
        &j,
        &cfg,
        &["scan", app.to_str().unwrap(), "--fail-on", "critical"],
    );
    assert_eq!(o.status.code(), Some(0), "{}", err(&o));
    assert!(
        err(&o).contains("lockfile(s) not checked for vulnerabilities"),
        "{}",
        err(&o)
    );
}

#[test]
fn updating_vuln_data_rechecks_unchanged_lockfiles() {
    let j = Journey::new("osv-rescan");
    let cfg = write_config(&j, true);
    let app = lockfile_project(&j);

    // No data yet: the lockfile is recorded as unchecked.
    assert!(exfil_cfg(&j, &cfg, &["scan", app.to_str().unwrap()])
        .status
        .success());
    let s = exfil_cfg(&j, &cfg, &["search", "rule=vulnerability-data-missing"]);
    assert_eq!(finding_count(&out(&s)), 1, "{}", out(&s));

    // Data arrives; nothing in the tree changed.
    write_npm_index(&j);
    let o = exfil_cfg(&j, &cfg, &["scan", app.to_str().unwrap()]);
    assert!(o.status.success(), "{}", err(&o));
    assert_eq!(unchanged_count(&out(&o)), 0, "{}", out(&o));

    let s = exfil_cfg(&j, &cfg, &["search", "rule=vulnerable-dependency"]);
    assert_eq!(finding_count(&out(&s)), 1, "{}", out(&s));
    let s = exfil_cfg(&j, &cfg, &["search", "rule=vulnerability-data-missing"]);
    assert_eq!(finding_count(&out(&s)), 0, "{}", out(&s));
}

#[test]
fn an_unknown_osv_ecosystem_is_a_command_error_listing_the_known_ones() {
    let sb = Journey::new("osv-unknown");
    let cfg = write_config(&sb, false);
    let out = exfil_cfg(&sb, &cfg, &["dataset", "update", "osv://nonsense"]);
    assert!(!out.status.success(), "a mistyped ecosystem must fail");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("unknown OSV ecosystem"), "{err}");
    assert!(
        err.contains("ubuntu") && err.contains("rocky-linux"),
        "{err}"
    );
}

// Container images

/// Run `exfil` with `cfg` and isolated registry credentials, so the real
/// `~/.docker/config.json` isn't used.
fn exfil_img(sb: &Journey, cfg: &std::path::Path, args: &[&str]) -> Output {
    let docker = sb.base.join("docker");
    std::fs::create_dir_all(&docker).unwrap();
    Command::new(env!("CARGO_BIN_EXE_exfil"))
        .arg("--store")
        .arg(&sb.store)
        .arg("--config")
        .arg(cfg)
        .args(args)
        .env("EXFIL_CATALOG_DIR", &sb.catalog)
        .env("DOCKER_CONFIG", &docker)
        .env("XDG_RUNTIME_DIR", &docker)
        .output()
        .expect("run exfil")
}

/// A fixture Debian index: openssl before 3.0.11-1~deb12u2 is vulnerable in
/// Debian 12 (DSA-5532-1 / CVE-2023-5363).
fn write_debian_index(sb: &Journey) {
    use exfil_scan::vuln::{
        os_key, write_index, Advisory, Ecosystem, Event, Index, IndexMeta, Range, RangeKind,
    };
    let index = Index {
        ecosystem: Ecosystem::Debian,
        by_package: std::collections::HashMap::from([(
            os_key("12", "openssl"),
            vec![Advisory {
                id: "DSA-5532-1".into(),
                aliases: vec!["CVE-2023-5363".into()],
                summary: "openssl security update".into(),
                severity: Some(exfil_core::Severity::High),
                cvss: None,
                cwe: vec![],
                ranges: vec![Range {
                    kind: RangeKind::Ecosystem,
                    events: vec![
                        Event::Introduced("0".into()),
                        Event::Fixed("3.0.11-1~deb12u2".into()),
                    ],
                }],
                versions: vec![],
            }],
        )]),
    };
    let meta = IndexMeta {
        ecosystem: "Debian".into(),
        downloaded_unix: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
        advisories: 1,
    };
    write_index(&sb.catalog.join("osv"), &index, &meta).unwrap();
}

const DPKG_STATUS: &[u8] = b"Package: libssl3\nStatus: install ok installed\nVersion: 3.0.11-1~deb12u1\nSource: openssl (3.0.11-1~deb12u1)\nArchitecture: amd64\n\n";

/// A two-layer image: layer 1 is a distro with a vulnerable libssl3 and an
/// AWS key; layer 2 deletes the key (which stays in layer 1).
fn image_registry(os_release: &'static [u8]) -> exfil_remote::image::testreg::Registry {
    use exfil_remote::image::testreg::{Image, Layer, Options, Registry};
    Registry::start(Options {
        repo: "test".into(),
        tag: "1".into(),
        images: vec![Image {
            os: "linux",
            arch: "amd64",
            layers: vec![
                Layer::gz(&[
                    ("etc/os-release", os_release),
                    ("var/lib/dpkg/status", DPKG_STATUS),
                    (
                        "root/.aws/credentials",
                        b"aws_access_key_id = AKIA0123456789ABCDEF\n",
                    ),
                ]),
                Layer::gz(&[("root/.aws/.wh.credentials", b"")]),
            ],
            history: vec!["ADD rootfs.tar /", "RUN rm /root/.aws/credentials"],
        }],
        ..Options::default()
    })
}

const DEBIAN_12: &[u8] =
    b"ID=debian\nVERSION_ID=\"12\"\nPRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\n";

#[test]
fn an_image_from_a_registry_is_scanned_offline_for_os_packages_and_secrets() {
    let j = Journey::new("image-scan");
    let cfg = write_config(&j, true);
    write_debian_index(&j);
    let reg = image_registry(DEBIAN_12);
    let spec = format!("image://{}/test:1", reg.addr);

    let o = exfil_img(
        &j,
        &cfg,
        &[
            "scan",
            &spec,
            "--platform",
            "linux/amd64",
            "--fail-on",
            "high",
        ],
    );
    assert_eq!(o.status.code(), Some(2), "{}\n{}", out(&o), err(&o));
    let root = format!("{}/test:1@sha256:", reg.addr);
    assert!(
        err(&o).contains(&format!("image {root}")) && err(&o).contains("1 packages checked"),
        "{}",
        err(&o)
    );

    let v = exfil_img(&j, &cfg, &["search", "rule=vulnerable-dependency"]);
    assert_eq!(finding_count(&out(&v)), 1, "{}", out(&v));
    assert!(
        out(&v).contains(&root) && out(&v).contains("!/var/lib/dpkg/status"),
        "{}",
        out(&v)
    );

    // The key itself is masked in the store, so look at every finding.
    let s = exfil_img(&j, &cfg, &["search", ""]);
    assert!(
        out(&s).contains("!layer-1!/root/.aws/credentials"),
        "{}",
        out(&s)
    );
    assert!(out(&s).contains("deleted in layer 2"), "{}", out(&s));
}

#[test]
fn an_unknown_distro_fails_the_gate_once_opted_in() {
    let j = Journey::new("image-unknown-distro");
    let cfg = write_config(&j, true);
    write_debian_index(&j);
    let reg = image_registry(b"ID=fedora\nVERSION_ID=40\nPRETTY_NAME=\"Fedora Linux 40\"\n");
    let spec = format!("image://{}/test:1", reg.addr);

    // Only the gate decides here: the AWS key is High, so gate on Critical.
    let o = exfil_img(&j, &cfg, &["scan", &spec, "--fail-on", "critical"]);
    assert_eq!(o.status.code(), Some(2), "{}\n{}", out(&o), err(&o));
    assert!(err(&o).contains("OS packages"), "{}", err(&o));
}

#[test]
fn image_scans_do_not_need_active_but_refuse_passive() {
    let j = Journey::new("image-modes");
    let cfg = write_config(&j, false);
    let reg = image_registry(DEBIAN_12);
    let spec = format!("image://{}/test:1", reg.addr);

    let o = exfil_img(&j, &cfg, &["scan", &spec, "--passive"]);
    assert!(!o.status.success());
    assert!(err(&o).contains("is not local"), "{}", err(&o));
    assert_eq!(
        reg.blob_requests.load(std::sync::atomic::Ordering::SeqCst),
        0
    );

    let o = exfil_img(&j, &cfg, &["scan", &spec]);
    assert!(o.status.success(), "{}", err(&o));
}

#[test]
fn prune_images_empties_the_layer_cache() {
    let j = Journey::new("image-prune");
    let cfg = write_config(&j, false);
    let reg = image_registry(DEBIAN_12);
    let spec = format!("image://{}/test:1", reg.addr);
    let o = exfil_img(&j, &cfg, &["scan", &spec]);
    assert!(o.status.success(), "{}", err(&o));
    let cache = j.catalog.join("images");
    assert!(cache
        .join("blobs/sha256")
        .read_dir()
        .unwrap()
        .next()
        .is_some());

    let p = exfil_img(&j, &cfg, &["dataset", "prune-images"]);
    assert!(p.status.success(), "{}", err(&p));
    assert!(out(&p).contains("freed"), "{}", out(&p));
    assert!(!cache.exists() || cache.read_dir().unwrap().next().is_none());
}

// Web crawling: rendered by default, `--static` for plain HTTP

/// Serve `pages` (path -> (content type, body)) on loopback; returns the base
/// URL, e.g. `http://127.0.0.1:PORT`.
fn site(pages: &'static [(&'static str, &'static str, &'static str)]) -> String {
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let port = server.server_addr().to_ip().unwrap().port();
    std::thread::spawn(move || {
        for req in server.incoming_requests() {
            let hit = pages.iter().find(|(path, _, _)| *path == req.url());
            let resp = match hit {
                Some((_, ctype, body)) => tiny_http::Response::from_string(*body)
                    .with_header(tiny_http::Header::from_bytes("Content-Type", *ctype).unwrap()),
                None => tiny_http::Response::from_string("missing").with_status_code(404),
            };
            let _ = req.respond(resp);
        }
    });
    format!("http://127.0.0.1:{port}")
}

/// A page whose AWS key exists only after its script runs, plus a linked
/// script holding a key of its own.
const JS_SITE: &[(&str, &str, &str)] = &[
    (
        "/",
        "text/html",
        r#"<html><body><p id="k"></p>
<script>document.getElementById('k').textContent = 'AKIA' + 'ZZYYXXWWVVUUTTSS';</script>
<script src="/app.js"></script></body></html>"#,
    ),
    (
        "/app.js",
        "application/javascript",
        "var key = 'AKIA0123456789ABCDEF';\n",
    ),
];

#[test]
fn static_and_driver_conflict() {
    let j = Journey::new("static-driver");
    let o = exfil(
        &j,
        &[
            "scan",
            "-a",
            "--static",
            "--driver",
            "http://localhost:4444",
            "https://example.invalid/",
        ],
    );
    assert!(!o.status.success());
    assert!(err(&o).contains("--static"), "{}", err(&o));
    assert!(err(&o).contains("cannot be used with"), "{}", err(&o));
}

#[test]
fn a_missing_configured_browser_fails_with_both_remedies() {
    let j = Journey::new("missing-browser");
    let cfg = j.base.join("browser.toml");
    std::fs::write(&cfg, "[plugins.web]\nbrowser = \"/nonexistent/chrome\"\n").unwrap();
    let base = site(JS_SITE);
    let o = exfil_cfg(&j, &cfg, &["scan", "-a", &format!("{base}/")]);
    assert!(!o.status.success(), "{}", err(&o));
    assert!(err(&o).contains("/nonexistent/chrome"), "{}", err(&o));
    assert!(err(&o).contains("--static"), "{}", err(&o));
    assert!(err(&o).contains("[plugins.web] browser"), "{}", err(&o));
}

#[test]
fn static_crawl_still_scans_linked_scripts() {
    let j = Journey::new("static-crawl");
    let base = site(JS_SITE);
    let o = exfil(&j, &["scan", "-a", "--static", &format!("{base}/")]);
    assert!(o.status.success(), "{}", err(&o));
    assert!(
        err(&o).contains(&format!("crawling {base}/")),
        "{}",
        err(&o)
    );
    let s = exfil(&j, &["search", "rule=aws-access-key-id"]);
    assert!(out(&s).contains(&format!("{base}/app.js")), "{}", out(&s));
    // No browser ran, so the key the page's script builds was never seen.
    assert_eq!(finding_count(&out(&s)), 1, "{}", out(&s));
}

#[test]
fn the_default_crawl_renders_with_chrome() {
    let chrome = std::env::var_os("EXFIL_CHROME")
        .map(PathBuf::from)
        .or_else(exfil_remote::browser::install::find_on_path);
    let Some(chrome) = chrome else {
        println!("skipped: no Chrome (set EXFIL_CHROME or install one on PATH)");
        return;
    };
    let j = Journey::new("rendered-crawl");
    let base = site(JS_SITE);
    let o = Command::new(env!("CARGO_BIN_EXE_exfil"))
        .arg("--store")
        .arg(&j.store)
        .args(["scan", "-a", &format!("{base}/")])
        .env("EXFIL_CATALOG_DIR", &j.catalog)
        .env("EXFIL_CHROME", &chrome)
        .output()
        .expect("run exfil");
    assert!(o.status.success(), "{}", err(&o));
    let e = err(&o);
    assert!(
        e.contains(&format!("rendering {base}/ with headless Chrome")),
        "{e}"
    );
    assert!(e.contains("rendered 1 page(s) with headless Chrome"), "{e}");
    assert!(
        !e.contains("downloading"),
        "an explicit browser was replaced: {e}"
    );
    let s = exfil(&j, &["search", "rule=aws-access-key-id"]);
    // Both keys: the one the page's script wrote, and the script's own.
    assert_eq!(finding_count(&out(&s)), 2, "{}", out(&s));
    assert!(out(&s).contains(&format!("{base}/app.js")), "{}", out(&s));
}

#[test]
fn render_false_in_config_makes_static_the_default() {
    let j = Journey::new("render-false");
    let cfg = j.base.join("static.toml");
    std::fs::write(&cfg, "[plugins.web]\nrender = false\n").unwrap();
    let base = site(JS_SITE);
    let o = exfil_cfg(&j, &cfg, &["scan", "-a", &format!("{base}/")]);
    assert!(o.status.success(), "{}", err(&o));
    assert!(
        err(&o).contains(&format!("crawling {base}/")),
        "{}",
        err(&o)
    );
}

#[test]
fn a_cached_browser_is_reported_not_downloaded_again() {
    use exfil_remote::browser::install;
    let Some(platform) = install::host_platform() else {
        println!("skipped: no pinned headless Chrome for this platform");
        return;
    };
    let j = Journey::new("browser-cached");
    let exe = install::executable_in(
        &j.catalog
            .join("browser")
            .join(install::CHROME_VERSION)
            .join(platform),
        platform,
    );
    std::fs::create_dir_all(exe.parent().unwrap()).unwrap();
    std::fs::write(&exe, "").unwrap();

    let o = exfil(&j, &["dataset", "update", "browser://chrome"]);
    assert!(o.status.success(), "{}", err(&o));
    let want = format!(
        "headless Chrome {} at {}",
        install::CHROME_VERSION,
        exe.display()
    );
    assert!(out(&o).contains(&want), "{}", out(&o));
    assert!(!err(&o).contains("downloading"), "{}", err(&o));

    let p = exfil(&j, &["dataset", "prune-browser"]);
    assert!(p.status.success(), "{}", err(&p));
    assert!(out(&p).contains("freed"), "{}", out(&p));
    assert!(!j.catalog.join("browser").exists());
}

#[test]
fn an_unknown_browser_reference_is_an_error() {
    let j = Journey::new("browser-unknown");
    let o = exfil(&j, &["dataset", "update", "browser://firefox"]);
    assert!(!o.status.success(), "{}", out(&o));
    assert!(err(&o).contains("browser://chrome"), "{}", err(&o));
}

/// Send one JSON-RPC line per request to `exfil mcp`; returns each reply's
/// text, or its error message.
fn mcp_calls(j: &Journey, cfg: &std::path::Path, calls: &[serde_json::Value]) -> Vec<String> {
    use std::io::Write;
    use std::process::Stdio;
    let mut child = Command::new(env!("CARGO_BIN_EXE_exfil"))
        .arg("--store")
        .arg(&j.store)
        .arg("--config")
        .arg(cfg)
        .arg("mcp")
        .env("EXFIL_CATALOG_DIR", &j.catalog)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mcp");
    let mut input = String::new();
    for (id, call) in calls.iter().enumerate() {
        let req = serde_json::json!({
            "jsonrpc": "2.0", "id": id + 1, "method": "tools/call", "params": call
        });
        input.push_str(&format!("{req}\n"));
    }
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let done = child.wait_with_output().unwrap();
    String::from_utf8_lossy(&done.stdout)
        .lines()
        .map(|l| {
            let v: serde_json::Value = serde_json::from_str(l).unwrap();
            v["result"]["content"][0]["text"]
                .as_str()
                .or_else(|| v["error"]["message"].as_str())
                .unwrap_or_default()
                .to_string()
        })
        .collect()
}

#[test]
fn mcp_scans_render_by_default_and_take_static() {
    let j = Journey::new("mcp-static");
    let cfg = j.base.join("browser.toml");
    std::fs::write(&cfg, "[plugins.web]\nbrowser = \"/nonexistent/chrome\"\n").unwrap();
    let url = format!("{}/", site(JS_SITE));
    let replies = mcp_calls(
        &j,
        &cfg,
        &[
            serde_json::json!({"name": "scan", "arguments": {"target": url}}),
            serde_json::json!({"name": "scan", "arguments": {"target": url, "static": true}}),
            serde_json::json!({"name": "pull", "arguments": {"reference": "browser://firefox"}}),
        ],
    );
    assert_eq!(replies.len(), 3, "{replies:?}");
    // Rendering is the default, so the missing browser is an error naming it.
    assert!(replies[0].contains("/nonexistent/chrome"), "{}", replies[0]);
    assert!(replies[0].contains("--static"), "{}", replies[0]);
    // `static` crawls without a browser.
    assert!(
        !replies[1].contains("/nonexistent/chrome"),
        "{}",
        replies[1]
    );
    assert!(replies[1].contains("page(s)"), "{}", replies[1]);
    assert!(replies[2].contains("browser://chrome"), "{}", replies[2]);
}

/// Ctrl-C during a rendered crawl stops the scan and cleans up Chrome and its
/// temporary profile.
#[cfg(unix)]
#[test]
fn interrupting_a_rendered_crawl_leaves_no_chrome_behind() {
    interrupt_crawl(false);
}

/// The same, with the Ctrl-C landing while Chrome is still starting.
#[cfg(unix)]
#[test]
fn interrupting_chrome_while_it_starts_leaves_nothing_behind() {
    interrupt_crawl(true);
}

#[cfg(unix)]
fn interrupt_crawl(during_launch: bool) {
    let chrome = std::env::var_os("EXFIL_CHROME")
        .map(PathBuf::from)
        .or_else(exfil_remote::browser::install::find_on_path);
    let Some(chrome) = chrome else {
        println!("skipped: no Chrome (set EXFIL_CHROME or install one on PATH)");
        return;
    };
    let j = Journey::new(if during_launch {
        "interrupt-launch"
    } else {
        "interrupt"
    });
    // A page that never finishes loading keeps the crawl busy: its image is
    // on a socket that accepts nothing.
    let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let page: &'static str = Box::leak(
        format!(
            r#"<html><body><img src="http://{}/never.png">hold</body></html>"#,
            silent.local_addr().unwrap()
        )
        .into_boxed_str(),
    );
    let pages: &'static [(&str, &str, &str)] = Box::leak(Box::new([("/", "text/html", page)]));
    let base = site(pages);
    let tmp = j.base.join("tmp");
    std::fs::create_dir_all(&tmp).unwrap();
    // A slow-starting Chrome (as on a loaded CI runner), so the interrupt
    // lands while it is still launching.
    let chrome = if during_launch {
        let slow = j.base.join("slow-chrome");
        std::fs::write(
            &slow,
            format!("#!/bin/sh\nsleep 3\nexec '{}' \"$@\"\n", chrome.display()),
        )
        .unwrap();
        std::fs::set_permissions(&slow, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .unwrap();
        slow
    } else {
        chrome
    };
    let mut child = Command::new(env!("CARGO_BIN_EXE_exfil"))
        .arg("--store")
        .arg(&j.store)
        .args(["scan", "-a", &format!("{base}/")])
        .env("EXFIL_CATALOG_DIR", &j.catalog)
        .env("EXFIL_CHROME", &chrome)
        .env("TMPDIR", &tmp)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("run exfil");
    // Wait until Chrome is up: its profile appears in our TMPDIR.
    let started = std::time::Instant::now();
    while std::fs::read_dir(&tmp).unwrap().next().is_none() {
        assert!(started.elapsed().as_secs() < 20, "Chrome never started");
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    if !during_launch {
        // And until Chrome itself runs with that profile.
        while !Command::new("pgrep")
            .args(["-f", tmp.to_str().unwrap()])
            .output()
            .unwrap()
            .status
            .success()
        {
            assert!(started.elapsed().as_secs() < 30, "Chrome never ran");
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }
    std::thread::sleep(std::time::Duration::from_secs(1));
    let sent = Command::new("kill")
        .args(["-INT", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(sent.success());
    let status = child.wait().unwrap();
    assert!(!status.success());

    std::thread::sleep(std::time::Duration::from_secs(2));
    let left: Vec<_> = std::fs::read_dir(&tmp)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .collect();
    assert!(left.is_empty(), "profile left behind: {left:?}");
    let running = Command::new("pgrep")
        .args(["-f", tmp.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        running.stdout.is_empty(),
        "Chrome still running: {}",
        String::from_utf8_lossy(&running.stdout)
    );
}

// Published datasets (`exfil init`)

/// Serve the files in `dir` by name from a local HTTP server; a missing file
/// is a 404. Returns the base URL.
fn serve_dir(dir: PathBuf) -> String {
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", server.server_addr().to_ip().unwrap());
    std::thread::spawn(move || {
        for request in server.incoming_requests() {
            let name = request.url().trim_start_matches('/').to_string();
            let _ = match std::fs::read(dir.join(&name)) {
                Ok(b) => request.respond(tiny_http::Response::from_data(b)),
                Err(_) => request.respond(tiny_http::Response::empty(404)),
            };
        }
    });
    url
}

/// Publish a signed build into `<base>/site`: the npm fixture (other default
/// ecosystems empty), KEV and EPSS naming CVE-2020-8203, and one CWE.
/// Returns the site directory and the public key that verifies it.
fn publish_fixture(j: &Journey) -> (PathBuf, String) {
    use exfil_scan::vuln::threat::{write_epss, write_kev, Epss, KevEntry, ThreatMeta};
    use exfil_scan::vuln::{write_index, Ecosystem, Index, IndexMeta};
    use exfil_source::published::*;
    use std::io::Write;

    let src = j.base.join("src");
    write_npm_index_at(&src.join("osv"));
    for eco in Ecosystem::DEFAULT_UPDATE {
        if eco != Ecosystem::Npm {
            let index = Index {
                ecosystem: eco,
                by_package: Default::default(),
            };
            let meta = IndexMeta {
                ecosystem: eco.osv_name().into(),
                downloaded_unix: 1_764_900_000,
                advisories: 0,
            };
            write_index(&src.join("osv"), &index, &meta).unwrap();
        }
    }
    let tmeta = ThreatMeta {
        source: "test".into(),
        version: "v".into(),
        downloaded_unix: 1_764_900_000,
        records: 1,
    };
    let kev = KevEntry {
        cve: "CVE-2020-8203".into(),
        date_added: "2021-12-10".into(),
        due_date: "2021-12-24".into(),
        ransomware: false,
        name: "lodash".into(),
    };
    write_kev(&src.join("threat"), &[kev], &tmeta).unwrap();
    let scores = std::collections::HashMap::from([(
        "CVE-2020-8203".to_string(),
        Epss {
            score: 0.94,
            percentile: 0.97,
        },
    )]);
    write_epss(&src.join("threat"), &scores, &tmeta).unwrap();
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(br#"[{"id":"CWE-1321","name":"Prototype Pollution"}]"#)
        .unwrap();
    std::fs::create_dir_all(src.join("cwe")).unwrap();
    std::fs::write(src.join("cwe/cwe.json.gz"), gz.finish().unwrap()).unwrap();

    let site = j.base.join("site");
    std::fs::create_dir_all(&site).unwrap();
    let mut datasets = Vec::new();
    let mut add = |name: String, files: Vec<(&str, PathBuf)>| {
        let mut entry = DatasetEntry {
            name: name.clone(),
            records: 1,
            files: Vec::new(),
        };
        for (role, path) in files {
            let bytes = std::fs::read(&path).unwrap();
            let file = format!(
                "{}-20261205.{}",
                name.replace('/', "-"),
                if role == "data" {
                    "json.gz"
                } else {
                    "meta.json"
                }
            );
            std::fs::write(site.join(&file), &bytes).unwrap();
            use sha2::Digest;
            entry.files.push(FileEntry {
                role: role.into(),
                file,
                sha256: hex::encode(sha2::Sha256::digest(&bytes)),
                size: bytes.len() as u64,
            });
        }
        datasets.push(entry);
    };
    for eco in Ecosystem::DEFAULT_UPDATE {
        let stem = eco.file_stem();
        add(
            format!("osv/{stem}"),
            vec![
                ("data", src.join(format!("osv/{stem}.json.gz"))),
                ("meta", src.join(format!("osv/{stem}.meta.json"))),
            ],
        );
    }
    for name in ["kev", "epss"] {
        add(
            name.into(),
            vec![
                ("data", src.join(format!("threat/{name}.json.gz"))),
                ("meta", src.join(format!("threat/{name}.meta.json"))),
            ],
        );
    }
    add("cwe".into(), vec![("data", src.join("cwe/cwe.json.gz"))]);
    let trackers = src.join("tracker");
    for eco in exfil_scan::vuln::tracker::SOURCES {
        let stem = eco.file_stem();
        exfil_scan::vuln::tracker::write_tracker(
            &trackers,
            &exfil_scan::vuln::tracker::TrackerIndex::new(eco),
            &IndexMeta {
                ecosystem: eco.osv_name().into(),
                downloaded_unix: 1,
                advisories: 1,
            },
        )
        .unwrap();
        add(
            format!("tracker/{stem}"),
            vec![
                ("data", trackers.join(format!("{stem}.json.gz"))),
                ("meta", trackers.join(format!("{stem}.meta.json"))),
            ],
        );
    }

    let manifest = Manifest {
        format: FORMAT,
        exfil: "0.0.2".into(),
        built: "2026-12-05T03:00:00Z".into(),
        datasets,
    };
    let bytes = serde_json::to_vec_pretty(&manifest).unwrap();
    let (secret, public) = generate_keypair().unwrap();
    std::fs::write(site.join(manifest_name()), &bytes).unwrap();
    std::fs::write(site.join(signature_name()), sign(&bytes, &secret).unwrap()).unwrap();
    (site, public)
}

/// Run exfil against a published site.
fn exfil_published(j: &Journey, base: &str, key: &str, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_exfil"))
        .arg("--store")
        .arg(&j.store)
        .arg("--config")
        .arg(write_config(j, false))
        .args(args)
        .env("EXFIL_CATALOG_DIR", &j.catalog)
        .env("EXFIL_DATASETS_URL", base)
        .env("EXFIL_DATASETS_TEST_KEY", key)
        .output()
        .expect("run exfil")
}

#[test]
fn init_then_a_lockfile_scan_finds_the_vulnerability_offline() {
    let j = Journey::new("init");
    let (site, key) = publish_fixture(&j);
    let base = serve_dir(site);

    let o = exfil_published(&j, &base, &key, &["init"]);
    assert!(o.status.success(), "{}\n{}", out(&o), err(&o));
    assert!(out(&o).contains("installed osv/npm"), "{}", out(&o));
    assert!(out(&o).contains("installed kev"), "{}", out(&o));
    assert!(out(&o).contains("datasets built 2026-12-05"), "{}", out(&o));

    // A second run downloads nothing.
    let again = exfil_published(&j, &base, &key, &["init"]);
    assert!(
        out(&again).contains("osv/npm is up to date"),
        "{}",
        out(&again)
    );

    // The scan itself needs no network: point the publisher nowhere.
    let app = lockfile_project(&j);
    let o = exfil_published(
        &j,
        "http://127.0.0.1:9/",
        &key,
        &["scan", app.to_str().unwrap()],
    );
    assert!(o.status.success(), "{}", err(&o));
    let s = exfil_published(
        &j,
        "http://127.0.0.1:9/",
        &key,
        &["search", "rule=vulnerable-dependency"],
    );
    assert!(
        out(&s).contains("known exploited (CISA KEV since 2021-12-10)"),
        "{}",
        out(&s)
    );
    assert!(
        out(&s).contains("EPSS 94% (97th percentile)"),
        "{}",
        out(&s)
    );
}

#[test]
fn init_exits_non_zero_when_a_dataset_fails() {
    let j = Journey::new("init-fail");
    let (site, key) = publish_fixture(&j);
    std::fs::write(site.join("kev-20261205.json.gz"), b"tampered").unwrap();
    let base = serve_dir(site);
    let o = exfil_published(&j, &base, &key, &["init"]);
    assert!(!o.status.success(), "{}", out(&o));
    assert!(
        err(&o).contains("failed to update cisa://kev"),
        "{}",
        err(&o)
    );
    assert!(out(&o).contains("installed osv/npm"), "{}", out(&o));
}

/// A `.csproj` floating version can't be checked until the feed's versions
/// are known. After `versions://nuget` looks them up, the next scan resolves
/// it the way a restore would and checks that version, offline.
#[test]
fn a_nuget_floating_version_is_checked_once_its_versions_are_known() {
    use exfil_scan::vuln::{
        write_index, Advisory, Ecosystem, Event, Index, IndexMeta, Range, RangeKind,
    };
    let j = Journey::new("nuget-floating");
    let index = Index {
        ecosystem: Ecosystem::NuGet,
        by_package: std::collections::HashMap::from([(
            "vuln.pkg".to_string(),
            vec![Advisory {
                id: "GHSA-test-nuget".into(),
                aliases: vec!["CVE-2099-0001".into()],
                summary: "test".into(),
                severity: Some(exfil_core::Severity::High),
                cvss: None,
                cwe: vec![],
                ranges: vec![Range {
                    kind: RangeKind::Ecosystem,
                    events: vec![Event::Introduced("0".into()), Event::Fixed("1.0.4".into())],
                }],
                versions: vec![],
            }],
        )]),
    };
    let meta = IndexMeta {
        ecosystem: "NuGet".into(),
        downloaded_unix: 1,
        advisories: 1,
    };
    write_index(&j.catalog.join("osv"), &index, &meta).unwrap();
    let tree = j.base.join("tree");
    std::fs::create_dir_all(&tree).unwrap();
    std::fs::write(
        tree.join("app.csproj"),
        "<Project>\n  <ItemGroup>\n    <PackageReference Include=\"Vuln.Pkg\" Version=\"1.0.*\" />\n  </ItemGroup>\n</Project>\n",
    )
    .unwrap();
    let tree = tree.to_str().unwrap();
    let count = |rule: &str| finding_count(&out(&exfil(&j, &["search", &format!("rule={rule}")])));

    assert!(exfil(&j, &["scan", tree]).status.success());
    assert_eq!(count("dependency-check-incomplete"), 1);
    assert_eq!(count("vulnerable-dependency"), 0);

    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let base = format!("http://{}", server.server_addr());
    std::thread::spawn(move || {
        for req in server.incoming_requests() {
            let resp = if req.url() == "/vuln.pkg/index.json" {
                tiny_http::Response::from_string(r#"{"versions":["1.0.0","1.0.3","2.0.0"]}"#)
            } else {
                tiny_http::Response::from_string("").with_status_code(404)
            };
            let _ = req.respond(resp);
        }
    });
    let o = Command::new(env!("CARGO_BIN_EXE_exfil"))
        .args(["--store", j.store.to_str().unwrap()])
        .args(["dataset", "update", "versions://nuget"])
        .env("EXFIL_CATALOG_DIR", &j.catalog)
        .env("EXFIL_NUGET_URL", &base)
        .output()
        .expect("run exfil");
    assert!(o.status.success(), "{}", err(&o));
    assert!(out(&o).contains("looked up 1 NuGet"), "{}", out(&o));

    // 1.0.* is 1.0.3 on this feed, which the advisory covers.
    assert!(exfil(&j, &["scan", tree]).status.success());
    assert_eq!(count("vulnerable-dependency"), 1);
    assert_eq!(count("dependency-check-incomplete"), 0);
}

/// A Cargo.lock records no licenses. After `licenses://deps.dev` looks them
/// up, the next scan checks them, and the lookup isn't repeated.
#[test]
fn licenses_looked_up_on_deps_dev_are_checked_offline() {
    let j = Journey::new("licenses-deps-dev");
    let tree = j.base.join("tree");
    std::fs::create_dir_all(&tree).unwrap();
    std::fs::write(
        tree.join("Cargo.lock"),
        "version = 3\n\n[[package]]\nname = \"gpl-thing\"\nversion = \"1.0.0\"\n\
         source = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
    )
    .unwrap();
    let cfg = j.base.join("licenses.toml");
    std::fs::write(&cfg, "[plugins.license]\ndeny = [\"GPL-*\"]\n").unwrap();
    let tree = tree.to_str().unwrap();

    // Before the lookup there's no license to judge.
    let o = exfil_cfg(&j, &cfg, &["scan", tree]);
    assert!(o.status.success(), "{}", err(&o));
    let s = exfil_cfg(&j, &cfg, &["search", "rule=license-denied"]);
    assert_eq!(finding_count(&out(&s)), 0, "{}", out(&s));

    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let base = format!("http://{}", server.server_addr());
    let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = asked.clone();
    std::thread::spawn(move || {
        for req in server.incoming_requests() {
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let resp = if req.url() == "/systems/cargo/packages/gpl-thing/versions/1.0.0" {
                tiny_http::Response::from_string(r#"{"licenses":["GPL-3.0-only"]}"#)
            } else {
                tiny_http::Response::from_string("{}").with_status_code(404)
            };
            let _ = req.respond(resp);
        }
    });
    let update = || {
        Command::new(env!("CARGO_BIN_EXE_exfil"))
            .args(["--store", j.store.to_str().unwrap(), "--config"])
            .arg(&cfg)
            .args(["dataset", "update", "licenses://deps.dev"])
            .env("EXFIL_CATALOG_DIR", &j.catalog)
            .env("EXFIL_DEPSDEV_URL", &base)
            .output()
            .expect("run exfil")
    };
    let o = update();
    assert!(o.status.success(), "{}", err(&o));
    assert!(
        out(&o).contains("looked up 1 package license(s) on deps.dev, found 1"),
        "{}",
        out(&o)
    );

    // The rescan reads the cache, no network.
    let o = exfil_cfg(&j, &cfg, &["scan", tree]);
    assert!(o.status.success(), "{}", err(&o));
    let s = exfil_cfg(&j, &cfg, &["search", "rule=license-denied"]);
    assert_eq!(finding_count(&out(&s)), 1, "{}", out(&s));

    // Asked once only.
    let o = update();
    assert!(
        out(&o).contains("looked up 0 package license(s)"),
        "{}",
        out(&o)
    );
    assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[test]
fn a_failed_dataset_update_exits_non_zero_and_names_from_source() {
    let j = Journey::new("update-unpublished");
    let o = exfil_published(
        &j,
        "http://127.0.0.1:9/",
        "00",
        &["dataset", "update", "cisa://kev"],
    );
    assert_eq!(o.status.code(), Some(1), "{}", err(&o));
    assert!(err(&o).contains("--from-source"), "{}", err(&o));
    assert!(err(&o).contains("1 of 1 update(s) failed"), "{}", err(&o));
}

#[test]
fn keygen_never_prints_the_private_key() {
    let j = Journey::new("keygen");
    let file = j.base.join("signing.key");
    let o = exfil(&j, &["dataset", "keygen", file.to_str().unwrap()]);
    assert!(o.status.success(), "{}", err(&o));
    let secret = std::fs::read_to_string(&file).unwrap();
    assert_eq!(secret.trim().len(), 64, "32 bytes of hex");
    assert!(!out(&o).contains(secret.trim()));
    assert!(!err(&o).contains(secret.trim()));
    assert!(out(&o).contains("public key: "), "{}", out(&o));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    // Never overwrites a key.
    let again = exfil(&j, &["dataset", "keygen", file.to_str().unwrap()]);
    assert!(!again.status.success());
    assert_eq!(std::fs::read_to_string(&file).unwrap(), secret);
}

#[test]
fn publish_then_init_round_trips() {
    // A catalog with everything a build publishes: installed from the
    // fixture, plus Ubuntu (which init leaves out).
    let j = Journey::new("publish");
    let (site, key) = publish_fixture(&j);
    let o = exfil_published(&j, &serve_dir(site), &key, &["init"]);
    assert!(o.status.success(), "{}", err(&o));
    {
        use exfil_scan::vuln::{write_index, Ecosystem, Index, IndexMeta};
        let index = Index {
            ecosystem: Ecosystem::Ubuntu,
            by_package: Default::default(),
        };
        let meta = IndexMeta {
            ecosystem: "Ubuntu".into(),
            downloaded_unix: 1_764_900_000,
            advisories: 0,
        };
        write_index(&j.catalog.join("osv"), &index, &meta).unwrap();
    }

    let keyfile = j.base.join("signing.key");
    let o = exfil(&j, &["dataset", "keygen", keyfile.to_str().unwrap()]);
    let public = out(&o)
        .lines()
        .find_map(|l| l.strip_prefix("public key: "))
        .unwrap()
        .trim()
        .to_string();
    let dist = j.base.join("dist");

    // No key, no publish.
    let o = exfil(
        &j,
        &[
            "dataset",
            "publish",
            "--out",
            dist.to_str().unwrap(),
            "--date",
            "20261206",
        ],
    );
    assert!(!o.status.success());
    assert!(err(&o).contains("EXFIL_SIGNING_KEY"), "{}", err(&o));

    let o = Command::new(env!("CARGO_BIN_EXE_exfil"))
        .arg("--store")
        .arg(&j.store)
        .args([
            "dataset",
            "publish",
            "--out",
            dist.to_str().unwrap(),
            "--date",
            "20261206",
        ])
        .env("EXFIL_CATALOG_DIR", &j.catalog)
        .env(
            "EXFIL_SIGNING_KEY",
            std::fs::read_to_string(&keyfile).unwrap(),
        )
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", err(&o));
    assert!(dist.join("manifest-v1.json.sig").exists());
    assert!(dist.join("osv-npm-20261206.json.gz").exists());
    assert!(dist.join("osv-ubuntu-20261206.json.gz").exists());
    assert!(dist.join("cwe-20261206.json.gz").exists());
    assert!(dist.join("kev-20261206.meta.json").exists());

    // A fresh machine installs what was published, verified with that key.
    let fresh = Journey::new("publish-fresh");
    let o = exfil_published(&fresh, &serve_dir(dist), &public, &["init", "--ubuntu"]);
    assert!(o.status.success(), "{}\n{}", out(&o), err(&o));
    for name in ["osv/npm", "osv/ubuntu", "kev", "epss", "cwe"] {
        assert!(
            out(&o).contains(&format!("installed {name} ")),
            "{name}: {}",
            out(&o)
        );
    }
    let cwe = exfil_published(&fresh, "http://127.0.0.1:9/", &public, &["cwe", "CWE-1321"]);
    assert!(
        out(&cwe).contains("Prototype Pollution"),
        "{}{}",
        out(&cwe),
        err(&cwe)
    );
}
