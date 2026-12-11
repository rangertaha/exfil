//! The exfil graph store: an embedded, pure-Rust SurrealDB (SurrealKV engine).
//!
//! Two logical stores share this code, differing only in location and database
//! name: the *findings* store (local, under `--store`, wiped by `clean`) and the
//! *catalog* store (datasets + rules, in the user config dir, preserved across
//! `clean`). Both open with [`Store::open`]; the schema is idempotent.
//!
//! # Rust notes
//!
//! - Methods here are `async fn`: they don't block a thread while the database
//!   works; instead they return a *future* that a runtime (tokio) drives.
//!   Calling one does nothing until you `.await` it. Async spreads virally:
//!   anything that awaits must itself be `async`.
//! - SurrealDB's API is generic over the return type: `let x: Option<FileMeta> =
//!   db.upsert(...)`. You tell it what shape you expect with a type annotation,
//!   and serde does the conversion — mismatches are runtime errors, so the
//!   annotated type must match what was stored.
//! - Queries use `$name` placeholders with `.bind()` rather than string
//!   interpolation — same reason as SQL prepared statements: user-supplied
//!   values can never change the query's structure (injection safety).

use std::collections::HashMap;
use std::path::Path;

use anyhow::{bail, Context, Result};
use exfil_core::{CweEntry, Dataset, FileMeta, Match, Rule};
use serde::{Deserialize, Serialize};
use surrealdb::engine::any::{self, Any};
use surrealdb::opt::auth::Root;
use surrealdb::types::{RecordId, ToSql};
use surrealdb::Surreal;

/// The single SurrealDB namespace all exfil data lives under.
pub const NAMESPACE: &str = "exfil";

/// Decode query result `index` into serde types.
///
/// SurrealDB 4 decodes results through its own `SurrealValue` trait rather
/// than serde. exfil's domain types are serde-only — they live in `exfil-core`,
/// which must not depend on the database — so rows cross the boundary as
/// `serde_json::Value` (which SurrealDB implements `SurrealValue` for) and are
/// decoded with serde here.
fn take_json<T: serde::de::DeserializeOwned>(
    res: &mut surrealdb::IndexedResults,
    index: usize,
) -> Result<Vec<T>> {
    let rows: Vec<serde_json::Value> = res.take(index)?;
    rows.into_iter()
        .map(|v| serde_json::from_value(v).context("decode database row"))
        .collect()
}

/// Encode a serde value for `.bind()` / `.content()`; see [`take_json`].
fn to_json<T: Serialize>(value: &T) -> Result<serde_json::Value> {
    serde_json::to_value(value).context("encode value for the database")
}

/// Build an embedded SurrealKV endpoint for a filesystem path. An absolute path
/// is used so `surrealkv://<path>` is unambiguous (a leading `/` yields the
/// `surrealkv:///abs/path` file-URL form).
/// Embedded stores this process has open, by endpoint and database: see
/// [`Store::connect`].
type OpenStores = HashMap<(String, String), Store>;
static OPEN_STORES: std::sync::LazyLock<std::sync::Mutex<OpenStores>> =
    std::sync::LazyLock::new(Default::default);
static OPENING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// The runtime every embedded store is opened on.
///
/// SurrealDB 4 locks a store's directory exclusively, so a process can hold
/// only one connection to each store, and a connection's engine runs on the
/// runtime that opened it. Opening stores here, rather than on whichever
/// runtime asked first, lets every runtime in the process share that one
/// connection (queries reach it over channels), and it never shuts down under
/// them. A process normally has one runtime, but each `#[tokio::test]` has its
/// own, and they run in parallel.
static STORE_RUNTIME: std::sync::LazyLock<tokio::runtime::Runtime> =
    std::sync::LazyLock::new(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("exfil-store")
            .enable_all()
            .build()
            .expect("start the embedded store runtime")
    });

fn open_stores() -> std::sync::MutexGuard<'static, OpenStores> {
    OPEN_STORES.lock().unwrap_or_else(|e| e.into_inner())
}

fn surrealkv_endpoint(path: &Path) -> String {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|d| d.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    };
    format!("surrealkv://{}", abs.display())
}
/// Database name for the local findings store.
pub const DB_FINDINGS: &str = "findings";
/// Database name for the datasets/rules catalog.
pub const DB_CATALOG: &str = "catalog";

/// Idempotent schema: record tables, edge (relation) tables, and lookup
/// indexes. Applied on every open so an older store is migrated forward.
const SCHEMA: &str = r#"
-- record tables (content-hash ids where dedup matters)
DEFINE TABLE IF NOT EXISTS file SCHEMALESS;
DEFINE TABLE IF NOT EXISTS ast SCHEMALESS;
DEFINE TABLE IF NOT EXISTS indicators SCHEMALESS;
DEFINE TABLE IF NOT EXISTS source SCHEMALESS;
DEFINE TABLE IF NOT EXISTS dataset SCHEMALESS;
DEFINE TABLE IF NOT EXISTS rule SCHEMALESS;
DEFINE TABLE IF NOT EXISTS cwe SCHEMALESS;
DEFINE TABLE IF NOT EXISTS feed SCHEMALESS;
DEFINE TABLE IF NOT EXISTS finding SCHEMALESS;
DEFINE TABLE IF NOT EXISTS event SCHEMALESS;
DEFINE TABLE IF NOT EXISTS scan SCHEMALESS;
DEFINE TABLE IF NOT EXISTS plugin_setting SCHEMALESS;
DEFINE TABLE IF NOT EXISTS path_model SCHEMALESS;

-- graph edges connecting the records
DEFINE TABLE IF NOT EXISTS has_ast TYPE RELATION FROM file TO ast;
DEFINE TABLE IF NOT EXISTS has_indicators TYPE RELATION FROM file TO indicators;
DEFINE TABLE IF NOT EXISTS has_event TYPE RELATION FROM finding TO event;
DEFINE TABLE IF NOT EXISTS in_file TYPE RELATION FROM finding TO file;
DEFINE TABLE IF NOT EXISTS at_ast TYPE RELATION FROM finding TO ast;
DEFINE TABLE IF NOT EXISTS flagged_by TYPE RELATION FROM finding TO rule;
DEFINE TABLE IF NOT EXISTS from_dataset TYPE RELATION FROM rule TO dataset;
DEFINE TABLE IF NOT EXISTS from_source TYPE RELATION FROM dataset TO source;
DEFINE TABLE IF NOT EXISTS includes TYPE RELATION FROM scan TO file;
DEFINE TABLE IF NOT EXISTS contained_in TYPE RELATION FROM file TO file;

-- lookup indexes for the common queries (search by cwe/severity, path)
DEFINE INDEX IF NOT EXISTS finding_cwe ON finding FIELDS cwe;
DEFINE INDEX IF NOT EXISTS finding_severity ON finding FIELDS severity;
DEFINE INDEX IF NOT EXISTS file_path ON file FIELDS path;
DEFINE INDEX IF NOT EXISTS file_abs ON file FIELDS abs;
"#;

/// Everything one scanned file contributes to the store, for
/// [`Store::write_file`].
pub struct FileWrite<'a> {
    /// The file record (its `hash` is the record id).
    pub meta: &'a FileMeta,
    /// Findings in it; replaces any stored before.
    pub matches: &'a [Match],
    /// Its parsed AST's language and symbols, when there are symbols.
    pub ast: Option<(&'a str, serde_json::Value)>,
    /// Its extracted indicators, when there are any.
    pub indicators: Option<serde_json::Value>,
    /// The record id of the archive it was expanded from.
    pub contained_in: Option<&'a str>,
    /// Whether the findings' snippets were redacted. Recorded on each finding
    /// so a surface that must never show a secret (MCP) can withhold the
    /// snippets of a `--show-secrets` scan.
    pub redacted: bool,
    /// The ruleset fingerprint the file was checked with, recorded on its
    /// record so a later scan with other rules knows to read it again. Empty
    /// when the caller has none.
    pub ruleset: &'a str,
}

/// One finding as stored: its record id, whether its snippet was redacted,
/// and the match itself.
#[derive(Debug, Clone, Deserialize)]
pub struct StoredFinding {
    /// The record id (`finding:…`), as `get_record` and `neighbors` accept.
    // Selected as `fid`: `OMIT id` would drop a column aliased `id` too.
    #[serde(rename = "fid")]
    pub id: String,
    /// Whether the snippet was redacted when stored. Absent on findings written
    /// before this was recorded, and on findings written outside a scan, which
    /// therefore read as unredacted.
    #[serde(default)]
    pub redacted: bool,
    /// The finding.
    #[serde(flatten)]
    pub m: Match,
}

/// A match as `write_file` stores it, with its redaction flag.
#[derive(Serialize)]
struct FindingRow<'a> {
    #[serde(flatten)]
    m: &'a Match,
    redacted: bool,
}

/// A parsed finding filter: the SQL to run, what to bind, and **which result
/// slot holds the rows**.
///
/// The three used to be decided separately. The `run=` branch emits two
/// statements (a `LET` then the `SELECT`), and the index of the row-bearing
/// slot was re-derived afterwards by a *different* predicate than the one that
/// chose the branch — `starts_with("run=")` against `k.trim() == "run"`. They
/// agreed on `run=x` and disagreed on `run = x`, which took the two-statement
/// path and then read the `LET` slot, returning nothing.
///
/// Deriving the same fact twice is what made that possible, so the branch now
/// carries its own index and there is nothing to keep in step. `search_findings`
/// and `findings_with_ids` both parse through here, so the accepted grammar
/// cannot drift between them either.
struct FilterPlan {
    sql: String,
    bind: Option<String>,
    /// Result slot holding the rows — non-zero only for multi-statement SQL.
    slot: usize,
}

impl FilterPlan {
    /// Fields that may be compared directly. Whitelisted because an identifier
    /// cannot be bound as a parameter — only the *value* side is user text.
    const FIELDS: &'static [&'static str] = &["rule", "cwe", "severity", "path"];

    /// Parse `filter` against a `SELECT … FROM finding` prefix.
    ///
    /// Empty selects everything; `key=value` compares a whitelisted field, with
    /// `run` resolved through the graph; anything else is free text matched
    /// against the rule name. Keys and values are trimmed, so `rule = aws` and
    /// `rule=aws` mean the same thing — and so does a filter a shell completion
    /// left a trailing space on.
    fn parse(filter: &str, select: &str) -> Result<Self> {
        let filter = filter.trim();
        Ok(match filter.split_once('=') {
            // `run` is not a column: findings hang off file content, which
            // outlives any one run. "Findings from run X" therefore means
            // findings on a file that run included — a join across
            // `finding->in_file->file` and `scan->includes->file`, resolved
            // here so callers never have to know the graph shape.
            Some((k, v)) if k.trim() == "run" => Self {
                sql: format!(
                    "LET $files = array::flatten((SELECT VALUE ->includes->file \
                     FROM scan WHERE name = $v)); \
                     {select} WHERE ->in_file->file CONTAINSANY $files"
                ),
                bind: Some(v.trim().to_string()),
                slot: 1,
            },
            Some((k, v)) => {
                let k = k.trim();
                if !Self::FIELDS.contains(&k) {
                    bail!("unknown search field {k:?} (use rule/cwe/severity/path/run)");
                }
                Self {
                    sql: format!("{select} WHERE {k} = $v"),
                    bind: Some(v.trim().to_string()),
                    slot: 0,
                }
            }
            None if filter.is_empty() => Self {
                sql: select.to_string(),
                bind: None,
                slot: 0,
            },
            None => Self {
                sql: format!("{select} WHERE rule CONTAINS $v"),
                bind: Some(filter.to_string()),
                slot: 0,
            },
        })
    }

    /// Execute and deserialize the row-bearing slot.
    async fn run<T>(self, db: &Surreal<Any>) -> Result<Vec<T>>
    where
        T: serde::de::DeserializeOwned,
    {
        let mut q = db.query(self.sql);
        if let Some(v) = self.bind {
            q = q.bind(("v", v));
        }
        take_json(&mut q.await?, self.slot)
    }
}

/// A handle to one opened exfil database.
///
/// Cloning is cheap: the inner SurrealDB handle is reference-counted, so
/// clones share one connection (useful for handing a copy to a background
/// scan task).
#[derive(Clone)]
pub struct Store {
    db: Surreal<Any>,
}

/// How to reach the database, from `[database]` config. The `endpoint` selects
/// the engine: embedded on-disk (`surrealkv://<path>`), embedded in-memory
/// (`mem://`), or a remote SurrealDB server / cluster (`ws://`, `wss://`,
/// `http://`, `https://`). Remote endpoints sign in with `username`/`password`.
#[derive(Debug, Clone)]
pub struct DbConfig {
    /// Connection endpoint (engine is chosen by its scheme).
    pub endpoint: String,
    /// Root username for a remote server (empty = no sign-in, embedded).
    pub username: String,
    /// Root password for a remote server.
    pub password: String,
}

impl Store {
    /// Open (creating if needed) the SurrealKV store rooted at `path` and select
    /// `database` within the exfil namespace, applying the schema. This is the
    /// embedded default; [`Store::connect`] handles remote/cluster endpoints.
    pub async fn open(path: &Path, database: &str) -> Result<Self> {
        let cfg = DbConfig {
            endpoint: surrealkv_endpoint(path),
            username: String::new(),
            password: String::new(),
        };
        Self::connect(&cfg, database).await
    }

    /// Connect to a database described by `cfg` and select `database` in the
    /// exfil namespace. Works for any engine (embedded or a remote cluster);
    /// a non-empty username signs in as root first (required by remote servers).
    pub async fn connect(cfg: &DbConfig, database: &str) -> Result<Self> {
        if !cfg.endpoint.starts_with("surrealkv://") {
            return Self::connect_new(cfg, database).await;
        }
        // One connection per embedded store for the life of the process:
        // SurrealDB 4 refuses a second open of a locked store, and the engine
        // closes a dropped connection in a background task nothing can wait
        // for (each MCP tool call opens the store again). Opens are serialised
        // so two first opens can't race, and run on the shared store runtime
        // (see [`STORE_RUNTIME`]) so the connection outlives the caller's.
        let key = (cfg.endpoint.clone(), database.to_string());
        let _opening = OPENING.lock().await;
        if let Some(store) = open_stores().get(&key) {
            return Ok(store.clone());
        }
        let (cfg_owned, database_owned) = (cfg.clone(), database.to_string());
        let store = STORE_RUNTIME
            .spawn(async move { Self::connect_new(&cfg_owned, &database_owned).await })
            .await
            .context("embedded store runtime")??;
        open_stores().insert(key, store.clone());
        Ok(store)
    }

    /// Forget this process's connection to the embedded store at `path`, so
    /// its directory can be deleted. Call before removing a store; the next
    /// open starts a fresh connection.
    pub fn release(path: &Path) {
        let endpoint = surrealkv_endpoint(path);
        open_stores().retain(|(e, _), _| *e != endpoint);
    }

    async fn connect_new(cfg: &DbConfig, database: &str) -> Result<Self> {
        let db = match cfg.endpoint.strip_prefix("surrealkv://") {
            // SurrealDB 4 spills large sorts to disk, by default under a shared
            // `$TMPDIR/surrealdb` it leaves behind. Keep that inside the store,
            // so it lives and is removed with the store it belongs to.
            Some(path) => {
                let config = surrealdb::opt::Config::new()
                    .temporary_directory(Some(Path::new(path).join("spill")));
                any::connect((cfg.endpoint.clone(), config)).await
            }
            None => any::connect(cfg.endpoint.clone()).await,
        }
        .map_err(|e| {
            let msg = e.to_string();
            let old_format = msg.contains("Unsupported manifest format version");
            let locked = msg.contains("is already locked by another process");
            let err =
                anyhow::Error::new(e).context(format!("connect to database {}", cfg.endpoint));
            if locked {
                // SurrealDB 4 locks an embedded store exclusively, so only one
                // process can use it at a time.
                err.context(
                    "another exfil process is using this store (an `exfil mcp` \
                     server, or a scan still running); an embedded store can be \
                     open in one process at a time, so stop that process or wait \
                     for it to finish",
                )
            } else if old_format {
                // SurrealDB reports this as corruption, but the store is intact:
                // it was written by an exfil built on SurrealDB 2, whose
                // on-disk format SurrealDB 4 cannot read.
                err.context(
                    "this store was written by an older exfil (SurrealDB 2) and \
                     this version cannot read it; it is not corrupted. Move it \
                     aside and let exfil re-create it: rescan to rebuild a \
                     findings store, or run `exfil dataset update` to re-pull \
                     the catalog",
                )
            } else {
                err
            }
        })?;
        if !cfg.username.is_empty() {
            db.signin(Root {
                username: cfg.username.clone(),
                password: cfg.password.clone(),
            })
            .await
            .context("sign in to database")?;
        }
        db.use_ns(NAMESPACE)
            .use_db(database)
            .await
            .context("select namespace/database")?;
        let store = Self { db };
        store.apply_schema().await?;
        Ok(store)
    }

    /// Open the local findings database under a store directory.
    pub async fn open_findings(store_dir: &Path) -> Result<Self> {
        Self::open(store_dir, DB_FINDINGS).await
    }

    /// Open the datasets/rules catalog database under a directory.
    pub async fn open_catalog(catalog_dir: &Path) -> Result<Self> {
        Self::open(catalog_dir, DB_CATALOG).await
    }

    /// Apply the idempotent schema. Called by [`Store::open`]; safe to re-run.
    pub async fn apply_schema(&self) -> Result<()> {
        self.db
            .query(SCHEMA)
            .await
            .context("apply schema")?
            .check()
            .context("schema statement failed")?;
        Ok(())
    }

    /// Borrow the underlying SurrealDB handle for queries.
    pub fn db(&self) -> &Surreal<Any> {
        &self.db
    }

    /// Upsert one file's metadata, keyed by its `hash` (its record id).
    pub async fn upsert_file(&self, meta: &FileMeta) -> Result<()> {
        let _: Option<serde_json::Value> = self
            .db
            .upsert(("file", meta.hash.as_str()))
            .content(to_json(&meta)?)
            .await
            .with_context(|| format!("upsert file {}", meta.path))?;
        Ok(())
    }

    /// The record keys of the files stored for `abs` on `host`, other than
    /// `keep`: what an earlier scan recorded for a path that now holds other
    /// content (or, with an empty `keep`, everything recorded for it).
    pub async fn files_at(&self, abs: &str, host: &str, keep: &str) -> Result<Vec<String>> {
        let mut res = self
            .db
            .query(
                "SELECT VALUE record::id(id) FROM file \
                 WHERE abs = $abs AND host = $host AND record::id(id) != $keep",
            )
            .bind(("abs", abs.to_string()))
            .bind(("host", host.to_string()))
            .bind(("keep", keep.to_string()))
            .await
            .context("look up a path's file records")?;
        Ok(res.take(0)?)
    }

    /// The absolute paths of the files recorded on `host` that were found on
    /// disk, not expanded out of a container.
    pub async fn top_level_paths(&self, host: &str) -> Result<Vec<String>> {
        let mut res = self
            .db
            .query(
                "SELECT VALUE abs FROM file \
                 WHERE host = $host AND abs != NONE AND count(->contained_in) = 0",
            )
            .bind(("host", host.to_string()))
            .await
            .context("list top-level files")?;
        let mut paths: Vec<String> = res.take(0)?;
        paths.sort_unstable();
        paths.dedup();
        Ok(paths)
    }

    /// Delete the file records keyed `keys`, everything expanded out of them
    /// (transitively), and their findings and edges.
    pub async fn drop_files(&self, keys: &[String]) -> Result<()> {
        if keys.is_empty() {
            return Ok(());
        }
        let mut all: Vec<RecordId> = keys
            .iter()
            .map(|k| RecordId::new("file", k.as_str()))
            .collect();
        let mut seen: std::collections::HashSet<String> = all.iter().map(ToSql::to_sql).collect();
        let mut frontier = all.clone();
        while !frontier.is_empty() {
            let mut res = self
                .db
                .query("SELECT VALUE in FROM contained_in WHERE out IN $ids")
                .bind(("ids", frontier))
                .await
                .context("find expanded files")?;
            let kids: Vec<RecordId> = res.take(0)?;
            frontier = kids
                .into_iter()
                .filter(|k| seen.insert(k.to_sql()))
                .collect();
            all.extend(frontier.iter().cloned());
        }
        self.db
            .query(
                "BEGIN TRANSACTION; \
                 FOR $f IN $ids { \
                   DELETE $f<-in_file<-finding; \
                   DELETE in_file WHERE out = $f; \
                   DELETE has_ast WHERE in = $f; \
                   DELETE has_indicators WHERE in = $f; \
                   DELETE contained_in WHERE in = $f OR out = $f; \
                   DELETE includes WHERE out = $f; \
                   DELETE $f; \
                 }; \
                 COMMIT TRANSACTION;",
            )
            .bind(("ids", all))
            .await
            .context("drop file records")?
            .check()
            .context("drop statement failed")?;
        Ok(())
    }

    /// A stat-cache index of every stored file: absolute path → (size, mtime,
    /// content hash). The engine uses it to skip re-reading files whose size
    /// and mtime are unchanged since the last scan.
    pub async fn file_index(&self) -> Result<HashMap<String, FileStat>> {
        let mut res = self
            .db
            .query("SELECT abs, size, mtime, hash, ruleset FROM file")
            .await
            .context("load file index")?;
        let rows: Vec<FileStat> = take_json(&mut res, 0)?;
        Ok(rows.into_iter().map(|f| (f.abs.clone(), f)).collect())
    }

    /// Which stored files were expanded out of which: container content hash →
    /// the hashes of the entries found inside it, from the `contained_in` edges.
    ///
    /// This is the other half of the stat cache. [`file_index`](Self::file_index)
    /// answers "has this path changed?", but a container that has not changed
    /// still *stands for* the files inside it, and those have no path of their
    /// own for the walk to visit. Without this the engine could only re-attach
    /// an unchanged archive itself to the new scan, leaving its contents out of
    /// `includes` — where [`gc`](Self::gc) would delete them as unreferenced.
    pub async fn containment_index(&self) -> Result<HashMap<String, Vec<String>>> {
        #[derive(Deserialize)]
        struct Edge {
            inner: String,
            container: String,
        }
        let mut res = self
            .db
            .query("SELECT record::id(`in`) AS inner, record::id(`out`) AS container FROM contained_in")
            .await
            .context("load containment index")?;
        let rows: Vec<Edge> = take_json(&mut res, 0)?;
        let mut map: HashMap<String, Vec<String>> = HashMap::new();
        for e in rows {
            map.entry(e.container).or_default().push(e.inner);
        }
        Ok(map)
    }

    /// Delete all findings attached to a file (and their edges), so a rescan
    /// replaces them instead of piling up duplicates.
    pub async fn clear_findings(&self, file_hash: &str) -> Result<()> {
        self.db
            .query(
                // Walk from the file record to its own findings. A
                // `WHERE` over the finding table instead visits every
                // finding in the store, once per file scanned.
                "DELETE $file<-in_file<-finding; DELETE $file<-in_file;",
            )
            .bind(("file", RecordId::new("file", file_hash)))
            .await
            .context("clear findings")?
            .check()
            .context("clear findings statement failed")?;
        Ok(())
    }

    /// Relate an expanded file to the container (archive) it came from, so the
    /// graph records that `inner` lives inside `container`. Idempotent.
    pub async fn relate_contained_in(&self, inner_hash: &str, container_hash: &str) -> Result<()> {
        self.db
            .query(
                "DELETE $inner->contained_in WHERE out = $container; \
                 RELATE $inner->contained_in->$container;",
            )
            .bind(("inner", RecordId::new("file", inner_hash)))
            .bind(("container", RecordId::new("file", container_hash)))
            .await
            .context("relate contained_in")?
            .check()
            .context("contained_in statement failed")?;
        Ok(())
    }

    /// Store a file's AST (keyed by the file's content hash, so it dedups with
    /// the file) and relate the file to it with `has_ast`. Idempotent.
    pub async fn upsert_ast(
        &self,
        file_hash: &str,
        lang: &str,
        symbols: &serde_json::Value,
    ) -> Result<()> {
        self.db
            .query(
                "UPSERT type::record('ast', $h) CONTENT { lang: $lang, symbols: $symbols }; \
                 DELETE $file->has_ast; \
                 RELATE $file->has_ast->(type::record('ast', $h));",
            )
            .bind(("h", file_hash.to_string()))
            .bind(("lang", lang.to_string()))
            .bind(("symbols", symbols.clone()))
            .bind(("file", RecordId::new("file", file_hash)))
            .await
            .context("upsert ast")?
            .check()
            .context("ast statement failed")?;
        Ok(())
    }

    /// Store a file's extracted indicators (keyed by content hash) and relate
    /// the file to them with `has_indicators`. Idempotent.
    pub async fn upsert_indicators(
        &self,
        file_hash: &str,
        indicators: &serde_json::Value,
    ) -> Result<()> {
        self.db
            .query(
                "UPSERT type::record('indicators', $h) CONTENT $ind; \
                 DELETE $file->has_indicators; \
                 RELATE $file->has_indicators->(type::record('indicators', $h));",
            )
            .bind(("h", file_hash.to_string()))
            .bind(("ind", indicators.clone()))
            .bind(("file", RecordId::new("file", file_hash)))
            .await
            .context("upsert indicators")?
            .check()
            .context("indicators statement failed")?;
        Ok(())
    }

    /// Create a finding record and relate it to the file it was found in.
    pub async fn add_finding(&self, m: &Match, file_hash: &str) -> Result<()> {
        self.db
            .query("LET $f = (CREATE finding CONTENT $data)[0].id; RELATE $f->in_file->$file;")
            .bind(("data", to_json(&m)?))
            .bind(("file", RecordId::new("file", file_hash)))
            .await
            .context("create finding")?
            .check()
            .context("finding statement failed")?;
        Ok(())
    }

    /// Write one scanned file and everything found in it (its findings, AST,
    /// indicators and container edge) in a single transaction: one round
    /// trip per file, which is what a scan of thousands of files pays for.
    /// Replaces whatever was stored for this file before.
    pub async fn write_file(&self, w: &FileWrite<'_>) -> Result<()> {
        let mut sql = String::from(
            "BEGIN TRANSACTION; \
             UPSERT $file CONTENT $meta; UPDATE $file SET ruleset = $ruleset; \
             DELETE $file<-in_file<-finding; DELETE $file<-in_file; ",
        );
        if !w.matches.is_empty() {
            sql.push_str(
                "FOR $m IN $data { \
                   LET $f = (CREATE finding CONTENT $m)[0].id; \
                   RELATE $f->in_file->$file; \
                 }; ",
            );
        }
        if w.ast.is_some() {
            sql.push_str(
                "UPSERT type::record('ast', $h) CONTENT { lang: $lang, symbols: $symbols }; \
                 DELETE $file->has_ast; \
                 RELATE $file->has_ast->(type::record('ast', $h)); ",
            );
        }
        if w.indicators.is_some() {
            sql.push_str(
                "UPSERT type::record('indicators', $h) CONTENT $ind; \
                 DELETE $file->has_indicators; \
                 RELATE $file->has_indicators->(type::record('indicators', $h)); ",
            );
        }
        if w.contained_in.is_some() {
            sql.push_str(
                "DELETE $file->contained_in WHERE out = $container; \
                 RELATE $file->contained_in->$container; ",
            );
        }
        sql.push_str("COMMIT TRANSACTION;");
        let (lang, symbols) = match &w.ast {
            Some((lang, symbols)) => (lang.to_string(), symbols.clone()),
            None => (String::new(), serde_json::Value::Null),
        };
        self.db
            .query(sql)
            .bind(("file", RecordId::new("file", w.meta.hash.as_str())))
            .bind(("h", w.meta.hash.clone()))
            .bind(("meta", to_json(&w.meta)?))
            .bind(("ruleset", w.ruleset.to_string()))
            .bind((
                "data",
                serde_json::to_value(
                    w.matches
                        .iter()
                        .map(|m| FindingRow {
                            m,
                            redacted: w.redacted,
                        })
                        .collect::<Vec<_>>(),
                )
                .context("serialize findings")?,
            ))
            .bind(("lang", lang))
            .bind(("symbols", symbols))
            .bind(("ind", w.indicators.clone().unwrap_or_default()))
            .bind((
                "container",
                RecordId::new("file", w.contained_in.unwrap_or_default()),
            ))
            .await
            .with_context(|| format!("store {}", w.meta.path))?
            .check()
            .with_context(|| format!("store statement failed for {}", w.meta.path))?;
        Ok(())
    }

    /// Store several findings for one file in a single query: a file with
    /// thousands of matches costs one round trip, not thousands.
    pub async fn add_findings(&self, ms: &[Match], file_hash: &str) -> Result<()> {
        if ms.is_empty() {
            return Ok(());
        }
        self.db
            .query(
                "FOR $m IN $data { \
                   LET $f = (CREATE finding CONTENT $m)[0].id; \
                   RELATE $f->in_file->$file; \
                 };",
            )
            .bind(("data", to_json(&ms)?))
            .bind(("file", RecordId::new("file", file_hash)))
            .await
            .context("create findings")?
            .check()
            .context("findings statement failed")?;
        Ok(())
    }

    /// Write the scan record and its `includes` edges to every scanned file.
    pub async fn commit_scan(&self, scan: &ScanRecord, file_hashes: &[String]) -> Result<()> {
        self.db
            .query(
                "LET $s = (CREATE scan CONTENT $data)[0].id; \
                 FOR $h IN $hashes { RELATE $s->includes->(type::record('file', $h)); };",
            )
            .bind(("data", to_json(&scan)?))
            .bind(("hashes", file_hashes.to_vec()))
            .await
            .context("create scan record")?
            .check()
            .context("scan statement failed")?;
        Ok(())
    }

    /// Query stored findings. `filter` is either empty (all), `key=value` for
    /// an allowed field (`rule`, `cwe`, `severity`, `path`), or free text
    /// matched against the rule name.
    ///
    /// The field name is checked against a whitelist because identifiers can't
    /// be bound as `$params` — only the *value* side is user-controlled text.
    pub async fn search_findings(&self, filter: &str) -> Result<Vec<Match>> {
        let plan = FilterPlan::parse(filter, "SELECT * OMIT id FROM finding")?;
        let mut rows: Vec<Match> = plan.run(&self.db).await.context("search findings")?;
        // Worst-first: highest severity leads so the most serious findings are
        // seen first; unrated findings sort last. Stable, so same-severity
        // findings keep their storage order.
        rows.sort_by_key(|m| std::cmp::Reverse(m.severity.map(|s| s.weight() + 1).unwrap_or(0)));
        Ok(rows)
    }

    /// Stored findings with their record ids and redaction flags, worst first
    /// like [`search_findings`](Self::search_findings), for the same filter.
    pub async fn search_stored(&self, filter: &str) -> Result<Vec<StoredFinding>> {
        let plan = FilterPlan::parse(
            filter,
            "SELECT type::string(id) AS fid, * OMIT id FROM finding",
        )?;
        let mut rows: Vec<StoredFinding> = plan.run(&self.db).await.context("search findings")?;
        rows.sort_by_key(|r| std::cmp::Reverse(r.m.severity.map(|s| s.weight() + 1).unwrap_or(0)));
        Ok(rows)
    }

    /// Export the whole graph as a portable snapshot: every record table and
    /// every edge table, keyed by name. Content-addressed record ids make the
    /// result stable and deduplicated — suitable for CBOR (or JSON) export and
    /// diffing between hosts.
    pub async fn export_snapshot(&self) -> Result<serde_json::Value> {
        let mut tables = serde_json::Map::new();
        // Record tables: keep every field, but stringify the RecordId id (which
        // JSON can't represent as-is) so the snapshot is plain JSON/CBOR.
        const RECORD_TABLES: &[&str] = &[
            "file",
            "ast",
            "indicators",
            "source",
            "dataset",
            "rule",
            "finding",
            "event",
            "scan",
        ];
        for table in RECORD_TABLES {
            let mut res = self
                .db
                .query(format!(
                    "SELECT type::string(id) AS rid, * OMIT id FROM {table}"
                ))
                .await
                .with_context(|| format!("export {table}"))?;
            let rows: Vec<serde_json::Value> = res.take(0)?;
            tables.insert((*table).to_string(), serde_json::Value::Array(rows));
        }
        // Edge tables: just the endpoints, stringified, keyed `from`/`to`.
        for table in EDGE_TABLES {
            let mut res = self
                .db
                .query(format!(
                    "SELECT type::string(id) AS rid, type::string(`in`) AS `from`, \
                     type::string(`out`) AS `to` FROM {table}"
                ))
                .await
                .with_context(|| format!("export edge {table}"))?;
            let rows: Vec<serde_json::Value> = res.take(0)?;
            tables.insert((*table).to_string(), serde_json::Value::Array(rows));
        }
        Ok(serde_json::json!({
            "version": 1,
            "namespace": NAMESPACE,
            "tables": tables,
        }))
    }

    /// Garbage-collect the findings store: keep only the most recent scan and
    /// delete everything not reachable from it — older scan records, file
    /// records they alone referenced (e.g. superseded content versions), and
    /// the findings, ASTs, and edges hanging off those files. Returns what was
    /// removed. A store with zero or one scan is left untouched.
    pub async fn gc(&self) -> Result<GcStats> {
        // The latest scan (by start time). Nothing to prune without one.
        let mut res = self
            .db
            .query("SELECT id, started_at FROM scan ORDER BY started_at DESC LIMIT 1")
            .await
            .context("find latest scan")?;
        // Take the `id` field natively: a RecordId is a SurrealValue, whereas a
        // serde round-trip would see it rendered as a "scan:…" string.
        let latest: Vec<RecordId> = res.take((0, "id"))?;
        let Some(latest) = latest.into_iter().next() else {
            return Ok(GcStats::default());
        };

        let before = self.gc_counts().await?;

        // Drop older scans and their includes edges, then anything no longer
        // referenced by a surviving includes edge.
        self.db
            .query(
                "DELETE includes WHERE in != $latest; \
                 DELETE scan WHERE id != $latest; \
                 LET $live = (SELECT VALUE out FROM includes); \
                 DELETE in_file WHERE out NOT IN $live; \
                 DELETE has_ast WHERE in NOT IN $live; \
                 DELETE has_indicators WHERE in NOT IN $live; \
                 DELETE contained_in WHERE in NOT IN $live OR out NOT IN $live; \
                 DELETE finding WHERE count(->in_file) = 0; \
                 DELETE has_event WHERE in NOT IN (SELECT VALUE id FROM finding); \
                 DELETE event WHERE count(<-has_event) = 0; \
                 DELETE ast WHERE count(<-has_ast) = 0; \
                 DELETE indicators WHERE count(<-has_indicators) = 0; \
                 DELETE file WHERE id NOT IN $live;",
            )
            .bind(("latest", latest))
            .await
            .context("gc sweep")?
            .check()
            .context("gc statement failed")?;

        let after = self.gc_counts().await?;
        Ok(GcStats {
            scans: before.0 - after.0,
            files: before.1 - after.1,
            findings: before.2 - after.2,
        })
    }

    /// `(scans, files, findings)` counts, for gc deltas.
    async fn gc_counts(&self) -> Result<(u64, u64, u64)> {
        let mut res = self
            .db
            .query("SELECT count() AS n FROM scan GROUP ALL")
            .query("SELECT count() AS n FROM file GROUP ALL")
            .query("SELECT count() AS n FROM finding GROUP ALL")
            .await
            .context("gc counts")?;
        let n =
            |rows: Vec<serde_json::Value>| rows.first().and_then(|r| r["n"].as_u64()).unwrap_or(0);
        Ok((n(res.take(0)?), n(res.take(1)?), n(res.take(2)?)))
    }

    /// Whole-store counts for reports: `(files, scans)`.
    pub async fn counts(&self) -> Result<(u64, u64)> {
        let mut res = self
            .db
            .query("SELECT count() AS n FROM file GROUP ALL")
            .query("SELECT count() AS n FROM scan GROUP ALL")
            .await
            .context("count store")?;
        let files: Vec<serde_json::Value> = res.take(0)?;
        let scans: Vec<serde_json::Value> = res.take(1)?;
        let n =
            |rows: Vec<serde_json::Value>| rows.first().and_then(|r| r["n"].as_u64()).unwrap_or(0);
        Ok((n(files), n(scans)))
    }

    /// Every recorded run, newest first. Backs `exfil run list`.
    pub async fn list_runs(&self) -> Result<Vec<ScanRecord>> {
        let mut res = self
            .db
            .query("SELECT * OMIT id FROM scan ORDER BY started_at DESC")
            .await
            .context("list runs")?;
        take_json(&mut res, 0)
    }

    /// One run by name, or `None`. When two runs share a name — nothing stops
    /// `--name nightly` twice — the most recent wins, which is what "the
    /// nightly run" means in practice.
    pub async fn get_run(&self, name: &str) -> Result<Option<ScanRecord>> {
        let mut res = self
            .db
            .query("SELECT * OMIT id FROM scan WHERE name = $n ORDER BY started_at DESC LIMIT 1")
            .bind(("n", name.to_string()))
            .await
            .context("get run")?;
        let rows: Vec<ScanRecord> = take_json(&mut res, 0)?;
        Ok(rows.into_iter().next())
    }

    /// Forget every run with this name, returning how many were removed.
    ///
    /// Only the run records and their `includes` edges go: the files and
    /// findings they point at are shared with other runs and are left for
    /// [`Store::gc`] to collect once nothing references them. Removing a run
    /// must not silently delete findings another run still stands behind.
    pub async fn remove_run(&self, name: &str) -> Result<u64> {
        let mut res = self
            .db
            .query("SELECT count() AS n FROM scan WHERE name = $n GROUP ALL")
            .query("DELETE scan WHERE name = $n")
            .bind(("n", name.to_string()))
            .await
            .context("remove run")?;
        let rows: Vec<serde_json::Value> = res.take(0)?;
        Ok(rows.first().and_then(|r| r["n"].as_u64()).unwrap_or(0))
    }

    /// Store a dataset and its rules in the catalog: upsert the dataset record
    /// (with a denormalized rule count), content-address each rule (so the same
    /// rule shared by two datasets dedups), and relate rules to the dataset with
    /// `from_dataset`. Replaces the dataset's previous rule set. Returns the
    /// number of rules stored.
    pub async fn upsert_dataset(&self, dataset: &Dataset) -> Result<usize> {
        let name = dataset.name.as_str();
        let count = dataset.rules.len();
        // Dataset record + clear its old rule edges (rules may have changed).
        self.db
            .query(
                "UPSERT type::record('dataset', $name) CONTENT { name: $name, rules: $count }; \
                 DELETE from_dataset WHERE out = type::record('dataset', $name);",
            )
            .bind(("name", name.to_string()))
            .bind(("count", count))
            .await
            .with_context(|| format!("upsert dataset {name}"))?
            .check()
            .context("dataset statement failed")?;

        for rule in &dataset.rules {
            let id = rule_id(rule);
            self.db
                .query(
                    "UPSERT type::record('rule', $id) CONTENT $rule; \
                     RELATE (type::record('rule', $id))->from_dataset->(type::record('dataset', $name));",
                )
                .bind(("id", id))
                .bind(("rule", to_json(&rule)?))
                .bind(("name", name.to_string()))
                .await
                .with_context(|| format!("store rule {}", rule.name))?
                .check()
                .context("rule statement failed")?;
        }
        Ok(count)
    }

    /// Findings with their record ids, for normalization/enrichment passes.
    /// Returns `(finding_id, Match)` pairs matching the (optional) `filter`.
    pub async fn findings_with_ids(&self, filter: &str) -> Result<Vec<(String, Match)>> {
        #[derive(Deserialize)]
        struct Row {
            fid: String,
            #[serde(flatten)]
            m: Match,
        }
        // The same parser `search_findings` uses. This used to re-implement the
        // grammar and drifted: it omitted `run`, and split on `=` without
        // trimming, so `rule = aws` was an error here and a match there.
        let plan = FilterPlan::parse(
            filter,
            "SELECT type::string(id) AS fid, * OMIT id FROM finding",
        )?;
        let rows: Vec<Row> = plan.run(&self.db).await.context("findings with ids")?;
        Ok(rows.into_iter().map(|r| (r.fid, r.m)).collect())
    }

    /// Store a normalized CIM event and relate the finding to it with
    /// `has_event`. Idempotent per finding (replaces any prior event).
    pub async fn upsert_event(&self, finding_id: &str, event: &serde_json::Value) -> Result<()> {
        let fid = record_id(finding_id)?;
        self.db
            .query(
                "DELETE event WHERE id IN (SELECT VALUE out FROM has_event WHERE in = $f); \
                 DELETE has_event WHERE in = $f; \
                 LET $e = (CREATE event CONTENT $data)[0].id; \
                 RELATE $f->has_event->$e;",
            )
            .bind(("f", fid))
            .bind(("data", event.clone()))
            .await
            .context("upsert event")?
            .check()
            .context("event statement failed")?;
        Ok(())
    }

    /// Count normalized events per CIM category, most-frequent first.
    pub async fn event_summary(&self) -> Result<Vec<(String, u64)>> {
        #[derive(Deserialize)]
        struct Row {
            category: String,
            n: u64,
        }
        let mut res = self
            .db
            .query("SELECT category, count() AS n FROM event GROUP BY category")
            .await
            .context("event summary")?;
        let mut rows: Vec<Row> = take_json(&mut res, 0)?;
        rows.sort_by(|a, b| b.n.cmp(&a.n).then(a.category.cmp(&b.category)));
        Ok(rows.into_iter().map(|r| (r.category, r.n)).collect())
    }

    /// Every stored indicators node as `(file_hash, domains)`. Used by the DNS
    /// checker to resolve domains observed during a scan. The `indicators`
    /// record id is the file's content hash (keyed alongside the file).
    pub async fn indicator_domains(&self) -> Result<Vec<(String, Vec<String>)>> {
        #[derive(Deserialize)]
        struct Row {
            iid: String,
            #[serde(default)]
            domains: Vec<String>,
        }
        let mut res = self
            .db
            .query("SELECT type::string(id) AS iid, domains FROM indicators")
            .await
            .context("list indicator domains")?;
        let rows: Vec<Row> = take_json(&mut res, 0)?;
        Ok(rows
            .into_iter()
            .filter(|r| !r.domains.is_empty())
            .map(|r| {
                // `iid` is `indicators:<hash>`; the file hash is the key part.
                let hash = r.iid.split_once(':').map(|(_, k)| k).unwrap_or(&r.iid);
                (hash.to_string(), r.domains)
            })
            .collect())
    }

    /// List records of a table as `(record_id, label)` for browsing, capped at
    /// `limit`. `kind` must be a known record table (whitelisted, since it is
    /// interpolated into the query — table names can't be bound as `$params`).
    pub async fn list_records(&self, kind: &str, limit: usize) -> Result<Vec<(String, String)>> {
        const TABLES: &[&str] = &[
            "file",
            "ast",
            "indicators",
            "source",
            "dataset",
            "rule",
            "finding",
            "event",
            "scan",
        ];
        if !TABLES.contains(&kind) {
            bail!("unknown record table {kind:?}");
        }
        let mut res = self
            .db
            .query(format!(
                "SELECT type::string(id) AS rid, * OMIT id FROM {kind} LIMIT {limit}"
            ))
            .await
            .with_context(|| format!("list {kind}"))?;
        let rows: Vec<serde_json::Value> = res.take(0)?;
        Ok(rows
            .into_iter()
            .map(|v| {
                let id = v
                    .get("rid")
                    .and_then(|x| x.as_str())
                    .unwrap_or_default()
                    .to_string();
                let label = node_label(kind, &v).unwrap_or_else(|| id.clone());
                (id, label)
            })
            .collect())
    }

    /// List stored datasets as `(name, rule_count)`, alphabetical.
    pub async fn list_datasets(&self) -> Result<Vec<(String, u64)>> {
        #[derive(Deserialize)]
        struct Row {
            name: String,
            #[serde(default)]
            rules: u64,
        }
        let mut res = self
            .db
            .query("SELECT name, rules FROM dataset ORDER BY name")
            .await
            .context("list datasets")?;
        let rows: Vec<Row> = take_json(&mut res, 0)?;
        Ok(rows.into_iter().map(|r| (r.name, r.rules)).collect())
    }

    /// Fetch one dataset with its rules, or `None` if absent.
    pub async fn get_dataset(&self, name: &str) -> Result<Option<Dataset>> {
        // Confirm the dataset exists.
        let mut d = self
            .db
            .query("SELECT name FROM type::record('dataset', $name)")
            .bind(("name", name.to_string()))
            .await
            .context("get dataset")?;
        let names: Vec<serde_json::Value> = d.take(0)?;
        if names.is_empty() {
            return Ok(None);
        }
        let rules = self.rules_of(name).await?;
        Ok(Some(Dataset {
            name: name.to_string(),
            rules,
        }))
    }

    /// The rules related to one dataset.
    async fn rules_of(&self, name: &str) -> Result<Vec<Rule>> {
        let mut res = self
            .db
            .query(
                "SELECT * OMIT id FROM rule \
                 WHERE ->from_dataset->dataset CONTAINS type::record('dataset', $name)",
            )
            .bind(("name", name.to_string()))
            .await
            .context("rules of dataset")?;
        take_json(&mut res, 0)
    }

    /// Every rule reachable from a dataset (what a scan applies). Deduplicated
    /// by content-addressed id at the storage layer.
    pub async fn all_rules(&self) -> Result<Vec<Rule>> {
        let mut res = self
            .db
            .query("SELECT * OMIT id FROM rule WHERE count(->from_dataset) > 0")
            .await
            .context("all rules")?;
        take_json(&mut res, 0)
    }

    /// Store (or refresh) the MITRE CWE catalog: reference data used to enrich
    /// findings, keyed by the numeric CWE id. Idempotent per entry. The struct's
    /// `id` field is not stored (it clashes with the record id); it is
    /// reconstructed from the key on read.
    pub async fn upsert_cwe(&self, entries: &[CweEntry]) -> Result<usize> {
        for e in entries {
            let key = e.id.strip_prefix("CWE-").unwrap_or(&e.id);
            self.db
                .query(
                    "UPSERT type::record('cwe', $k) CONTENT \
                     { name: $n, abstraction: $a, status: $s, description: $d }",
                )
                .bind(("k", key.to_string()))
                .bind(("n", e.name.clone()))
                .bind(("a", e.abstraction.clone()))
                .bind(("s", e.status.clone()))
                .bind(("d", e.description.clone()))
                .await
                .with_context(|| format!("upsert {}", e.id))?
                .check()
                .context("cwe upsert failed")?;
        }
        Ok(entries.len())
    }

    /// The whole stored CWE catalog as an `id → entry` map, for enrichment.
    pub async fn cwe_catalog(&self) -> Result<HashMap<String, CweEntry>> {
        #[derive(Deserialize)]
        struct Row {
            rid: String,
            #[serde(default)]
            name: String,
            #[serde(default)]
            abstraction: String,
            #[serde(default)]
            status: String,
            #[serde(default)]
            description: String,
        }
        let mut res = self
            .db
            .query(
                "SELECT type::string(id) AS rid, name, abstraction, status, description FROM cwe",
            )
            .await
            .context("load cwe catalog")?;
        let rows: Vec<Row> = take_json(&mut res, 0)?;
        Ok(rows
            .into_iter()
            .map(|r| {
                let key = r.rid.split_once(':').map(|(_, k)| k).unwrap_or(&r.rid);
                let key = key.trim_matches(|c| c == '`' || c == '⟨' || c == '⟩');
                let id = format!("CWE-{key}");
                let entry = CweEntry {
                    id: id.clone(),
                    name: r.name,
                    abstraction: r.abstraction,
                    status: r.status,
                    description: r.description,
                };
                (id, entry)
            })
            .collect())
    }

    /// Look up one CWE entry by id (`CWE-798` or `798`).
    pub async fn cwe_get(&self, id: &str) -> Result<Option<CweEntry>> {
        let want = if id.to_ascii_uppercase().starts_with("CWE-") {
            id.to_ascii_uppercase()
        } else {
            format!("CWE-{id}")
        };
        Ok(self.cwe_catalog().await?.remove(&want))
    }

    /// Add or update a feed URL in the catalog, keyed by name. A feed is a URL
    /// that publishes detection data; `feeds pull` fetches it into a dataset.
    pub async fn upsert_feed(&self, name: &str, url: &str) -> Result<()> {
        self.db
            .query("UPSERT type::record('feed', $n) CONTENT { url: $u }")
            .bind(("n", name.to_string()))
            .bind(("u", url.to_string()))
            .await
            .context("upsert feed")?
            .check()
            .context("feed upsert failed")?;
        Ok(())
    }

    /// List stored feeds as `(name, url)`, alphabetical by name.
    pub async fn list_feeds(&self) -> Result<Vec<(String, String)>> {
        #[derive(Deserialize)]
        struct Row {
            rid: String,
            #[serde(default)]
            url: String,
        }
        let mut res = self
            .db
            .query("SELECT type::string(id) AS rid, url FROM feed")
            .await
            .context("list feeds")?;
        let rows: Vec<Row> = take_json(&mut res, 0)?;
        let mut feeds: Vec<(String, String)> = rows
            .into_iter()
            .map(|r| {
                let name = r
                    .rid
                    .split_once(':')
                    .map(|(_, k)| k)
                    .unwrap_or(&r.rid)
                    .trim_matches(|c| c == '`' || c == '⟨' || c == '⟩')
                    .to_string();
                (name, r.url)
            })
            .collect();
        feeds.sort();
        Ok(feeds)
    }

    /// Remove a feed by name. Returns whether it existed.
    pub async fn remove_feed(&self, name: &str) -> Result<bool> {
        let existed = self.list_feeds().await?.iter().any(|(n, _)| n == name);
        self.db
            .query("DELETE type::record('feed', $n)")
            .bind(("n", name.to_string()))
            .await
            .context("remove feed")?
            .check()
            .context("feed delete failed")?;
        Ok(existed)
    }

    /// Set a plugin setting override, keyed by the `[plugin, key]` pair as a
    /// composite record id (not a `"{plugin}.{key}"` string: a plugin or key
    /// name containing a `.` could otherwise collide with a different
    /// plugin/key pair that happens to concatenate to the same string).
    /// Takes precedence over the plugin's `[plugins.<plugin>]` config-file
    /// value at read time (see `exfil_config::PluginSchema`); survives
    /// `store clean` since it lives in the catalog, not the findings store.
    ///
    /// (The stored field is `setting_value`, not `value` — SurrealQL parses a
    /// bare `value` after `SELECT` as its special `SELECT VALUE <field>`
    /// shorthand, not an ordinary field name.)
    pub async fn set_plugin_setting(&self, plugin: &str, key: &str, value: &str) -> Result<()> {
        self.db
            .query(
                "UPSERT type::record('plugin_setting', [$p, $k]) CONTENT { plugin: $p, key: $k, setting_value: $v }",
            )
            .bind(("p", plugin.to_string()))
            .bind(("k", key.to_string()))
            .bind(("v", value.to_string()))
            .await
            .context("upsert plugin setting")?
            .check()
            .context("plugin setting upsert failed")?;
        Ok(())
    }

    /// Get a plugin setting override, or `None` if it hasn't been set.
    pub async fn get_plugin_setting(&self, plugin: &str, key: &str) -> Result<Option<String>> {
        #[derive(Deserialize)]
        struct Row {
            setting_value: String,
        }
        let mut res = self
            .db
            .query("SELECT setting_value FROM type::record('plugin_setting', [$p, $k])")
            .bind(("p", plugin.to_string()))
            .bind(("k", key.to_string()))
            .await
            .context("get plugin setting")?;
        let rows: Vec<Row> = take_json(&mut res, 0)?;
        Ok(rows.into_iter().next().map(|r| r.setting_value))
    }

    /// Drop a stored override, returning whether one was there. With `key` as
    /// `None`, drops every override for the plugin.
    ///
    /// Removing an override is not the same as setting a value: it restores
    /// whatever the config file or the field's own default says, which is the
    /// only way back to "unset" once something has been stored.
    pub async fn remove_plugin_setting(&self, plugin: &str, key: Option<&str>) -> Result<usize> {
        let existing = self.list_plugin_settings(plugin).await?;
        let hits = match key {
            Some(k) => existing.iter().filter(|(name, _)| name == k).count(),
            None => existing.len(),
        };
        if hits == 0 {
            return Ok(0);
        }
        match key {
            Some(k) => {
                self.db
                    .query("DELETE type::record('plugin_setting', [$p, $k])")
                    .bind(("p", plugin.to_string()))
                    .bind(("k", k.to_string()))
                    .await
                    .context("remove plugin setting")?
                    .check()
                    .context("plugin setting delete failed")?;
            }
            None => {
                self.db
                    .query("DELETE plugin_setting WHERE plugin = $p")
                    .bind(("p", plugin.to_string()))
                    .await
                    .context("remove plugin settings")?
                    .check()
                    .context("plugin settings delete failed")?;
            }
        }
        Ok(hits)
    }

    /// List every setting override for a plugin as `(key, value)`.
    pub async fn list_plugin_settings(&self, plugin: &str) -> Result<Vec<(String, String)>> {
        #[derive(Deserialize)]
        struct Row {
            key: String,
            setting_value: String,
        }
        let mut res = self
            .db
            .query("SELECT key, setting_value FROM plugin_setting WHERE plugin = $p")
            .bind(("p", plugin.to_string()))
            .await
            .context("list plugin settings")?;
        let rows: Vec<Row> = take_json(&mut res, 0)?;
        Ok(rows.into_iter().map(|r| (r.key, r.setting_value)).collect())
    }

    /// Store (or replace) a trained path model under `name`.
    ///
    /// The model is a JSON blob rather than a decomposed record: its matrices
    /// mean nothing to SurrealQL, nothing queries into them, and keeping them
    /// opaque means the model's own shape can change without a store
    /// migration. Lives in the catalog, so it survives `store clean` like every
    /// other trained/downloaded artifact.
    pub async fn upsert_path_model(&self, name: &str, model: &serde_json::Value) -> Result<()> {
        self.db
            .query("UPSERT type::record('path_model', $k) CONTENT { model: $m }")
            .bind(("k", name.to_string()))
            .bind(("m", model.clone()))
            .await
            .with_context(|| format!("upsert path model {name:?}"))?
            .check()
            .context("path model upsert failed")?;
        Ok(())
    }

    /// Load a trained path model by name, or `None` when none has been trained.
    pub async fn load_path_model(&self, name: &str) -> Result<Option<serde_json::Value>> {
        #[derive(Deserialize)]
        struct Row {
            model: serde_json::Value,
        }
        let mut res = self
            .db
            .query("SELECT model FROM type::record('path_model', $k)")
            .bind(("k", name.to_string()))
            .await
            .context("load path model")?;
        let rows: Vec<Row> = take_json(&mut res, 0)?;
        Ok(rows.into_iter().next().map(|r| r.model))
    }

    /// Forget a trained model, returning whether one was there to forget.
    pub async fn remove_path_model(&self, name: &str) -> Result<bool> {
        let existed = self.load_path_model(name).await?.is_some();
        self.db
            .query("DELETE type::record('path_model', $k)")
            .bind(("k", name.to_string()))
            .await
            .context("remove path model")?
            .check()
            .context("path model delete failed")?;
        Ok(existed)
    }

    /// The names of every stored path model.
    pub async fn list_path_models(&self) -> Result<Vec<String>> {
        let mut res = self
            .db
            .query("SELECT type::string(id) AS rid FROM path_model")
            .await
            .context("list path models")?;
        #[derive(Deserialize)]
        struct Row {
            rid: String,
        }
        let rows: Vec<Row> = take_json(&mut res, 0)?;
        Ok(rows
            .into_iter()
            .map(|r| {
                r.rid
                    .split_once(':')
                    .map(|(_, k)| k.trim_matches('⟨').trim_matches('⟩').to_string())
                    .unwrap_or(r.rid)
            })
            .collect())
    }

    /// The ruleset fingerprint the most recent scan applied, if it recorded
    /// one. `None` on an empty store, or one written before fingerprints
    /// existed — in which case the caller must not treat it as a mismatch.
    pub async fn last_ruleset(&self) -> Result<Option<String>> {
        #[derive(Deserialize)]
        struct Row {
            ruleset: Option<String>,
        }
        // `started_at` must appear in the projection: SurrealDB rejects an
        // ORDER BY over a field the selection doesn't include.
        let mut res = self
            .db
            .query(
                "SELECT started_at, ruleset FROM scan \
                 WHERE ruleset != NONE AND ruleset != '' \
                 ORDER BY started_at DESC LIMIT 1",
            )
            .await
            .context("read last scan ruleset")?;
        let rows: Vec<Row> = take_json(&mut res, 0)?;
        Ok(rows
            .into_iter()
            .next()
            .and_then(|r| r.ruleset)
            .filter(|s| !s.is_empty()))
    }

    /// Training samples for the path model: every recorded file's path, paired
    /// with whether any finding was ever attached to it.
    ///
    /// This is the whole supervision signal — every scan already in the graph
    /// is labelled data, so training needs no new scanning and no human
    /// labelling. Note the labels are only as good as the ruleset that
    /// produced them, which is why a model records the ruleset it was trained
    /// under.
    pub async fn training_paths(&self) -> Result<Vec<(String, bool)>> {
        #[derive(Deserialize)]
        struct FileRow {
            abs: String,
            hash: String,
        }
        #[derive(Deserialize)]
        struct EdgeRow {
            f: String,
        }
        let mut res = self
            .db
            .query("SELECT abs, hash FROM file")
            .query("SELECT type::string(out) AS f FROM in_file")
            .await
            .context("load training paths")?;
        let files: Vec<FileRow> = take_json(&mut res, 0)?;
        let edges: Vec<EdgeRow> = take_json(&mut res, 1)?;

        // Edge targets arrive as `file:<hash>` (sometimes bracket-quoted);
        // reduce to the bare hash so it matches the file rows.
        let flagged: std::collections::HashSet<String> = edges
            .into_iter()
            .filter_map(|e| {
                e.f.split_once(':')
                    .map(|(_, k)| k.trim_matches('⟨').trim_matches('⟩').to_string())
            })
            .collect();

        Ok(files
            .into_iter()
            .map(|f| {
                let found = flagged.contains(&f.hash);
                (f.abs, found)
            })
            .collect())
    }

    /// Remove a dataset and its rule edges. Orphaned rule records are left for
    /// `gc`. Returns whether the dataset existed.
    pub async fn remove_dataset(&self, name: &str) -> Result<bool> {
        let existed = self.get_dataset(name).await?.is_some();
        self.db
            .query(
                "DELETE from_dataset WHERE out = type::record('dataset', $name); \
                 DELETE type::record('dataset', $name);",
            )
            .bind(("name", name.to_string()))
            .await
            .with_context(|| format!("remove dataset {name}"))?
            .check()
            .context("remove dataset statement failed")?;
        Ok(existed)
    }

    /// Build the findings graph: for each finding (optionally filtered like
    /// [`search_findings`]), a finding node plus its file, and edges
    /// `finding -in_file-> file`. Findings also link to their rule by name.
    pub async fn graph(&self, filter: &str) -> Result<Graph> {
        let findings = self.search_findings(filter).await?;
        let mut graph = Graph::default();
        let mut seen_files = std::collections::HashSet::new();

        for (i, m) in findings.iter().enumerate() {
            let fid = format!("finding:{i}");
            graph.nodes.push(GraphNode {
                id: fid.clone(),
                kind: "finding".into(),
                label: format!("{} @ {}:{}", m.rule, m.path, m.line),
            });
            // File node (deduped by path).
            let file_id = format!("file:{}", m.path);
            if seen_files.insert(m.path.clone()) {
                graph.nodes.push(GraphNode {
                    id: file_id.clone(),
                    kind: "file".into(),
                    label: m.path.clone(),
                });
            }
            graph.edges.push(GraphEdge {
                from: fid.clone(),
                to: file_id,
                rel: "in_file".into(),
            });
            // Rule node (deduped by name).
            let rule_id = format!("rule:{}", m.rule);
            if seen_files.insert(rule_id.clone()) {
                graph.nodes.push(GraphNode {
                    id: rule_id.clone(),
                    kind: "rule".into(),
                    label: m.rule.clone(),
                });
            }
            graph.edges.push(GraphEdge {
                from: fid,
                to: rule_id,
                rel: "flagged_by".into(),
            });
        }
        Ok(graph)
    }

    /// Set a field on a node, returning its previous value (for undo). The
    /// field name is validated (identifier characters only) since it can't be
    /// bound as a `$param` — the value side is bound safely.
    pub async fn set_field(
        &self,
        node_id: &str,
        field: &str,
        value: serde_json::Value,
    ) -> Result<serde_json::Value> {
        if field.is_empty()
            || !field
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            bail!("invalid field name {field:?}");
        }
        let (table, key) = node_id
            .split_once(':')
            .ok_or_else(|| anyhow::anyhow!("node id must be table:key"))?;
        let rid = RecordId::new(table, key);
        let old = self
            .get_record(node_id)
            .await?
            .and_then(|v| v.get(field).cloned())
            .unwrap_or(serde_json::Value::Null);
        self.db
            .query(format!("UPDATE $id SET {field} = $v"))
            .bind(("id", rid))
            .bind(("v", value))
            .await
            .with_context(|| format!("set {field} on {node_id}"))?
            .check()
            .context("set_field statement failed")?;
        Ok(old)
    }

    /// The nodes directly connected to `node_id` (`table:key`) by any graph
    /// edge, each tagged with the relation and direction. This is the motion
    /// primitive for graph navigation — "go to a neighbor by following an edge".
    pub async fn neighbors(&self, node_id: &str) -> Result<Vec<Neighbor>> {
        let Some((table, key)) = node_id.split_once(':') else {
            bail!("node id must look like table:key, got {node_id:?}");
        };
        let node = RecordId::new(table, key);
        let mut out = Vec::new();
        // (edge table, the field holding the *other* endpoint, the field to
        // filter on, and whether that direction is outgoing from `node`).
        for edge in EDGE_TABLES {
            for (other, filter, outgoing) in [("out", "in", true), ("in", "out", false)] {
                let q = format!("SELECT VALUE {other} FROM {edge} WHERE {filter} = $n");
                let mut res = self
                    .db
                    .query(q)
                    .bind(("n", node.clone()))
                    .await
                    .with_context(|| format!("neighbors via {edge}"))?;
                let ids: Vec<RecordId> = res.take(0)?;
                for nid in ids {
                    let id_str = nid.to_sql();
                    let kind = id_str.split(':').next().unwrap_or("").to_string();
                    let data = self
                        .get_record(&id_str)
                        .await?
                        .unwrap_or(serde_json::Value::Null);
                    let label = node_label(&kind, &data).unwrap_or_else(|| id_str.clone());
                    out.push(Neighbor {
                        rel: (*edge).to_string(),
                        outgoing,
                        id: id_str,
                        kind,
                        label,
                        data,
                    });
                }
            }
        }
        Ok(out)
    }

    /// Fetch one record by full id (`table:key`) as JSON.
    pub async fn get_record(&self, id: &str) -> Result<Option<serde_json::Value>> {
        let Some((table, key)) = id.split_once(':') else {
            bail!("record id must look like table:key, got {id:?}");
        };
        let mut res = self
            .db
            .query("SELECT * OMIT id FROM type::record($tb, $key)")
            .bind(("tb", table.to_string()))
            .bind(("key", key.to_string()))
            .await
            .with_context(|| format!("get {id}"))?;
        let rows: Vec<serde_json::Value> = res.take(0)?;
        Ok(rows.into_iter().next())
    }
}

/// The graph edge tables traversed by [`Store::neighbors`].
const EDGE_TABLES: &[&str] = &[
    "has_ast",
    "has_indicators",
    "has_event",
    "in_file",
    "at_ast",
    "flagged_by",
    "from_dataset",
    "from_source",
    "includes",
    "contained_in",
];

/// A node reachable from another by one edge: the relation, its direction, and
/// the neighbor's id/kind/label/data.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Neighbor {
    /// The edge relation (`in_file`, `flagged_by`, …).
    pub rel: String,
    /// True if the edge points *from* the queried node *to* this neighbor.
    pub outgoing: bool,
    /// Neighbor record id (`table:key`).
    pub id: String,
    /// Neighbor kind (the record table).
    pub kind: String,
    /// Short display label for the neighbor.
    pub label: String,
    /// The neighbor record's fields.
    pub data: serde_json::Value,
}

/// A short human label for a node of `kind` from its `data`, if derivable.
/// Used for breadcrumbs and neighbor lists in the graph navigator.
pub fn node_label(kind: &str, data: &serde_json::Value) -> Option<String> {
    let s = |k: &str| data.get(k).and_then(|v| v.as_str());
    let n = |k: &str| data.get(k).and_then(|v| v.as_u64());
    match kind {
        "finding" => Some(format!(
            "{} @ {}:{}",
            s("rule").unwrap_or("?"),
            s("path").unwrap_or("?"),
            n("line").unwrap_or(0)
        )),
        "file" => s("path").map(String::from),
        "rule" => s("name").map(String::from),
        "ast" => Some(format!("{} ast", s("lang").unwrap_or("?"))),
        "indicators" => {
            let count = |k: &str| {
                data.get(k)
                    .and_then(|v| v.as_array())
                    .map_or(0, |a| a.len())
            };
            Some(format!(
                "indicators ({}e {}d {}ip {}url {}h)",
                count("emails"),
                count("domains"),
                count("ips"),
                count("urls"),
                count("hashes"),
            ))
        }
        "event" => Some(format!(
            "{}/{} {}",
            s("category").unwrap_or("?"),
            s("action").unwrap_or("?"),
            s("signature").unwrap_or("")
        )),
        "dataset" | "source" => s("name").map(String::from),
        "scan" => s("root").map(String::from),
        _ => None,
    }
}

/// Parse a `table:key` string into a [`RecordId`].
fn record_id(id: &str) -> Result<RecordId> {
    let (table, key) = id
        .split_once(':')
        .with_context(|| format!("record id {id:?} is not table:key"))?;
    Ok(RecordId::new(table, key))
}

/// Content-addressed id for a rule (blake3 of name+pattern), so the same rule
/// shared by two datasets stores once with two `from_dataset` edges.
fn rule_id(rule: &Rule) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(rule.name.as_bytes());
    hasher.update(b"\0");
    hasher.update(rule.pattern.as_bytes());
    hasher.finalize().to_hex().to_string()
}

/// The stat-cache row for one stored file, keyed by absolute path.
///
/// Size + mtime is the classic freshness heuristic (same one `make` and
/// `rsync` use): if both are unchanged the content is assumed unchanged and
/// the stored hash is reused without reading the file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileStat {
    /// Absolute, canonicalized path.
    pub abs: String,
    /// File size in bytes at last scan.
    pub size: u64,
    /// Modification time at last scan, as [`exfil_core::mtime_stamp`] renders it.
    pub mtime: String,
    /// The file's record id at last scan.
    pub hash: String,
    /// The ruleset fingerprint it was checked with, when one was recorded.
    #[serde(default)]
    pub ruleset: Option<String>,
}

impl FileStat {
    /// Whether the file on disk is still the one this record describes, and may
    /// therefore keep its stored hash and findings without being re-read.
    ///
    /// This is the *only* place the incremental fast path is decided. It used to
    /// be open-coded at each call site in the engine, which is how the two
    /// copies came to disagree about whether an absent mtime counted as a match.
    /// A file whose stamp cannot be read is never unchanged: an unanswerable
    /// question is not a yes.
    pub fn still_matches(&self, md: &std::fs::Metadata) -> bool {
        let Some(stamp) = exfil_core::mtime_stamp(md) else {
            return false;
        };
        self.size == md.len() && self.mtime == stamp
    }
}

/// What a [`Store::gc`] pass removed.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct GcStats {
    /// Older scan records deleted.
    pub scans: u64,
    /// Stale file records deleted.
    pub files: u64,
    /// Findings deleted along with their files.
    pub findings: u64,
}

/// One node in the exported findings graph.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphNode {
    /// Node id (`finding:…`, `file:…`, `rule:…`).
    pub id: String,
    /// Node kind (`finding`, `file`, `rule`).
    pub kind: String,
    /// Display label.
    pub label: String,
}

/// One directed edge in the exported findings graph.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphEdge {
    /// Source node id.
    pub from: String,
    /// Target node id.
    pub to: String,
    /// Edge relation (`in_file`, `flagged_by`).
    pub rel: String,
}

/// The findings graph: nodes (findings, files, rules) and edges between them.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct Graph {
    /// Graph nodes.
    pub nodes: Vec<GraphNode>,
    /// Graph edges.
    pub edges: Vec<GraphEdge>,
}

/// One scan run: the root, host, and result counters.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanRecord {
    /// What this run is called. Set by `scan --name`, or generated from the
    /// start time when the caller gives none, so every run is addressable —
    /// a name you never chose is still better than no handle at all.
    #[serde(default)]
    pub name: String,
    /// The directory tree that was scanned.
    pub root: String,
    /// Hostname the scan ran on.
    pub host: String,
    /// **Milliseconds** since the Unix epoch when the scan started.
    pub started_at: u64,
    /// Regular files recorded.
    pub files: u64,
    /// Total matches found.
    pub matches: u64,
    /// Fingerprint of the ruleset this scan applied.
    ///
    /// Without it, "unchanged since last scan" silently means "unchanged, and
    /// also never re-examined under whatever rules you have pulled since".
    /// Recording what each scan actually applied is what lets the next one
    /// notice the rules moved.
    #[serde(default)]
    pub ruleset: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use exfil_core::Snippet;

    #[derive(serde::Serialize, serde::Deserialize)]
    struct FileRow {
        path: String,
    }

    #[tokio::test]
    async fn opens_and_roundtrips_a_record() {
        let dir = std::env::temp_dir().join(format!("exfil-store-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::open(&dir, DB_FINDINGS).await.expect("open store");
        // Re-applying the schema must not error (idempotent).
        store.apply_schema().await.expect("reapply schema");

        // A schema-defined table must accept a create and return it on select.
        let created: Option<serde_json::Value> = store
            .db()
            .create(("file", "abc123"))
            .content(
                to_json(&FileRow {
                    path: "src/main.rs".into(),
                })
                .expect("encode row"),
            )
            .await
            .expect("create file record");
        let created: FileRow =
            serde_json::from_value(created.expect("created row")).expect("decode row");
        assert_eq!(created.path, "src/main.rs");

        let fetched: Option<serde_json::Value> = store
            .db()
            .select(("file", "abc123"))
            .await
            .expect("select back");
        let fetched: FileRow =
            serde_json::from_value(fetched.expect("fetched row")).expect("decode row");
        assert_eq!(fetched.path, "src/main.rs");

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn sample_meta(hash: &str, path: &str) -> FileMeta {
        FileMeta {
            path: path.into(),
            abs: format!("/abs/{path}"),
            host: "testhost".into(),
            mode: 0o644,
            uid: 1000,
            gid: 1000,
            user: String::new(),
            group: String::new(),
            size: 42,
            mtime: "1700000000".into(),
            hash: hash.into(),
        }
    }

    fn sample_match(rule: &str, path: &str) -> Match {
        Match {
            rule: rule.into(),
            path: path.into(),
            line: 3,
            col: 7,
            snippet: Snippet::verbatim("secret = ..."),
            severity: Some(exfil_core::Severity::High),
            cwe: Some("CWE-798".into()),
            cve: None,
            known_exploited: None,
            epss: None,
        }
    }

    /// A store with `files` files holding `per_file` findings each.
    async fn filled_store(
        name: &str,
        files: usize,
        per_file: usize,
    ) -> (Store, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("exfil-store-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::open(&dir, DB_FINDINGS).await.unwrap();
        for f in 0..files {
            let hash = format!("h{f}");
            store
                .upsert_file(&sample_meta(&hash, &format!("f{f}")))
                .await
                .unwrap();
            let ms: Vec<Match> = (0..per_file)
                .map(|_| sample_match("r", &format!("f{f}")))
                .collect();
            for m in &ms {
                store.add_finding(m, &hash).await.unwrap();
            }
        }
        (store, dir)
    }

    #[tokio::test]
    async fn clearing_one_files_findings_leaves_the_others() {
        let (store, dir) = filled_store("clear", 3, 2).await;
        store.clear_findings("h1").await.unwrap();
        let left = store.search_findings("").await.unwrap();
        assert_eq!(left.len(), 4);
        assert!(left.iter().all(|m| m.path != "f1"), "{left:?}");
        let edges: Option<usize> = store
            .db()
            .query("RETURN count((SELECT id FROM in_file))")
            .await
            .unwrap()
            .take(0)
            .unwrap();
        assert_eq!(edges, Some(4));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Same for a file's indicators and AST, written for nearly every file.
    #[tokio::test]
    async fn indicator_and_ast_writes_do_not_slow_down_as_the_store_grows() {
        async fn per_write(store: &Store, from: usize, n: usize) -> std::time::Duration {
            let v = serde_json::json!({"urls": ["http://x"]});
            let t = std::time::Instant::now();
            for f in from..from + n {
                let h = format!("h{f}");
                store.upsert_indicators(&h, &v).await.unwrap();
                store.upsert_ast(&h, "py", &v).await.unwrap();
            }
            t.elapsed() / n as u32
        }
        let (small, d1) = filled_store("ind-small", 20, 0).await;
        let (big, d2) = filled_store("ind-big", 1000, 0).await;
        per_write(&small, 0, 20).await;
        per_write(&big, 0, 980).await;
        let a = per_write(&small, 0, 20).await;
        let b = per_write(&big, 980, 20).await;
        assert!(b < a * 5, "small store {a:?}/write, big store {b:?}/write");
        // Rewriting keeps one edge per file, not one per write.
        let edges: Option<usize> = small
            .db()
            .query("RETURN count((SELECT id FROM has_indicators))")
            .await
            .unwrap()
            .take(0)
            .unwrap();
        assert_eq!(edges, Some(20));
        let _ = std::fs::remove_dir_all(&d1);
        let _ = std::fs::remove_dir_all(&d2);
    }

    #[tokio::test]
    async fn a_file_and_everything_found_in_it_are_written_in_one_call() {
        let (store, dir) = filled_store("write-file", 1, 0).await;
        store
            .upsert_file(&sample_meta("outer", "a.zip"))
            .await
            .unwrap();
        let ind = serde_json::json!({"urls": ["http://x"]});
        let w = FileWrite {
            meta: &sample_meta("inner", "a.zip!x.py"),
            matches: &[
                sample_match("a", "a.zip!x.py"),
                sample_match("b", "a.zip!x.py"),
            ],
            ast: Some(("py", serde_json::json!([{"name": "f"}]))),
            indicators: Some(ind.clone()),
            contained_in: Some("outer"),
            redacted: true,
            ruleset: "",
        };
        store.write_file(&w).await.unwrap();
        // Rewriting replaces rather than adds.
        store.write_file(&w).await.unwrap();
        assert_eq!(store.search_findings("").await.unwrap().len(), 2);
        let count = |table: &'static str| {
            let store = &store;
            async move {
                let n: Option<usize> = store
                    .db()
                    .query(format!("RETURN count((SELECT id FROM {table}))"))
                    .await
                    .unwrap()
                    .take(0)
                    .unwrap();
                n
            }
        };
        assert_eq!(count("in_file").await, Some(2));
        assert_eq!(count("has_ast").await, Some(1));
        assert_eq!(count("has_indicators").await, Some(1));
        assert_eq!(count("contained_in").await, Some(1));
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn write(meta: &FileMeta, matches: &[Match], redacted: bool) -> FileWrite<'static> {
        FileWrite {
            meta: Box::leak(Box::new(meta.clone())),
            matches: Box::leak(matches.to_vec().into_boxed_slice()),
            ast: None,
            indicators: None,
            contained_in: None,
            redacted,
            ruleset: "",
        }
    }

    #[tokio::test]
    async fn write_file_records_whether_snippets_were_redacted() {
        let (store, dir) = filled_store("redacted-flag", 0, 0).await;
        let a = sample_meta("ha", "a.env");
        let b = sample_meta("hb", "b.env");
        store
            .write_file(&write(&a, &[sample_match("r", "a.env")], true))
            .await
            .unwrap();
        store
            .write_file(&write(&b, &[sample_match("r", "b.env")], false))
            .await
            .unwrap();
        let rows = store.search_stored("").await.unwrap();
        let by_path = |p: &str| rows.iter().find(|r| r.m.path == p).unwrap();
        assert!(by_path("a.env").redacted);
        assert!(!by_path("b.env").redacted);
        assert!(by_path("a.env").id.starts_with("finding:"));
        // The id is one get_record accepts.
        assert!(store
            .get_record(&by_path("a.env").id)
            .await
            .unwrap()
            .is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn old_rows_without_the_flag_are_withheld() {
        // add_finding writes no `redacted` field, like every row before it existed.
        let (store, dir) = filled_store("redacted-old", 0, 0).await;
        store
            .upsert_file(&sample_meta("aaa", "a.env"))
            .await
            .unwrap();
        store
            .add_finding(&sample_match("r", "a.env"), "aaa")
            .await
            .unwrap();
        let rows = store.search_stored("").await.unwrap();
        assert_eq!(rows.len(), 1);
        assert!(!rows[0].redacted);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn search_stored_is_worst_first() {
        let (store, dir) = filled_store("stored-order", 0, 0).await;
        let mut low = sample_match("low", "a.env");
        low.severity = Some(exfil_core::Severity::Low);
        let mut critical = sample_match("crit", "b.env");
        critical.severity = Some(exfil_core::Severity::Critical);
        store
            .write_file(&write(&sample_meta("ha", "a.env"), &[low], true))
            .await
            .unwrap();
        store
            .write_file(&write(&sample_meta("hb", "b.env"), &[critical], true))
            .await
            .unwrap();
        let rows = store.search_stored("").await.unwrap();
        let rules: Vec<&str> = rows.iter().map(|r| r.m.rule.as_str()).collect();
        assert_eq!(rules, ["crit", "low"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    #[ignore = "benchmark"]
    async fn bench_write_paths() {
        let (store, dir) = filled_store("bench", 0, 0).await;
        let metas: Vec<FileMeta> = (0..1000)
            .map(|i| sample_meta(&format!("b{i}"), "p"))
            .collect();
        let ind = serde_json::json!({"urls": ["http://x"]});
        let t = std::time::Instant::now();
        for m in &metas {
            store
                .write_file(&FileWrite {
                    meta: m,
                    matches: &[],
                    ast: None,
                    indicators: Some(ind.clone()),
                    contained_in: None,
                    redacted: true,
                    ruleset: "",
                })
                .await
                .unwrap();
        }
        eprintln!("write_file: {:?}/file", t.elapsed() / 1000);
        let t = std::time::Instant::now();
        for _ in 0..1000 {
            let _ = store.db().query("RETURN 1").await.unwrap();
        }
        eprintln!("RETURN 1: {:?}/query", t.elapsed() / 1000);
        let t = std::time::Instant::now();
        for m in &metas {
            store.upsert_file(m).await.unwrap();
        }
        eprintln!("upsert_file: {:?}/file", t.elapsed() / 1000);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn findings_added_in_a_batch_are_each_linked_to_their_file() {
        let (store, dir) = filled_store("batch", 1, 0).await;
        let ms = vec![sample_match("a", "f0"), sample_match("b", "f0")];
        store.add_findings(&ms, "h0").await.unwrap();
        store.add_findings(&[], "h0").await.unwrap();
        assert_eq!(store.search_findings("").await.unwrap().len(), 2);
        store.clear_findings("h0").await.unwrap();
        assert!(store.search_findings("").await.unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Clearing a file's findings is a per-file step of every scan; its cost
    /// must not grow with everything else the store holds, or a scan goes
    /// quadratic (a Debian image's docs took minutes for 127 files).
    #[tokio::test]
    async fn clearing_findings_does_not_slow_down_as_the_store_grows() {
        async fn per_clear(store: &Store, n: usize) -> std::time::Duration {
            let t = std::time::Instant::now();
            for f in 0..n {
                store.clear_findings(&format!("h{f}")).await.unwrap();
            }
            t.elapsed() / n as u32
        }
        let (small, d1) = filled_store("grow-small", 20, 5).await;
        let (big, d2) = filled_store("grow-big", 400, 5).await;
        let a = per_clear(&small, 20).await;
        let b = per_clear(&big, 20).await;
        assert!(
            b < a * 5,
            "small store {a:?}/clear, 20x bigger store {b:?}/clear"
        );
        let _ = std::fs::remove_dir_all(&d1);
        let _ = std::fs::remove_dir_all(&d2);
    }

    #[tokio::test]
    async fn findings_scan_search_and_get() {
        let dir =
            std::env::temp_dir().join(format!("exfil-store-test-full-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::open(&dir, DB_FINDINGS).await.unwrap();

        // Two files, two findings, one scan.
        store
            .upsert_file(&sample_meta("aaa", "a.env"))
            .await
            .unwrap();
        store
            .upsert_file(&sample_meta("bbb", "b.py"))
            .await
            .unwrap();
        // Re-upserting the same hash must not error (dedup path).
        store
            .upsert_file(&sample_meta("aaa", "a-copy.env"))
            .await
            .unwrap();

        store
            .add_finding(&sample_match("aws-key", "a.env"), "aaa")
            .await
            .unwrap();
        store
            .add_finding(&sample_match("password-in-url", "b.py"), "bbb")
            .await
            .unwrap();
        store
            .commit_scan(
                &ScanRecord {
                    name: "t1".into(),
                    root: "/tree".into(),
                    host: "testhost".into(),
                    started_at: 1700000000,
                    files: 2,
                    matches: 2,
                    ruleset: String::new(),
                },
                &["aaa".to_string(), "bbb".to_string()],
            )
            .await
            .unwrap();

        // `run=` reaches findings through the graph, not a column.
        assert_eq!(store.search_findings("run=t1").await.unwrap().len(), 2);
        // Spacing around `=` must not change which result slot is read: the
        // branch and the slot used to be decided by two different predicates,
        // so `run = t1` took the graph join and then read the `LET` slot.
        assert_eq!(store.search_findings("run = t1").await.unwrap().len(), 2);
        assert_eq!(store.search_findings(" run=t1 ").await.unwrap().len(), 2);
        // Free text is trimmed like every other branch.
        assert_eq!(store.search_findings("aws-key ").await.unwrap().len(), 1);
        // …and both entry points accept the same grammar.
        assert_eq!(
            store.findings_with_ids("run=t1").await.unwrap().len(),
            2,
            "findings_with_ids diverged from search_findings"
        );
        assert_eq!(
            store
                .findings_with_ids("rule = aws-key")
                .await
                .unwrap()
                .len(),
            1
        );
        assert_eq!(store.search_findings("run=nope").await.unwrap().len(), 0);

        // The run is listable and addressable by the name it was given.
        let runs = store.list_runs().await.unwrap();
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0].name, "t1");
        assert_eq!(store.get_run("t1").await.unwrap().unwrap().files, 2);
        assert!(store.get_run("nope").await.unwrap().is_none());

        // Removing a run drops the run record, not the findings behind it:
        // another run may still stand behind the same files.
        assert_eq!(store.remove_run("t1").await.unwrap(), 1);
        assert!(store.list_runs().await.unwrap().is_empty());
        // The `includes` edges go with it — SurrealDB cascades a TYPE RELATION
        // when the record on either end is deleted, so nothing is left behind.
        let mut res = store
            .db
            .query("SELECT count() AS n FROM includes GROUP ALL")
            .await
            .unwrap();
        let rows: Vec<serde_json::Value> = res.take(0).unwrap();
        assert_eq!(rows.first().and_then(|v| v["n"].as_u64()).unwrap_or(0), 0);
        assert_eq!(store.search_findings("").await.unwrap().len(), 2);
        assert_eq!(store.remove_run("t1").await.unwrap(), 0);

        // Put it back so the assertions below see the scan they expect.
        store
            .commit_scan(
                &ScanRecord {
                    name: "t1".into(),
                    root: "/tree".into(),
                    host: "testhost".into(),
                    started_at: 1700000000,
                    files: 2,
                    matches: 2,
                    ruleset: String::new(),
                },
                &["aaa".to_string(), "bbb".to_string()],
            )
            .await
            .unwrap();

        // Every search branch.
        assert_eq!(store.search_findings("").await.unwrap().len(), 2);
        assert_eq!(
            store.search_findings("rule=aws-key").await.unwrap().len(),
            1
        );
        assert_eq!(store.search_findings("cwe=CWE-798").await.unwrap().len(), 2);
        assert_eq!(
            store.search_findings("severity=high").await.unwrap().len(),
            2
        );
        assert_eq!(store.search_findings("path=b.py").await.unwrap().len(), 1);
        assert_eq!(store.search_findings("password").await.unwrap().len(), 1);
        assert_eq!(
            store.search_findings("no-such-rule").await.unwrap().len(),
            0
        );
        let err = store.search_findings("bogus=1").await.unwrap_err();
        assert!(err.to_string().contains("unknown search field"), "{err}");

        // get_record: hit, miss, malformed.
        let rec = store
            .get_record("file:aaa")
            .await
            .unwrap()
            .expect("file:aaa exists");
        assert_eq!(rec["host"], "testhost");
        assert!(store.get_record("file:zzz").await.unwrap().is_none());
        let err = store.get_record("no-colon").await.unwrap_err();
        assert!(err.to_string().contains("table:key"), "{err}");

        // The finding is connected to its file (edge traversal works).
        let mut res = store
            .db()
            .query("SELECT count() AS n FROM finding WHERE ->in_file->file CONTAINS file:aaa GROUP ALL")
            .await
            .unwrap();
        let rows: Vec<serde_json::Value> = res.take(0).unwrap();
        assert_eq!(rows[0]["n"], 1, "one finding relates to file:aaa");

        // The findings graph has finding, file, and rule nodes with edges.
        let graph = store.graph("").await.unwrap();
        assert_eq!(
            graph.nodes.iter().filter(|n| n.kind == "finding").count(),
            2
        );
        assert!(graph
            .nodes
            .iter()
            .any(|n| n.kind == "file" && n.label == "a.env"));
        assert!(graph
            .nodes
            .iter()
            .any(|n| n.kind == "rule" && n.label == "aws-key"));
        assert!(graph.edges.iter().any(|e| e.rel == "in_file"));
        assert!(graph.edges.iter().any(|e| e.rel == "flagged_by"));
        // Filtered graph narrows to one finding.
        let one = store.graph("rule=aws-key").await.unwrap();
        assert_eq!(one.nodes.iter().filter(|n| n.kind == "finding").count(), 1);

        // Snapshot export includes the record and edge tables.
        let snap = store.export_snapshot().await.unwrap();
        assert_eq!(snap["version"], 1);
        assert_eq!(snap["tables"]["file"].as_array().unwrap().len(), 2);
        assert_eq!(snap["tables"]["finding"].as_array().unwrap().len(), 2);
        assert!(snap["tables"].get("in_file").is_some());

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn rule(name: &str, pattern: &str) -> Rule {
        Rule {
            name: name.into(),
            pattern: pattern.into(),
            description: String::new(),
            severity: Some(exfil_core::Severity::High),
            cwe: Some("CWE-798".into()),
            cve: None,
        }
    }

    #[tokio::test]
    async fn catalog_dataset_crud() {
        let dir = std::env::temp_dir().join(format!("exfil-catalog-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::open(&dir, DB_CATALOG).await.unwrap();

        // Upsert two datasets, one sharing a rule with the other.
        let shared = rule("aws-key", r"AKIA[0-9A-Z]{16}");
        let n = store
            .upsert_dataset(&Dataset {
                name: "security".into(),
                rules: vec![shared.clone(), rule("gh", r"ghp_\w+")],
            })
            .await
            .unwrap();
        assert_eq!(n, 2);
        store
            .upsert_dataset(&Dataset {
                name: "extra".into(),
                rules: vec![shared.clone(), rule("slack", r"xox[bp]-\w+")],
            })
            .await
            .unwrap();

        // list: two datasets with their counts.
        let list = store.list_datasets().await.unwrap();
        assert_eq!(list, vec![("extra".into(), 2), ("security".into(), 2)]);

        // all_rules dedups the shared rule: 3 distinct (aws-key, gh, slack).
        let all = store.all_rules().await.unwrap();
        assert_eq!(
            all.len(),
            3,
            "{:?}",
            all.iter().map(|r| &r.name).collect::<Vec<_>>()
        );

        // get: the security dataset has its two rules.
        let ds = store.get_dataset("security").await.unwrap().unwrap();
        assert_eq!(ds.rules.len(), 2);
        assert!(store.get_dataset("nope").await.unwrap().is_none());

        // Re-upsert with fewer rules replaces the set.
        store
            .upsert_dataset(&Dataset {
                name: "security".into(),
                rules: vec![rule("only", r"X")],
            })
            .await
            .unwrap();
        assert_eq!(
            store
                .get_dataset("security")
                .await
                .unwrap()
                .unwrap()
                .rules
                .len(),
            1
        );

        // remove: gone from the list; second remove reports false.
        assert!(store.remove_dataset("extra").await.unwrap());
        assert!(!store.remove_dataset("extra").await.unwrap());
        let names: Vec<String> = store
            .list_datasets()
            .await
            .unwrap()
            .into_iter()
            .map(|(n, _)| n)
            .collect();
        assert_eq!(names, vec!["security".to_string()]);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn node_and_edge_crud_roundtrip() {
        let dir = std::env::temp_dir().join(format!("exfil-crud-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::open(&dir, DB_FINDINGS).await.unwrap();

        // Two file nodes.
        store
            .upsert_file(&sample_meta("aaa", "a.txt"))
            .await
            .unwrap();
        store
            .upsert_file(&sample_meta("bbb", "b.txt"))
            .await
            .unwrap();

        // set_field returns the old value and applies the new one.
        let old = store
            .set_field("file:aaa", "path", serde_json::json!("renamed.txt"))
            .await
            .unwrap();
        assert_eq!(old, serde_json::json!("a.txt"));
        let rec = store.get_record("file:aaa").await.unwrap().unwrap();
        assert_eq!(rec["path"], "renamed.txt");

        // Invalid field names are rejected (no injection surface).
        assert!(store
            .set_field("file:aaa", "a; DROP", serde_json::json!(1))
            .await
            .is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn normalize_and_indicator_helpers() {
        let dir =
            std::env::temp_dir().join(format!("exfil-store-normalize-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::open(&dir, DB_FINDINGS).await.unwrap();

        store
            .upsert_file(&sample_meta("aaa", "a.env"))
            .await
            .unwrap();
        store
            .add_finding(&sample_match("aws-key", "a.env"), "aaa")
            .await
            .unwrap();

        // findings_with_ids: all, by field, by text, and an unknown field.
        let all = store.findings_with_ids("").await.unwrap();
        assert_eq!(all.len(), 1);
        let (fid, m) = &all[0];
        assert!(fid.starts_with("finding:"));
        assert_eq!(m.rule, "aws-key");
        assert_eq!(
            store.findings_with_ids("rule=aws-key").await.unwrap().len(),
            1
        );
        assert_eq!(store.findings_with_ids("aws").await.unwrap().len(), 1);
        assert!(store.findings_with_ids("bogus=1").await.is_err());

        // upsert_event + event_summary; upsert twice replaces, not duplicates.
        let event = serde_json::json!({ "category": "credential-access", "action": "detected" });
        store.upsert_event(fid, &event).await.unwrap();
        store.upsert_event(fid, &event).await.unwrap();
        let summary = store.event_summary().await.unwrap();
        assert_eq!(summary, vec![("credential-access".to_string(), 1)]);

        // indicator_domains: only non-empty domain lists are returned.
        store
            .upsert_indicators(
                "aaa",
                &serde_json::json!({ "domains": ["evil.example.com"] }),
            )
            .await
            .unwrap();
        store
            .upsert_file(&sample_meta("bbb", "b.env"))
            .await
            .unwrap();
        store
            .upsert_indicators("bbb", &serde_json::json!({ "domains": [] }))
            .await
            .unwrap();
        let domains = store.indicator_domains().await.unwrap();
        assert_eq!(
            domains,
            vec![("aaa".to_string(), vec!["evil.example.com".to_string()])]
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn node_label_covers_every_kind() {
        use serde_json::json;
        let label = |k, v| node_label(k, &v);
        assert_eq!(
            label("finding", json!({"rule":"r","path":"p","line":9})).as_deref(),
            Some("r @ p:9")
        );
        assert_eq!(
            label("file", json!({"path":"a.env"})).as_deref(),
            Some("a.env")
        );
        assert_eq!(label("rule", json!({"name":"aws"})).as_deref(), Some("aws"));
        assert_eq!(
            label("ast", json!({"lang":"python"})).as_deref(),
            Some("python ast")
        );
        assert_eq!(
            label("indicators", json!({"emails":["a"],"domains":["b","c"]})).as_deref(),
            Some("indicators (1e 2d 0ip 0url 0h)")
        );
        assert_eq!(
            label(
                "event",
                json!({"category":"c","action":"a","signature":"s"})
            )
            .as_deref(),
            Some("c/a s")
        );
        assert_eq!(
            label("dataset", json!({"name":"sec"})).as_deref(),
            Some("sec")
        );
        assert_eq!(
            label("source", json!({"name":"builtin"})).as_deref(),
            Some("builtin")
        );
        assert_eq!(
            label("scan", json!({"root":"/tree"})).as_deref(),
            Some("/tree")
        );
        assert_eq!(label("mystery", json!({})), None);
    }

    #[tokio::test]
    async fn feed_catalog_crud() {
        let dir = std::env::temp_dir().join(format!("exfil-store-feeds-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::open(&dir, DB_CATALOG).await.unwrap();

        store
            .upsert_feed("threats", "https://x.test/iocs.txt")
            .await
            .unwrap();
        store
            .upsert_feed("secrets", "https://x.test/rules.csv")
            .await
            .unwrap();

        let feeds = store.list_feeds().await.unwrap();
        assert_eq!(feeds.len(), 2);
        assert!(feeds
            .iter()
            .any(|(n, u)| n == "threats" && u == "https://x.test/iocs.txt"));

        // upsert replaces, not duplicates.
        store
            .upsert_feed("threats", "https://x.test/new.txt")
            .await
            .unwrap();
        assert_eq!(store.list_feeds().await.unwrap().len(), 2);

        assert!(store.remove_feed("threats").await.unwrap());
        assert!(!store.remove_feed("nope").await.unwrap());
        assert_eq!(store.list_feeds().await.unwrap().len(), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn plugin_setting_crud() {
        let dir = std::env::temp_dir().join(format!("exfil-store-plugin-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::open(&dir, DB_CATALOG).await.unwrap();

        assert_eq!(
            store.get_plugin_setting("scan", "top-ports").await.unwrap(),
            None
        );

        store
            .set_plugin_setting("scan", "top-ports", "1000")
            .await
            .unwrap();
        assert_eq!(
            store.get_plugin_setting("scan", "top-ports").await.unwrap(),
            Some("1000".to_string())
        );

        // Same plugin, different key: independent entries.
        store
            .set_plugin_setting("scan", "max-pages", "128")
            .await
            .unwrap();
        let mut settings = store.list_plugin_settings("scan").await.unwrap();
        settings.sort();
        assert_eq!(
            settings,
            vec![
                ("max-pages".to_string(), "128".to_string()),
                ("top-ports".to_string(), "1000".to_string()),
            ]
        );

        // A different plugin's settings don't show up in this list.
        store
            .set_plugin_setting("taint", "enabled", "false")
            .await
            .unwrap();
        assert_eq!(store.list_plugin_settings("scan").await.unwrap().len(), 2);

        // set again overwrites, not duplicates.
        store
            .set_plugin_setting("scan", "top-ports", "500")
            .await
            .unwrap();
        assert_eq!(
            store.get_plugin_setting("scan", "top-ports").await.unwrap(),
            Some("500".to_string())
        );
        assert_eq!(store.list_plugin_settings("scan").await.unwrap().len(), 2);

        // Removing an override restores the layer beneath it; removing what is
        // not there is not an error, just a zero.
        assert_eq!(
            store
                .remove_plugin_setting("scan", Some("max-pages"))
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            store.get_plugin_setting("scan", "max-pages").await.unwrap(),
            None
        );
        assert_eq!(
            store
                .remove_plugin_setting("scan", Some("max-pages"))
                .await
                .unwrap(),
            0
        );
        // …and with no key, every override for the plugin goes at once.
        assert_eq!(store.remove_plugin_setting("scan", None).await.unwrap(), 1);
        assert!(store.list_plugin_settings("scan").await.unwrap().is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn plugin_setting_key_uses_a_composite_id_not_string_concat() {
        // A dotted plugin/key name must not collide with a different pair
        // that would concatenate to the same string (e.g. "a.b"+"c" vs
        // "a"+"b.c" both naively stringify to "a.b.c").
        let dir =
            std::env::temp_dir().join(format!("exfil-store-plugin-dots-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::open(&dir, DB_CATALOG).await.unwrap();

        store.set_plugin_setting("a.b", "c", "first").await.unwrap();
        store
            .set_plugin_setting("a", "b.c", "second")
            .await
            .unwrap();

        assert_eq!(
            store.get_plugin_setting("a.b", "c").await.unwrap(),
            Some("first".to_string())
        );
        assert_eq!(
            store.get_plugin_setting("a", "b.c").await.unwrap(),
            Some("second".to_string())
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn connect_to_in_memory_endpoint() {
        // The `mem://` endpoint exercises the same engine::any path a remote
        // `ws://` cluster endpoint uses (minus the network), with no sign-in.
        let cfg = DbConfig {
            endpoint: "mem://".into(),
            username: String::new(),
            password: String::new(),
        };
        let store = Store::connect(&cfg, DB_FINDINGS).await.unwrap();
        store
            .upsert_file(&sample_meta("aaa", "a.env"))
            .await
            .unwrap();
        store
            .add_finding(&sample_match("aws-key", "a.env"), "aaa")
            .await
            .unwrap();
        assert_eq!(store.search_findings("").await.unwrap().len(), 1);
    }

    /// Opening a store, writing, dropping it and opening it again at once
    /// (what each MCP tool call does) must read back what was written. The
    /// embedded engine closes a dropped handle in the background, so a
    /// second datastore on the same files used to read half-written records.
    #[tokio::test(flavor = "multi_thread")]
    async fn reopening_a_store_at_once_reads_what_was_written() {
        let dir = std::env::temp_dir().join(format!("exfil-store-reopen-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for i in 0..40 {
            let store = Store::open_findings(&dir).await.expect("open");
            let hash = format!("h{i}");
            store
                .upsert_file(&sample_meta(&hash, &format!("f{i}.env")))
                .await
                .expect("upsert");
            store
                .add_finding(&sample_match("aws-key", &format!("f{i}.env")), &hash)
                .await
                .expect("add finding");
            drop(store);
            let again = Store::open_findings(&dir).await.expect("reopen");
            let found = again.search_findings("").await.expect("read back");
            assert_eq!(found.len(), i + 1, "round {i}");
        }
        Store::release(&dir);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn surrealkv_endpoint_is_absolute() {
        let ep = surrealkv_endpoint(Path::new("relative/store"));
        let path = ep.strip_prefix("surrealkv://").expect("surrealkv scheme");
        assert!(Path::new(path).is_absolute(), "{ep}");
        #[cfg(unix)]
        assert_eq!(
            surrealkv_endpoint(Path::new("/abs/store")),
            "surrealkv:///abs/store"
        );
    }

    #[tokio::test]
    async fn cwe_catalog_round_trip() {
        let dir = std::env::temp_dir().join(format!("exfil-store-cwe-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::open(&dir, DB_CATALOG).await.unwrap();

        let entries = vec![
            CweEntry {
                id: "CWE-798".into(),
                name: "Use of Hard-coded Credentials".into(),
                abstraction: "Base".into(),
                status: "Stable".into(),
                description: "hard-coded creds".into(),
            },
            CweEntry {
                id: "CWE-79".into(),
                name: "Cross-site Scripting".into(),
                abstraction: "Base".into(),
                status: "Stable".into(),
                description: "xss".into(),
            },
        ];
        assert_eq!(store.upsert_cwe(&entries).await.unwrap(), 2);

        let map = store.cwe_catalog().await.unwrap();
        assert_eq!(map.len(), 2);
        assert!(
            map.contains_key("CWE-798"),
            "keys: {:?}",
            map.keys().collect::<Vec<_>>()
        );

        // Lookup accepts both `CWE-798` and `798`.
        assert_eq!(
            store.cwe_get("798").await.unwrap().unwrap().name,
            "Use of Hard-coded Credentials"
        );
        assert_eq!(
            store.cwe_get("CWE-79").await.unwrap().unwrap().name,
            "Cross-site Scripting"
        );
        assert!(store.cwe_get("CWE-9999").await.unwrap().is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn set_field_targets_a_findings_with_ids_id() {
        // Mirrors the enrich CWE-annotation path: the id from findings_with_ids
        // must be usable by set_field and readable back.
        let dir = std::env::temp_dir().join(format!("exfil-store-setfield-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::open(&dir, DB_FINDINGS).await.unwrap();
        store
            .upsert_file(&sample_meta("aaa", "a.env"))
            .await
            .unwrap();
        store
            .add_finding(&sample_match("aws-key", "a.env"), "aaa")
            .await
            .unwrap();

        let (fid, _) = store.findings_with_ids("").await.unwrap().remove(0);
        store
            .set_field(
                &fid,
                "cwe_name",
                serde_json::json!("Use of Hard-coded Credentials"),
            )
            .await
            .unwrap();
        let rec = store.get_record(&fid).await.unwrap().unwrap();
        assert_eq!(rec["cwe_name"], "Use of Hard-coded Credentials");

        let _ = std::fs::remove_dir_all(&dir);
    }
    #[tokio::test]
    async fn scan_ruleset_round_trips_and_reports_the_newest() {
        let dir = std::env::temp_dir().join(format!("exfil-last-ruleset-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::open_findings(&dir).await.unwrap();

        // No scans yet: nothing to compare against.
        assert_eq!(store.last_ruleset().await.unwrap(), None);

        let rec = |started_at: u64, ruleset: &str| ScanRecord {
            name: format!("r{started_at}"),
            root: "/t".into(),
            host: "h".into(),
            started_at,
            files: 0,
            matches: 0,
            ruleset: ruleset.into(),
        };
        store.commit_scan(&rec(1, "aaaa"), &[]).await.unwrap();
        assert_eq!(store.last_ruleset().await.unwrap().as_deref(), Some("aaaa"));

        // The newest scan wins, not merely the last inserted.
        store.commit_scan(&rec(9, "bbbb"), &[]).await.unwrap();
        store.commit_scan(&rec(5, "cccc"), &[]).await.unwrap();
        assert_eq!(store.last_ruleset().await.unwrap().as_deref(), Some("bbbb"));

        // A scan with no fingerprint (a remote target) records nothing, so it
        // neither mismatches nor hides the last fingerprint that was recorded:
        // a ruleset change since then must still be noticed.
        store.commit_scan(&rec(20, ""), &[]).await.unwrap();
        assert_eq!(store.last_ruleset().await.unwrap().as_deref(), Some("bbbb"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
