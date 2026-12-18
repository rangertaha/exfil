//! exfil's store: an embedded SQLite database, via SeaORM.
//!
//! There are two databases, both opened with [`Store::open`]: `findings` (scan
//! results, under `--store`, removed by `store clean`) and `catalog`
//! (datasets and rules, in the user data dir, kept across `clean`).
//!
//! The data is a graph kept in two tables. `record(tb, key, data)` holds the
//! nodes: `tb` is the kind (`file`, `finding`, `scan`, ...), `key` the id
//! within it, `data` the fields as JSON. `edge(rel, src, dst)` holds the
//! edges, with both ends written `tb:key`. Deleting a record deletes its edges
//! (trigger). The fields we filter on have indexes on `json_extract(data, ...)`.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use exfil_core::{CweEntry, Dataset, FileMeta, Inventory, Match, PackageRef, Requirement, Rule};
use sea_orm::sea_query::OnConflict;
use sea_orm::{
    ConnectOptions, ConnectionTrait, Database, DatabaseConnection, DbBackend, EntityTrait,
    QueryResult, Schema, Set, Statement, TransactionTrait, Value,
};
use serde::{Deserialize, Serialize};

/// SeaORM entities for the two tables.
pub mod entity {
    /// Nodes.
    pub mod record {
        use sea_orm::entity::prelude::*;

        /// A node row.
        #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
        #[sea_orm(table_name = "record")]
        pub struct Model {
            /// Kind: `file`, `finding`, `scan`, ...
            #[sea_orm(primary_key, auto_increment = false)]
            pub tb: String,
            /// Id within the kind.
            #[sea_orm(primary_key, auto_increment = false)]
            pub key: String,
            /// Fields, as JSON text.
            #[sea_orm(column_type = "Text")]
            pub data: String,
        }

        /// Unused; edges live in [`super::edge`].
        #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
        pub enum Relation {}

        impl ActiveModelBehavior for ActiveModel {}
    }

    /// Edges.
    pub mod edge {
        use sea_orm::entity::prelude::*;

        /// An edge row.
        #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
        #[sea_orm(table_name = "edge")]
        pub struct Model {
            /// Relation: `in_file`, `includes`, ...
            #[sea_orm(primary_key, auto_increment = false)]
            pub rel: String,
            /// From node (`tb:key`).
            #[sea_orm(primary_key, auto_increment = false)]
            pub src: String,
            /// To node (`tb:key`).
            #[sea_orm(primary_key, auto_increment = false)]
            pub dst: String,
        }

        /// Unused.
        #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
        pub enum Relation {}

        impl ActiveModelBehavior for ActiveModel {}
    }
}

use entity::{edge, record};

/// Database name for the local findings store.
pub const DB_FINDINGS: &str = "findings";
/// Database name for the datasets/rules catalog.
pub const DB_CATALOG: &str = "catalog";

/// Open on-disk stores, keyed by (dir, database). See [`Store::connect`].
type OpenStores = HashMap<(String, String), Store>;
static OPEN_STORES: std::sync::LazyLock<std::sync::Mutex<OpenStores>> =
    std::sync::LazyLock::new(Default::default);
static OPENING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Pools are created on this runtime. A pool's background tasks live on the
/// runtime that made it, and tests each have their own runtime that goes away
/// when the test ends, so the shared pools need one that doesn't.
static STORE_RUNTIME: std::sync::LazyLock<tokio::runtime::Runtime> =
    std::sync::LazyLock::new(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("exfil-store")
            .enable_all()
            .build()
            .expect("start the store runtime")
    });

fn open_stores() -> std::sync::MutexGuard<'static, OpenStores> {
    OPEN_STORES.lock().unwrap_or_else(|e| e.into_inner())
}

/// Absolute path, so the cache key doesn't depend on how the path was given.
fn absolute(path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|d| d.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    }
}

/// `sqlite://<dir>` for a store directory.
fn sqlite_endpoint(path: &Path) -> String {
    format!("sqlite://{}", absolute(path).display())
}

/// Records a file carries, one of each, keyed by the file's hash: the edge
/// from the file and the record's kind. A rescan replaces them, and gc
/// sweeps them with their file.
const ATTACHED: &[(&str, &str)] = &[
    ("has_ast", "ast"),
    ("has_indicators", "indicators"),
    ("has_packages", "packages"),
];

/// Node kinds that export and browsing list.
const RECORD_TABLES: &[&str] = &[
    "file",
    "ast",
    "indicators",
    "packages",
    "source",
    "dataset",
    "rule",
    "finding",
    "event",
    "scan",
];

/// Indexes and the edge cleanup trigger. Safe to run on every open.
const SCHEMA_EXTRA: &str = r#"
CREATE INDEX IF NOT EXISTS edge_src ON edge(src);
-- Covering, so lookups by dst and rel use it. Without `src` in it SQLite
-- picks the primary key on `rel` alone and reads every edge of that kind.
DROP INDEX IF EXISTS edge_dst;
CREATE INDEX IF NOT EXISTS edge_dst_rel ON edge(dst, rel, src);
CREATE INDEX IF NOT EXISTS file_abs ON record(tb, json_extract(data, '$.abs'));
CREATE INDEX IF NOT EXISTS finding_rule ON record(tb, json_extract(data, '$.rule'));
CREATE INDEX IF NOT EXISTS finding_cwe ON record(tb, json_extract(data, '$.cwe'));
CREATE INDEX IF NOT EXISTS finding_severity ON record(tb, json_extract(data, '$.severity'));
CREATE INDEX IF NOT EXISTS finding_path ON record(tb, json_extract(data, '$.path'));
CREATE INDEX IF NOT EXISTS scan_name ON record(tb, json_extract(data, '$.name'));
CREATE TRIGGER IF NOT EXISTS record_edges AFTER DELETE ON record BEGIN
  DELETE FROM edge WHERE src = old.tb || ':' || old.key;
  DELETE FROM edge WHERE dst = old.tb || ':' || old.key;
END;
"#;

fn stmt(sql: &str, values: Vec<Value>) -> Statement {
    Statement::from_sql_and_values(DbBackend::Sqlite, sql, values)
}

/// Returns rows changed.
async fn exec<C: ConnectionTrait>(c: &C, sql: &str, values: Vec<Value>) -> Result<u64> {
    Ok(c.execute_raw(stmt(sql, values))
        .await
        .with_context(|| format!("run {}", first_line(sql)))?
        .rows_affected())
}

async fn rows<C: ConnectionTrait>(
    c: &C,
    sql: &str,
    values: Vec<Value>,
) -> Result<Vec<QueryResult>> {
    c.query_all_raw(stmt(sql, values))
        .await
        .with_context(|| format!("query {}", first_line(sql)))
}

fn first_line(sql: &str) -> &str {
    sql.trim().lines().next().unwrap_or("")
}

/// NULL reads as "".
fn text(row: &QueryResult, i: usize) -> Result<String> {
    Ok(row
        .try_get_by_index::<Option<String>>(i)
        .context("read text column")?
        .unwrap_or_default())
}

/// NULL reads as 0.
fn int(row: &QueryResult, i: usize) -> Result<i64> {
    Ok(row
        .try_get_by_index::<Option<i64>>(i)
        .context("read integer column")?
        .unwrap_or(0))
}

fn json(row: &QueryResult, i: usize) -> Result<serde_json::Value> {
    serde_json::from_str(&text(row, i)?).context("decode stored record")
}

fn decode<T: serde::de::DeserializeOwned>(row: &QueryResult, i: usize) -> Result<T> {
    serde_json::from_str(&text(row, i)?).context("decode stored record")
}

fn to_json<T: Serialize>(value: &T) -> Result<String> {
    serde_json::to_string(value).context("encode record")
}

/// Bind a list as one JSON array param; SQL reads it with `json_each`.
fn json_list(items: &[String]) -> Result<Value> {
    Ok(serde_json::to_string(items).context("encode list")?.into())
}

fn node(tb: &str, key: &str) -> String {
    format!("{tb}:{key}")
}

/// Key for records without a natural one (findings, scans, events).
fn random_key() -> Result<String> {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut bytes = [0u8; 20];
    getrandom::fill(&mut bytes).map_err(|e| anyhow::anyhow!("random id: {e}"))?;
    Ok(bytes
        .iter()
        .map(|b| ALPHABET[*b as usize % ALPHABET.len()] as char)
        .collect())
}

/// Insert, or replace the data of an existing record.
async fn put<C: ConnectionTrait>(c: &C, tb: &str, key: &str, data: String) -> Result<()> {
    record::Entity::insert(record::ActiveModel {
        tb: Set(tb.to_string()),
        key: Set(key.to_string()),
        data: Set(data),
    })
    .on_conflict(
        OnConflict::columns([record::Column::Tb, record::Column::Key])
            .update_column(record::Column::Data)
            .to_owned(),
    )
    .exec_without_returning(c)
    .await
    .with_context(|| format!("store {}", node(tb, key)))?;
    Ok(())
}

async fn get<C: ConnectionTrait>(c: &C, tb: &str, key: &str) -> Result<Option<serde_json::Value>> {
    let found = record::Entity::find_by_id((tb.to_string(), key.to_string()))
        .one(c)
        .await
        .with_context(|| format!("get {}", node(tb, key)))?;
    found
        .map(|r| serde_json::from_str(&r.data).context("decode stored record"))
        .transpose()
}

/// Returns whether the record existed. Its edges go too (trigger).
async fn del<C: ConnectionTrait>(c: &C, tb: &str, key: &str) -> Result<bool> {
    let res = record::Entity::delete_by_id((tb.to_string(), key.to_string()))
        .exec(c)
        .await
        .with_context(|| format!("delete {}", node(tb, key)))?;
    Ok(res.rows_affected > 0)
}

/// No-op if the edge already exists.
async fn relate<C: ConnectionTrait>(c: &C, rel: &str, src: &str, dst: &str) -> Result<()> {
    exec(
        c,
        "INSERT OR IGNORE INTO edge (rel, src, dst) VALUES (?, ?, ?)",
        vec![rel.into(), src.into(), dst.into()],
    )
    .await
    .with_context(|| format!("relate {src} -{rel}-> {dst}"))?;
    Ok(())
}

async fn clear_file_findings<C: ConnectionTrait>(c: &C, file_hash: &str) -> Result<()> {
    exec(
        c,
        "DELETE FROM record WHERE tb = 'finding' AND key IN \
         (SELECT substr(src, 9) FROM edge WHERE rel = 'in_file' AND dst = ?)",
        vec![node("file", file_hash).into()],
    )
    .await
    .context("clear findings")?;
    Ok(())
}

async fn insert_finding<C: ConnectionTrait>(c: &C, data: String, file_hash: &str) -> Result<()> {
    let key = random_key()?;
    put(c, "finding", &key, data).await?;
    relate(
        c,
        "in_file",
        &node("finding", &key),
        &node("file", file_hash),
    )
    .await
}

/// Store a node under the file's hash (its AST or indicators) and point the
/// file's single `rel` edge at it.
async fn attach<C: ConnectionTrait>(
    c: &C,
    rel: &str,
    tb: &str,
    file_hash: &str,
    data: String,
) -> Result<()> {
    put(c, tb, file_hash, data).await?;
    let file = node("file", file_hash);
    exec(
        c,
        "DELETE FROM edge WHERE rel = ? AND src = ?",
        vec![rel.into(), file.clone().into()],
    )
    .await?;
    relate(c, rel, &file, &node(tb, file_hash)).await
}

/// Everything one scanned file contributes to the store, for
/// [`Store::write_file`].
pub struct FileWrite<'a> {
    /// The file record (its `hash` is the record id).
    pub meta: &'a FileMeta,
    /// Findings in it; replaces any stored before.
    pub matches: &'a [Match],
    /// Its parsed AST's language and symbols, when there are symbols. None
    /// removes any stored before.
    pub ast: Option<(&'a str, serde_json::Value)>,
    /// Its extracted indicators, when there are any. None removes any stored
    /// before.
    pub indicators: Option<serde_json::Value>,
    /// The packages it lists, when it's a lockfile or package database. None
    /// removes any stored before.
    pub packages: Option<serde_json::Value>,
    /// The record id of the archive it was expanded from.
    pub contained_in: Option<&'a str>,
    /// Whether snippets were redacted. Saved on each finding so MCP can hide
    /// snippets from a `--show-secrets` scan.
    pub redacted: bool,
    /// Fingerprint of the ruleset used, so a scan with different rules rereads
    /// the file. Empty if unknown.
    pub ruleset: &'a str,
}

impl<'a> FileWrite<'a> {
    /// A write of `meta` with nothing attached: no findings, AST, indicators
    /// or packages, not inside an archive, redacted, and no ruleset. Set the
    /// fields that differ.
    pub fn new(meta: &'a FileMeta) -> Self {
        Self {
            meta,
            matches: &[],
            ast: None,
            indicators: None,
            packages: None,
            contained_in: None,
            redacted: true,
            ruleset: "",
        }
    }
}

/// One finding as stored: its record id, whether its snippet was redacted,
/// and the match itself.
#[derive(Debug, Clone, Deserialize)]
pub struct StoredFinding {
    /// The record id (`finding:…`), as `get_record` and `neighbors` accept.
    #[serde(rename = "fid")]
    pub id: String,
    /// Whether the snippet was redacted. Missing (older rows, findings added
    /// outside a scan) means false.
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

/// A finding filter turned into a `WHERE` clause on `r` plus its bind value.
/// Shared by `search_findings`, `search_stored` and `findings_with_ids` so
/// they accept the same syntax.
struct FilterPlan {
    cond: String,
    bind: Option<String>,
}

impl FilterPlan {
    /// Fields allowed in `field=value`. The name ends up in the SQL text, so
    /// it has to be whitelisted.
    const FIELDS: &'static [&'static str] = &["rule", "cwe", "severity", "path"];

    /// Empty matches everything, `key=value` compares a whitelisted field (or
    /// `run`), anything else is a substring of the rule name. Keys and values
    /// are trimmed, so `rule = aws` works too.
    fn parse(filter: &str) -> Result<Self> {
        let filter = filter.trim();
        Ok(match filter.split_once('=') {
            // Findings belong to file content, not to a run, so "run=X" means
            // findings on files that run included.
            Some((k, v)) if k.trim() == "run" => Self {
                cond: "EXISTS (SELECT 1 FROM edge f \
                       JOIN edge i ON i.rel = 'includes' AND i.dst = f.dst \
                       JOIN record s ON s.tb = 'scan' AND s.key = substr(i.src, 6) \
                       WHERE f.rel = 'in_file' AND f.src = 'finding:' || r.key \
                       AND json_extract(s.data, '$.name') = ?)"
                    .to_string(),
                bind: Some(v.trim().to_string()),
            },
            Some((k, v)) => {
                let k = k.trim();
                if !Self::FIELDS.contains(&k) {
                    bail!("unknown search field {k:?} (use rule/cwe/severity/path/run)");
                }
                Self {
                    cond: format!("json_extract(r.data, '$.{k}') = ?"),
                    bind: Some(v.trim().to_string()),
                }
            }
            None if filter.is_empty() => Self {
                cond: "1".to_string(),
                bind: None,
            },
            None => Self {
                cond: "instr(json_extract(r.data, '$.rule'), ?) > 0".to_string(),
                bind: Some(filter.to_string()),
            },
        })
    }

    /// `(id, data)` of matching findings, in insertion order.
    async fn run(self, db: &DatabaseConnection) -> Result<Vec<(String, serde_json::Value)>> {
        let sql = format!(
            "SELECT r.key, r.data FROM record r WHERE r.tb = 'finding' AND {} ORDER BY r.rowid",
            self.cond
        );
        let values = self.bind.into_iter().map(Value::from).collect();
        rows(db, &sql, values)
            .await?
            .iter()
            .map(|row| Ok((node("finding", &text(row, 0)?), json(row, 1)?)))
            .collect()
    }
}

/// Add the record id to `data` under `field`.
fn with_id(mut data: serde_json::Value, field: &str, id: String) -> serde_json::Value {
    if let Some(obj) = data.as_object_mut() {
        obj.insert(field.to_string(), serde_json::Value::String(id));
    }
    data
}

/// Highest severity first, unrated last. Stable.
fn worst_first<T>(rows: &mut [T], m: impl Fn(&T) -> &Match) {
    rows.sort_by_key(|r| std::cmp::Reverse(m(r).severity.map(|s| s.weight() + 1).unwrap_or(0)));
}

/// Handle to an open database. Clones share the connection.
#[derive(Clone)]
pub struct Store {
    db: DatabaseConnection,
}

/// `[database]` config: `endpoint` is `sqlite://<dir>` or `mem://`.
#[derive(Debug, Clone)]
pub struct DbConfig {
    /// Where the data lives.
    pub endpoint: String,
}

impl Store {
    /// Open or create `<path>/<database>.db`.
    pub async fn open(path: &Path, database: &str) -> Result<Self> {
        let cfg = DbConfig {
            endpoint: sqlite_endpoint(path),
        };
        Self::connect(&cfg, database).await
    }

    /// Every `mem://` connect gets a fresh empty database. `sqlite://` stores
    /// are opened once per process and reused.
    pub async fn connect(cfg: &DbConfig, database: &str) -> Result<Self> {
        let endpoint = cfg.endpoint.trim();
        let dir = if endpoint == "mem://" {
            None
        } else if let Some(dir) = endpoint.strip_prefix("sqlite://") {
            Some(absolute(Path::new(dir)))
        } else {
            bail!(
                "unsupported [database] endpoint {endpoint:?}: exfil stores its data in \
                 SQLite, so use `sqlite://<directory>` or `mem://` (or leave it unset for \
                 the default location). Remote SurrealDB servers are no longer supported"
            );
        };
        let Some(dir) = dir else {
            let database = database.to_string();
            return STORE_RUNTIME
                .spawn(async move { Self::connect_new(None, &database).await })
                .await
                .context("store runtime")?;
        };
        // The MCP server reopens the store on every call, so keep the pool.
        // The lock stops two first opens racing.
        let key = (dir.display().to_string(), database.to_string());
        let _opening = OPENING.lock().await;
        if let Some(store) = open_stores().get(&key) {
            return Ok(store.clone());
        }
        let database_owned = database.to_string();
        let store = STORE_RUNTIME
            .spawn(async move { Self::connect_new(Some(dir), &database_owned).await })
            .await
            .context("store runtime")??;
        open_stores().insert(key, store.clone());
        Ok(store)
    }

    /// Close our connection to the store in `path` so it can be deleted.
    pub async fn release(path: &Path) {
        let dir = absolute(path).display().to_string();
        let mut closing = Vec::new();
        open_stores().retain(|(d, _), store| {
            if *d == dir {
                closing.push(store.clone());
                false
            } else {
                true
            }
        });
        // Wait for the close: Windows won't delete open files.
        for store in closing {
            let _ = store.db.close_by_ref().await;
        }
    }

    async fn connect_new(dir: Option<PathBuf>, database: &str) -> Result<Self> {
        let mut opt = ConnectOptions::new("sqlite::memory:");
        // A single connection that never times out: SQLite only has one
        // writer anyway, and a mem:// database dies with its connection.
        opt.max_connections(1)
            .min_connections(1)
            .idle_timeout(None::<Duration>)
            .max_lifetime(None::<Duration>)
            .acquire_timeout(Duration::from_secs(300))
            .sqlx_logging(false);
        let file = match &dir {
            Some(dir) => {
                std::fs::create_dir_all(dir)
                    .with_context(|| format!("create store directory {}", dir.display()))?;
                Some(dir.join(format!("{database}.db")))
            }
            None => None,
        };
        let file_for_opts = file.clone();
        opt.map_sqlx_sqlite_opts(move |o| {
            use sea_orm::sqlx::sqlite::{SqliteJournalMode, SqliteSynchronous};
            // Wait for other processes holding the lock instead of failing.
            let o = o
                .busy_timeout(Duration::from_secs(60))
                .synchronous(SqliteSynchronous::Normal);
            match &file_for_opts {
                Some(f) => o
                    .filename(f)
                    .in_memory(false)
                    .create_if_missing(true)
                    .journal_mode(SqliteJournalMode::Wal),
                None => o,
            }
        });
        let where_ = file
            .as_ref()
            .map(|f| f.display().to_string())
            .unwrap_or_else(|| "mem://".to_string());
        let db = Database::connect(opt)
            .await
            .with_context(|| format!("open database {where_}"))?;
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

    /// Create tables, indexes and trigger if missing.
    pub async fn apply_schema(&self) -> Result<()> {
        let schema = Schema::new(DbBackend::Sqlite);
        let mut record = schema.create_table_from_entity(record::Entity);
        let mut edge = schema.create_table_from_entity(edge::Entity);
        self.db
            .execute(record.if_not_exists())
            .await
            .context("create record table")?;
        self.db
            .execute(edge.if_not_exists())
            .await
            .context("create edge table")?;
        self.db
            .execute_unprepared(SCHEMA_EXTRA)
            .await
            .context("apply schema")?;
        Ok(())
    }

    /// The SeaORM connection.
    pub fn db(&self) -> &DatabaseConnection {
        &self.db
    }

    /// Write a consistent copy of the database to `dest`, which must not
    /// exist. A file copy could catch a write half done or miss the WAL.
    pub async fn copy_to(&self, dest: &Path) -> Result<()> {
        exec(
            &self.db,
            "VACUUM INTO ?",
            vec![Value::from(dest.to_string_lossy().into_owned())],
        )
        .await
        .with_context(|| format!("copy the database to {}", dest.display()))?;
        Ok(())
    }

    /// First column of the first row as an integer. For tests.
    #[doc(hidden)]
    pub async fn sql_count(&self, sql: &str, args: &[&str]) -> Result<i64> {
        let values = args.iter().map(|a| Value::from(a.to_string())).collect();
        match rows(&self.db, sql, values).await?.first() {
            Some(row) => int(row, 0),
            None => Ok(0),
        }
    }

    /// First column of every row as text. For tests.
    #[doc(hidden)]
    pub async fn sql_strings(&self, sql: &str, args: &[&str]) -> Result<Vec<String>> {
        let values = args.iter().map(|a| Value::from(a.to_string())).collect();
        rows(&self.db, sql, values)
            .await?
            .iter()
            .map(|row| text(row, 0))
            .collect()
    }

    /// Upsert one file's metadata, keyed by its `hash` (its record id).
    pub async fn upsert_file(&self, meta: &FileMeta) -> Result<()> {
        put(&self.db, "file", &meta.hash, to_json(meta)?)
            .await
            .with_context(|| format!("upsert file {}", meta.path))
    }

    /// Keys of files stored for `abs` on `host` other than `keep`, i.e. older
    /// content of that path (all of it if `keep` is empty).
    pub async fn files_at(&self, abs: &str, host: &str, keep: &str) -> Result<Vec<String>> {
        rows(
            &self.db,
            "SELECT key FROM record WHERE tb = 'file' \
             AND json_extract(data, '$.abs') = ? AND json_extract(data, '$.host') = ? \
             AND key != ?",
            vec![abs.into(), host.into(), keep.into()],
        )
        .await
        .context("look up a path's file records")?
        .iter()
        .map(|row| text(row, 0))
        .collect()
    }

    /// Absolute paths of files on `host` that came from disk, not from inside
    /// an archive.
    pub async fn top_level_paths(&self, host: &str) -> Result<Vec<String>> {
        let mut paths: Vec<String> = rows(
            &self.db,
            "SELECT DISTINCT json_extract(r.data, '$.abs') FROM record r \
             WHERE r.tb = 'file' AND json_extract(r.data, '$.host') = ? \
             AND json_extract(r.data, '$.abs') IS NOT NULL \
             AND NOT EXISTS (SELECT 1 FROM edge e \
                             WHERE e.rel = 'contained_in' AND e.src = 'file:' || r.key)",
            vec![host.into()],
        )
        .await
        .context("list top-level files")?
        .iter()
        .map(|row| text(row, 0))
        .collect::<Result<_>>()?;
        paths.sort_unstable();
        paths.dedup();
        Ok(paths)
    }

    /// Delete these files, anything extracted from them, and their findings.
    pub async fn drop_files(&self, keys: &[String]) -> Result<()> {
        if keys.is_empty() {
            return Ok(());
        }
        let ids: Vec<String> = keys.iter().map(|k| node("file", k)).collect();
        let tx = self.db.begin().await.context("begin")?;
        // Plus everything extracted from them, recursively, unless another
        // container still holds it: an identical archive elsewhere yields
        // entries with the same ids.
        let mut all: HashSet<String> = ids.iter().cloned().collect();
        loop {
            let set = json_list(&all.iter().cloned().collect::<Vec<_>>())?;
            let more: Vec<String> = rows(
                &tx,
                "SELECT DISTINCT e.src FROM edge e \
                 WHERE e.rel = 'contained_in' AND e.dst IN (SELECT value FROM json_each(?)) \
                 AND NOT EXISTS (SELECT 1 FROM edge o WHERE o.rel = 'contained_in' \
                   AND o.src = e.src AND o.dst NOT IN (SELECT value FROM json_each(?)) \
                   AND EXISTS (SELECT 1 FROM record r WHERE r.tb = 'file' \
                     AND r.key = substr(o.dst, 6)))",
                vec![set.clone(), set],
            )
            .await
            .context("find expanded files")?
            .iter()
            .map(|row| text(row, 0))
            .collect::<Result<_>>()?;
            let before = all.len();
            all.extend(more);
            if all.len() == before {
                break;
            }
        }
        let all = json_list(&all.into_iter().collect::<Vec<_>>())?;
        // A kept entry must not point at a container that's gone.
        exec(
            &tx,
            "DELETE FROM edge WHERE rel = 'contained_in' \
             AND dst IN (SELECT value FROM json_each(?))",
            vec![all.clone()],
        )
        .await
        .context("drop container edges")?;
        exec(
            &tx,
            "DELETE FROM record WHERE tb = 'finding' AND key IN \
             (SELECT substr(src, 9) FROM edge WHERE rel = 'in_file' \
              AND dst IN (SELECT value FROM json_each(?)))",
            vec![all.clone()],
        )
        .await
        .context("drop findings")?;
        exec(
            &tx,
            "DELETE FROM record WHERE tb = 'file' AND key IN \
             (SELECT substr(value, 6) FROM json_each(?))",
            vec![all],
        )
        .await
        .context("drop file records")?;
        tx.commit().await.context("commit")?;
        Ok(())
    }

    /// Path -> (size, mtime, hash) for every stored file. Lets the engine skip
    /// files whose size and mtime haven't changed.
    pub async fn file_index(&self) -> Result<HashMap<String, FileStat>> {
        rows(
            &self.db,
            "SELECT data FROM record WHERE tb = 'file'",
            vec![],
        )
        .await
        .context("load file index")?
        .iter()
        .map(|row| {
            let f: FileStat = decode(row, 0)?;
            Ok((f.abs.clone(), f))
        })
        .collect()
    }

    /// `(path, abs, host)` for every stored file: where each path a finding
    /// carries really was.
    pub async fn file_places(&self) -> Result<Vec<(String, String, String)>> {
        rows(
            &self.db,
            "SELECT DISTINCT json_extract(data, '$.path'), json_extract(data, '$.abs'), \
             json_extract(data, '$.host') FROM record WHERE tb = 'file'",
            vec![],
        )
        .await
        .context("load file places")?
        .iter()
        .map(|row| Ok((text(row, 0)?, text(row, 1)?, text(row, 2)?)))
        .collect()
    }

    /// Container hash -> hashes of the files extracted from it.
    ///
    /// When an archive is unchanged the engine skips it, but the new scan
    /// still has to include its contents or [`gc`](Self::gc) would delete
    /// them. This is how it finds them.
    pub async fn containment_index(&self) -> Result<HashMap<String, Vec<String>>> {
        let mut map: HashMap<String, Vec<String>> = HashMap::new();
        for row in rows(
            &self.db,
            "SELECT substr(src, 6), substr(dst, 6) FROM edge \
             WHERE rel = 'contained_in' ORDER BY rowid",
            vec![],
        )
        .await
        .context("load containment index")?
        {
            map.entry(text(&row, 1)?).or_default().push(text(&row, 0)?);
        }
        Ok(map)
    }

    /// Delete a file's findings so a rescan doesn't duplicate them.
    pub async fn clear_findings(&self, file_hash: &str) -> Result<()> {
        clear_file_findings(&self.db, file_hash).await
    }

    /// Record that `inner` was extracted from `container`.
    pub async fn relate_contained_in(&self, inner_hash: &str, container_hash: &str) -> Result<()> {
        relate(
            &self.db,
            "contained_in",
            &node("file", inner_hash),
            &node("file", container_hash),
        )
        .await
    }

    /// Store a file's AST, keyed by the file's hash.
    pub async fn upsert_ast(
        &self,
        file_hash: &str,
        lang: &str,
        symbols: &serde_json::Value,
    ) -> Result<()> {
        let data = to_json(&serde_json::json!({ "lang": lang, "symbols": symbols }))?;
        let tx = self.db.begin().await.context("begin")?;
        attach(&tx, "has_ast", "ast", file_hash, data)
            .await
            .context("upsert ast")?;
        tx.commit().await.context("commit")?;
        Ok(())
    }

    /// Store a file's indicators, keyed by the file's hash.
    pub async fn upsert_indicators(
        &self,
        file_hash: &str,
        indicators: &serde_json::Value,
    ) -> Result<()> {
        let tx = self.db.begin().await.context("begin")?;
        attach(
            &tx,
            "has_indicators",
            "indicators",
            file_hash,
            to_json(indicators)?,
        )
        .await
        .context("upsert indicators")?;
        tx.commit().await.context("commit")?;
        Ok(())
    }

    /// What every lockfile and package database scans recorded lists.
    async fn inventories(&self) -> Result<Vec<Inventory>> {
        self.sql_strings("SELECT data FROM record WHERE tb = 'packages'", &[])
            .await?
            .iter()
            .map(|data| {
                // Stores written before requirements were kept hold a list.
                serde_json::from_str::<Inventory>(data)
                    .or_else(|_| {
                        serde_json::from_str::<Vec<PackageRef>>(data).map(|packages| Inventory {
                            packages,
                            unresolved: Vec::new(),
                        })
                    })
                    .context("decode packages")
            })
            .collect()
    }

    /// Every package scans recorded, one per purl, sorted by it.
    pub async fn packages(&self) -> Result<Vec<PackageRef>> {
        let mut by_purl = std::collections::BTreeMap::new();
        for inv in self.inventories().await? {
            for p in inv.packages {
                by_purl.entry(p.purl.clone()).or_insert(p);
            }
        }
        Ok(by_purl.into_values().collect())
    }

    /// Every requirement scans recorded without a pinned version, once each.
    pub async fn requirements(&self) -> Result<Vec<Requirement>> {
        let mut all = std::collections::BTreeSet::new();
        for inv in self.inventories().await? {
            all.extend(inv.unresolved);
        }
        Ok(all.into_iter().collect())
    }

    /// Add one finding to a file.
    pub async fn add_finding(&self, m: &Match, file_hash: &str) -> Result<()> {
        let tx = self.db.begin().await.context("begin")?;
        insert_finding(&tx, to_json(m)?, file_hash)
            .await
            .context("create finding")?;
        tx.commit().await.context("commit")?;
        Ok(())
    }

    /// Write one file's record, findings, AST and indicators, replacing what
    /// an earlier scan stored for the same content.
    pub async fn write_file(&self, w: &FileWrite<'_>) -> Result<()> {
        self.write_files(std::slice::from_ref(w)).await
    }

    /// [`write_file`](Self::write_file) for many files in one transaction.
    /// SQLite pays for a sync on every commit, so batching is much faster
    /// than one transaction each. If any file fails, none are written.
    pub async fn write_files(&self, batch: &[FileWrite<'_>]) -> Result<()> {
        if batch.is_empty() {
            return Ok(());
        }
        let tx = self.db.begin().await.context("begin")?;
        for w in batch {
            let hash = w.meta.hash.as_str();
            let mut meta = serde_json::to_value(w.meta).context("encode file")?;
            if let Some(obj) = meta.as_object_mut() {
                obj.insert("ruleset".into(), w.ruleset.into());
            }
            let result: Result<()> = async {
                put(&tx, "file", hash, meta.to_string()).await?;
                clear_file_findings(&tx, hash).await?;
                for m in w.matches {
                    let row = FindingRow {
                        m,
                        redacted: w.redacted,
                    };
                    insert_finding(&tx, to_json(&row)?, hash).await?;
                }
                // None drops what an earlier scan of this file stored; the delete
                // trigger takes the edge with it.
                match &w.ast {
                    Some((lang, symbols)) => {
                        let data =
                            to_json(&serde_json::json!({ "lang": lang, "symbols": symbols }))?;
                        attach(&tx, "has_ast", "ast", hash, data).await?;
                    }
                    None => {
                        del(&tx, "ast", hash).await?;
                    }
                }
                match &w.indicators {
                    Some(ind) => {
                        attach(&tx, "has_indicators", "indicators", hash, to_json(ind)?).await?;
                    }
                    None => {
                        del(&tx, "indicators", hash).await?;
                    }
                }
                match &w.packages {
                    Some(pkgs) => {
                        attach(&tx, "has_packages", "packages", hash, to_json(pkgs)?).await?;
                    }
                    None => {
                        del(&tx, "packages", hash).await?;
                    }
                }
                if let Some(container) = w.contained_in {
                    relate(
                        &tx,
                        "contained_in",
                        &node("file", hash),
                        &node("file", container),
                    )
                    .await?;
                }
                Ok(())
            }
            .await;
            result.with_context(|| format!("store {}", w.meta.path))?;
        }
        tx.commit()
            .await
            .with_context(|| format!("commit {} file(s)", batch.len()))?;
        Ok(())
    }

    /// Add findings to a file in one transaction.
    pub async fn add_findings(&self, ms: &[Match], file_hash: &str) -> Result<()> {
        if ms.is_empty() {
            return Ok(());
        }
        let tx = self.db.begin().await.context("begin")?;
        for m in ms {
            insert_finding(&tx, to_json(m)?, file_hash)
                .await
                .context("create findings")?;
        }
        tx.commit().await.context("commit")?;
        Ok(())
    }

    /// Save a scan and link it to the files it covered.
    pub async fn commit_scan(&self, scan: &ScanRecord, file_hashes: &[String]) -> Result<()> {
        let key = random_key()?;
        let tx = self.db.begin().await.context("begin")?;
        put(&tx, "scan", &key, to_json(scan)?)
            .await
            .context("create scan record")?;
        exec(
            &tx,
            "INSERT OR IGNORE INTO edge (rel, src, dst) \
             SELECT 'includes', ?, 'file:' || value FROM json_each(?)",
            vec![node("scan", &key).into(), json_list(file_hashes)?],
        )
        .await
        .context("relate scan to its files")?;
        tx.commit().await.context("commit")?;
        Ok(())
    }

    /// Stored findings, worst first. `filter`: empty, `field=value` (`rule`,
    /// `cwe`, `severity`, `path`, `run`), or text to look for in the rule name.
    pub async fn search_findings(&self, filter: &str) -> Result<Vec<Match>> {
        let found = FilterPlan::parse(filter)?
            .run(&self.db)
            .await
            .context("search findings")?;
        let mut rows: Vec<Match> = found
            .into_iter()
            .map(|(_, data)| serde_json::from_value(data).context("decode finding"))
            .collect::<Result<_>>()?;
        worst_first(&mut rows, |m| m);
        Ok(rows)
    }

    /// Like [`search_findings`](Self::search_findings), with ids and the
    /// redaction flag.
    pub async fn search_stored(&self, filter: &str) -> Result<Vec<StoredFinding>> {
        let found = FilterPlan::parse(filter)?
            .run(&self.db)
            .await
            .context("search findings")?;
        let mut rows: Vec<StoredFinding> = found
            .into_iter()
            .map(|(id, data)| {
                serde_json::from_value(with_id(data, "fid", id)).context("decode finding")
            })
            .collect::<Result<_>>()?;
        worst_first(&mut rows, |r| &r.m);
        Ok(rows)
    }

    /// Dump every node and edge as JSON, grouped by kind. Ids come from content
    /// hashes, so dumps from two machines can be diffed.
    pub async fn export_snapshot(&self) -> Result<serde_json::Value> {
        let mut tables = serde_json::Map::new();
        for table in RECORD_TABLES {
            let rows_out: Vec<serde_json::Value> = rows(
                &self.db,
                "SELECT key, data FROM record WHERE tb = ? ORDER BY key",
                vec![(*table).into()],
            )
            .await
            .with_context(|| format!("export {table}"))?
            .iter()
            .map(|row| Ok(with_id(json(row, 1)?, "rid", node(table, &text(row, 0)?))))
            .collect::<Result<_>>()?;
            tables.insert((*table).to_string(), serde_json::Value::Array(rows_out));
        }
        for table in EDGE_TABLES {
            let rows_out: Vec<serde_json::Value> = rows(
                &self.db,
                "SELECT rowid, src, dst FROM edge WHERE rel = ? ORDER BY src, dst",
                vec![(*table).into()],
            )
            .await
            .with_context(|| format!("export edge {table}"))?
            .iter()
            .map(|row| {
                Ok(serde_json::json!({
                    "rid": node(table, &int(row, 0)?.to_string()),
                    "from": text(row, 1)?,
                    "to": text(row, 2)?,
                }))
            })
            .collect::<Result<_>>()?;
            tables.insert((*table).to_string(), serde_json::Value::Array(rows_out));
        }
        Ok(serde_json::json!({
            "version": 1,
            "namespace": "exfil",
            "tables": tables,
        }))
    }

    /// Keep the latest scan and delete everything it doesn't reach: older
    /// scans, files only they referenced, and those files' findings, ASTs and
    /// edges. Does nothing without a scan.
    pub async fn gc(&self) -> Result<GcStats> {
        let latest = rows(
            &self.db,
            "SELECT key FROM record WHERE tb = 'scan' \
             ORDER BY json_extract(data, '$.started_at') DESC LIMIT 1",
            vec![],
        )
        .await
        .context("find latest scan")?;
        let Some(latest) = latest.first() else {
            return Ok(GcStats::default());
        };
        let latest = text(latest, 0)?;

        let before = self.gc_counts().await?;
        const LIVE: &str = "(SELECT dst FROM edge WHERE rel = 'includes')";
        let tx = self.db.begin().await.context("begin")?;
        // Their `includes` edges go with them (trigger).
        exec(
            &tx,
            "DELETE FROM record WHERE tb = 'scan' AND key != ?",
            vec![latest.into()],
        )
        .await?;
        let attached_rels = ATTACHED
            .iter()
            .map(|(rel, _)| format!("'{rel}'"))
            .collect::<Vec<_>>()
            .join(", ");
        let mut sweep = vec![
            format!("DELETE FROM edge WHERE rel = 'in_file' AND dst NOT IN {LIVE}"),
            format!("DELETE FROM edge WHERE rel IN ({attached_rels}) AND src NOT IN {LIVE}"),
            format!(
                "DELETE FROM edge WHERE rel = 'contained_in' \
                 AND (src NOT IN {LIVE} OR dst NOT IN {LIVE})"
            ),
            "DELETE FROM record WHERE tb = 'finding' AND NOT EXISTS \
             (SELECT 1 FROM edge WHERE rel = 'in_file' AND src = 'finding:' || record.key)"
                .to_string(),
            "DELETE FROM record WHERE tb = 'event' AND NOT EXISTS \
             (SELECT 1 FROM edge WHERE rel = 'has_event' AND dst = 'event:' || record.key)"
                .to_string(),
        ];
        for (rel, tb) in ATTACHED {
            sweep.push(format!(
                "DELETE FROM record WHERE tb = '{tb}' AND NOT EXISTS \
                 (SELECT 1 FROM edge WHERE rel = '{rel}' AND dst = '{tb}:' || record.key)"
            ));
        }
        sweep.push(format!(
            "DELETE FROM record WHERE tb = 'file' AND 'file:' || key NOT IN {LIVE}"
        ));
        for sql in sweep {
            exec(&tx, &sql, vec![]).await.context("gc sweep")?;
        }
        tx.commit().await.context("commit gc")?;

        let after = self.gc_counts().await?;
        Ok(GcStats {
            scans: before.0 - after.0,
            files: before.1 - after.1,
            findings: before.2 - after.2,
        })
    }

    async fn count(&self, tb: &str) -> Result<u64> {
        let found = rows(
            &self.db,
            "SELECT count(*) FROM record WHERE tb = ?",
            vec![tb.into()],
        )
        .await?;
        Ok(found.first().map(|r| int(r, 0)).transpose()?.unwrap_or(0) as u64)
    }

    /// `(scans, files, findings)`.
    async fn gc_counts(&self) -> Result<(u64, u64, u64)> {
        Ok((
            self.count("scan").await?,
            self.count("file").await?,
            self.count("finding").await?,
        ))
    }

    /// `(files, scans)`.
    pub async fn counts(&self) -> Result<(u64, u64)> {
        Ok((self.count("file").await?, self.count("scan").await?))
    }

    /// All runs, newest first (`exfil run list`).
    pub async fn list_runs(&self) -> Result<Vec<ScanRecord>> {
        rows(
            &self.db,
            "SELECT data FROM record WHERE tb = 'scan' \
             ORDER BY json_extract(data, '$.started_at') DESC",
            vec![],
        )
        .await
        .context("list runs")?
        .iter()
        .map(|row| decode(row, 0))
        .collect()
    }

    /// A run by name. If the name was used more than once, the newest.
    pub async fn get_run(&self, name: &str) -> Result<Option<ScanRecord>> {
        rows(
            &self.db,
            "SELECT data FROM record WHERE tb = 'scan' AND json_extract(data, '$.name') = ? \
             ORDER BY json_extract(data, '$.started_at') DESC LIMIT 1",
            vec![name.into()],
        )
        .await
        .context("get run")?
        .first()
        .map(|row| decode(row, 0))
        .transpose()
    }

    /// Delete the runs with this name and return how many there were. Their
    /// files and findings may belong to other runs too, so those are left for
    /// [`Store::gc`].
    pub async fn remove_run(&self, name: &str) -> Result<u64> {
        exec(
            &self.db,
            "DELETE FROM record WHERE tb = 'scan' AND json_extract(data, '$.name') = ?",
            vec![name.into()],
        )
        .await
        .context("remove run")
    }

    /// Store a dataset and its rules, replacing its old rule set. Rules are
    /// keyed by content, so one shared by two datasets is stored once. Returns
    /// the rule count.
    pub async fn upsert_dataset(&self, dataset: &Dataset) -> Result<usize> {
        let name = dataset.name.as_str();
        let count = dataset.rules.len();
        let ds = node("dataset", name);
        let tx = self.db.begin().await.context("begin")?;
        put(
            &tx,
            "dataset",
            name,
            to_json(&serde_json::json!({ "name": name, "rules": count }))?,
        )
        .await
        .with_context(|| format!("upsert dataset {name}"))?;
        exec(
            &tx,
            "DELETE FROM edge WHERE rel = 'from_dataset' AND dst = ?",
            vec![ds.clone().into()],
        )
        .await?;
        for rule in &dataset.rules {
            let id = rule_id(rule);
            put(&tx, "rule", &id, to_json(rule)?)
                .await
                .with_context(|| format!("store rule {}", rule.name))?;
            relate(&tx, "from_dataset", &node("rule", &id), &ds).await?;
        }
        tx.commit().await.context("commit dataset")?;
        Ok(count)
    }

    /// `(id, finding)` pairs for `filter`, for the normalize/enrich passes.
    pub async fn findings_with_ids(&self, filter: &str) -> Result<Vec<(String, Match)>> {
        FilterPlan::parse(filter)?
            .run(&self.db)
            .await
            .context("findings with ids")?
            .into_iter()
            .map(|(id, data)| Ok((id, serde_json::from_value(data).context("decode finding")?)))
            .collect()
    }

    /// Set a finding's CIM event, replacing any previous one.
    pub async fn upsert_event(&self, finding_id: &str, event: &serde_json::Value) -> Result<()> {
        if !finding_id.contains(':') {
            bail!("record id {finding_id:?} is not table:key");
        }
        let key = random_key()?;
        let tx = self.db.begin().await.context("begin")?;
        exec(
            &tx,
            "DELETE FROM record WHERE tb = 'event' AND key IN \
             (SELECT substr(dst, 7) FROM edge WHERE rel = 'has_event' AND src = ?)",
            vec![finding_id.into()],
        )
        .await
        .context("replace event")?;
        put(&tx, "event", &key, to_json(event)?).await?;
        relate(&tx, "has_event", finding_id, &node("event", &key)).await?;
        tx.commit().await.context("commit event")?;
        Ok(())
    }

    /// Event counts per CIM category, largest first.
    pub async fn event_summary(&self) -> Result<Vec<(String, u64)>> {
        let mut out: Vec<(String, u64)> = rows(
            &self.db,
            "SELECT json_extract(data, '$.category'), count(*) FROM record \
             WHERE tb = 'event' GROUP BY 1",
            vec![],
        )
        .await
        .context("event summary")?
        .iter()
        .map(|row| Ok((text(row, 0)?, int(row, 1)? as u64)))
        .collect::<Result<_>>()?;
        out.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        Ok(out)
    }

    /// `(file hash, domains)` for every file with domains, for the DNS check.
    pub async fn indicator_domains(&self) -> Result<Vec<(String, Vec<String>)>> {
        #[derive(Deserialize)]
        struct Row {
            #[serde(default)]
            domains: Vec<String>,
        }
        let mut out = Vec::new();
        for row in rows(
            &self.db,
            "SELECT key, data FROM record WHERE tb = 'indicators' ORDER BY key",
            vec![],
        )
        .await
        .context("list indicator domains")?
        {
            let r: Row = decode(&row, 1)?;
            if !r.domains.is_empty() {
                out.push((text(&row, 0)?, r.domains));
            }
        }
        Ok(out)
    }

    /// Up to `limit` records of `kind` as `(id, label)`, for browsing.
    pub async fn list_records(&self, kind: &str, limit: usize) -> Result<Vec<(String, String)>> {
        if !RECORD_TABLES.contains(&kind) {
            bail!("unknown record table {kind:?}");
        }
        rows(
            &self.db,
            "SELECT key, data FROM record WHERE tb = ? ORDER BY key LIMIT ?",
            vec![kind.into(), (limit.min(i64::MAX as usize) as i64).into()],
        )
        .await
        .with_context(|| format!("list {kind}"))?
        .iter()
        .map(|row| {
            let id = node(kind, &text(row, 0)?);
            let label = node_label(kind, &json(row, 1)?).unwrap_or_else(|| id.clone());
            Ok((id, label))
        })
        .collect()
    }

    /// `(name, rule count)` per dataset, by name.
    pub async fn list_datasets(&self) -> Result<Vec<(String, u64)>> {
        #[derive(Deserialize)]
        struct Row {
            name: String,
            #[serde(default)]
            rules: u64,
        }
        rows(
            &self.db,
            "SELECT data FROM record WHERE tb = 'dataset' ORDER BY json_extract(data, '$.name')",
            vec![],
        )
        .await
        .context("list datasets")?
        .iter()
        .map(|row| {
            let r: Row = decode(row, 0)?;
            Ok((r.name, r.rules))
        })
        .collect()
    }

    /// A dataset with its rules.
    pub async fn get_dataset(&self, name: &str) -> Result<Option<Dataset>> {
        if get(&self.db, "dataset", name).await?.is_none() {
            return Ok(None);
        }
        let rules = self.rules_of(name).await?;
        Ok(Some(Dataset {
            name: name.to_string(),
            rules,
        }))
    }

    async fn rules_of(&self, name: &str) -> Result<Vec<Rule>> {
        rows(
            &self.db,
            "SELECT r.data FROM edge e JOIN record r ON r.tb = 'rule' AND r.key = substr(e.src, 6) \
             WHERE e.rel = 'from_dataset' AND e.dst = ? ORDER BY r.rowid",
            vec![node("dataset", name).into()],
        )
        .await
        .context("rules of dataset")?
        .iter()
        .map(|row| decode(row, 0))
        .collect()
    }

    /// Every rule that belongs to some dataset, i.e. what a scan uses.
    pub async fn all_rules(&self) -> Result<Vec<Rule>> {
        rows(
            &self.db,
            "SELECT r.data FROM record r WHERE r.tb = 'rule' AND EXISTS \
             (SELECT 1 FROM edge e WHERE e.rel = 'from_dataset' AND e.src = 'rule:' || r.key) \
             ORDER BY r.key",
            vec![],
        )
        .await
        .context("all rules")?
        .iter()
        .map(|row| decode(row, 0))
        .collect()
    }

    /// Store or refresh MITRE CWE entries, keyed by the number (`798`).
    pub async fn upsert_cwe(&self, entries: &[CweEntry]) -> Result<usize> {
        let tx = self.db.begin().await.context("begin")?;
        for e in entries {
            let key = e.id.strip_prefix("CWE-").unwrap_or(&e.id);
            let data = serde_json::json!({
                "name": e.name,
                "abstraction": e.abstraction,
                "status": e.status,
                "description": e.description,
            });
            put(&tx, "cwe", key, to_json(&data)?)
                .await
                .with_context(|| format!("upsert {}", e.id))?;
        }
        tx.commit().await.context("commit cwe catalog")?;
        Ok(entries.len())
    }

    /// All CWE entries by id (`CWE-798`).
    pub async fn cwe_catalog(&self) -> Result<HashMap<String, CweEntry>> {
        #[derive(Deserialize)]
        struct Row {
            #[serde(default)]
            name: String,
            #[serde(default)]
            abstraction: String,
            #[serde(default)]
            status: String,
            #[serde(default)]
            description: String,
        }
        rows(
            &self.db,
            "SELECT key, data FROM record WHERE tb = 'cwe'",
            vec![],
        )
        .await
        .context("load cwe catalog")?
        .iter()
        .map(|row| {
            let r: Row = decode(row, 1)?;
            let id = format!("CWE-{}", text(row, 0)?);
            let entry = CweEntry {
                id: id.clone(),
                name: r.name,
                abstraction: r.abstraction,
                status: r.status,
                description: r.description,
            };
            Ok((id, entry))
        })
        .collect()
    }

    /// One CWE entry, by `CWE-798` or `798`.
    pub async fn cwe_get(&self, id: &str) -> Result<Option<CweEntry>> {
        let want = if id.to_ascii_uppercase().starts_with("CWE-") {
            id.to_ascii_uppercase()
        } else {
            format!("CWE-{id}")
        };
        Ok(self.cwe_catalog().await?.remove(&want))
    }

    /// Add or update a feed (a URL that `feeds pull` turns into a dataset).
    pub async fn upsert_feed(&self, name: &str, url: &str) -> Result<()> {
        put(
            &self.db,
            "feed",
            name,
            to_json(&serde_json::json!({ "url": url }))?,
        )
        .await
        .context("upsert feed")
    }

    /// `(name, url)` per feed, by name.
    pub async fn list_feeds(&self) -> Result<Vec<(String, String)>> {
        #[derive(Deserialize)]
        struct Row {
            #[serde(default)]
            url: String,
        }
        rows(
            &self.db,
            "SELECT key, data FROM record WHERE tb = 'feed' ORDER BY key",
            vec![],
        )
        .await
        .context("list feeds")?
        .iter()
        .map(|row| {
            let r: Row = decode(row, 1)?;
            Ok((text(row, 0)?, r.url))
        })
        .collect()
    }

    /// Returns whether the feed existed.
    pub async fn remove_feed(&self, name: &str) -> Result<bool> {
        del(&self.db, "feed", name).await.context("remove feed")
    }

    /// `["plugin","key"]` as JSON. Joining with `.` could collide when a name
    /// contains a dot.
    fn plugin_setting_key(plugin: &str, key: &str) -> Result<String> {
        serde_json::to_string(&[plugin, key]).context("encode plugin setting key")
    }

    /// Set a plugin setting override. Wins over `[plugins.<plugin>]` in the
    /// config file and lives in the catalog, so `store clean` keeps it.
    pub async fn set_plugin_setting(&self, plugin: &str, key: &str, value: &str) -> Result<()> {
        put(
            &self.db,
            "plugin_setting",
            &Self::plugin_setting_key(plugin, key)?,
            to_json(&serde_json::json!({ "plugin": plugin, "key": key, "setting_value": value }))?,
        )
        .await
        .context("upsert plugin setting")
    }

    /// A plugin setting override, if set.
    pub async fn get_plugin_setting(&self, plugin: &str, key: &str) -> Result<Option<String>> {
        let found = get(
            &self.db,
            "plugin_setting",
            &Self::plugin_setting_key(plugin, key)?,
        )
        .await
        .context("get plugin setting")?;
        Ok(found.and_then(|v| v["setting_value"].as_str().map(String::from)))
    }

    /// Remove an override (or all of a plugin's with `key = None`), falling
    /// back to the config file or default. Returns how many were removed.
    pub async fn remove_plugin_setting(&self, plugin: &str, key: Option<&str>) -> Result<usize> {
        let n = match key {
            Some(k) => usize::from(
                del(
                    &self.db,
                    "plugin_setting",
                    &Self::plugin_setting_key(plugin, k)?,
                )
                .await
                .context("remove plugin setting")?,
            ),
            None => exec(
                &self.db,
                "DELETE FROM record WHERE tb = 'plugin_setting' \
                 AND json_extract(data, '$.plugin') = ?",
                vec![plugin.into()],
            )
            .await
            .context("remove plugin settings")? as usize,
        };
        Ok(n)
    }

    /// A plugin's overrides as `(key, value)`, sorted by key.
    pub async fn list_plugin_settings(&self, plugin: &str) -> Result<Vec<(String, String)>> {
        #[derive(Deserialize)]
        struct Row {
            key: String,
            setting_value: String,
        }
        rows(
            &self.db,
            "SELECT data FROM record WHERE tb = 'plugin_setting' \
             AND json_extract(data, '$.plugin') = ? ORDER BY json_extract(data, '$.key')",
            vec![plugin.into()],
        )
        .await
        .context("list plugin settings")?
        .iter()
        .map(|row| {
            let r: Row = decode(row, 0)?;
            Ok((r.key, r.setting_value))
        })
        .collect()
    }

    /// Store or replace a trained path model. Kept as an opaque JSON blob so
    /// its format can change without a migration. Lives in the catalog.
    pub async fn upsert_path_model(&self, name: &str, model: &serde_json::Value) -> Result<()> {
        put(
            &self.db,
            "path_model",
            name,
            to_json(&serde_json::json!({ "model": model }))?,
        )
        .await
        .with_context(|| format!("upsert path model {name:?}"))
    }

    /// A trained path model, if there is one.
    pub async fn load_path_model(&self, name: &str) -> Result<Option<serde_json::Value>> {
        Ok(get(&self.db, "path_model", name)
            .await
            .context("load path model")?
            .map(|mut v| v["model"].take()))
    }

    /// Returns whether the model existed.
    pub async fn remove_path_model(&self, name: &str) -> Result<bool> {
        del(&self.db, "path_model", name)
            .await
            .context("remove path model")
    }

    /// Names of the stored path models.
    pub async fn list_path_models(&self) -> Result<Vec<String>> {
        rows(
            &self.db,
            "SELECT key FROM record WHERE tb = 'path_model' ORDER BY key",
            vec![],
        )
        .await
        .context("list path models")?
        .iter()
        .map(|row| text(row, 0))
        .collect()
    }

    /// Ruleset fingerprint of the latest scan that recorded one. `None` (empty
    /// or old store) shouldn't be treated as a mismatch.
    pub async fn last_ruleset(&self) -> Result<Option<String>> {
        let found = rows(
            &self.db,
            "SELECT json_extract(data, '$.ruleset') FROM record WHERE tb = 'scan' \
             AND coalesce(json_extract(data, '$.ruleset'), '') != '' \
             ORDER BY json_extract(data, '$.started_at') DESC LIMIT 1",
            vec![],
        )
        .await
        .context("read last scan ruleset")?;
        Ok(found
            .first()
            .map(|row| text(row, 0))
            .transpose()?
            .filter(|s| !s.is_empty()))
    }

    /// Training data for the path model: each file's path and whether it has
    /// any findings. Labels depend on the ruleset, which is why models record
    /// the one they were trained with.
    pub async fn training_paths(&self) -> Result<Vec<(String, bool)>> {
        rows(
            &self.db,
            "SELECT json_extract(r.data, '$.abs'), EXISTS \
             (SELECT 1 FROM edge e WHERE e.rel = 'in_file' AND e.dst = 'file:' || r.key) \
             FROM record r WHERE r.tb = 'file' ORDER BY r.rowid",
            vec![],
        )
        .await
        .context("load training paths")?
        .iter()
        .map(|row| Ok((text(row, 0)?, int(row, 1)? != 0)))
        .collect()
    }

    /// Remove a dataset. Its rules stay until `gc`. Returns whether it existed.
    pub async fn remove_dataset(&self, name: &str) -> Result<bool> {
        del(&self.db, "dataset", name)
            .await
            .with_context(|| format!("remove dataset {name}"))
    }

    /// Graph of findings (filtered like [`search_findings`](Self::search_findings)) with their files
    /// and rules.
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

    /// Set a field on a node and return the old value (for undo). The field
    /// name goes into a JSON path, so only `[A-Za-z0-9_]` is allowed.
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
        let old = self
            .get_record(node_id)
            .await?
            .and_then(|v| v.get(field).cloned())
            .unwrap_or(serde_json::Value::Null);
        exec(
            &self.db,
            "UPDATE record SET data = json_set(data, ?, json(?)) WHERE tb = ? AND key = ?",
            vec![
                format!("$.{field}").into(),
                value.to_string().into(),
                table.into(),
                key.into(),
            ],
        )
        .await
        .with_context(|| format!("set {field} on {node_id}"))?;
        Ok(old)
    }

    /// Nodes one edge away from `node_id` (`table:key`), with the relation and
    /// direction.
    pub async fn neighbors(&self, node_id: &str) -> Result<Vec<Neighbor>> {
        if !node_id.contains(':') {
            bail!("node id must look like table:key, got {node_id:?}");
        }
        let mut out = Vec::new();
        for edge in EDGE_TABLES {
            for (sql, outgoing) in [
                (
                    "SELECT dst FROM edge WHERE rel = ? AND src = ? ORDER BY rowid",
                    true,
                ),
                (
                    "SELECT src FROM edge WHERE rel = ? AND dst = ? ORDER BY rowid",
                    false,
                ),
            ] {
                let ids: Vec<String> = rows(&self.db, sql, vec![(*edge).into(), node_id.into()])
                    .await
                    .with_context(|| format!("neighbors via {edge}"))?
                    .iter()
                    .map(|row| text(row, 0))
                    .collect::<Result<_>>()?;
                for id in ids {
                    let kind = id.split(':').next().unwrap_or("").to_string();
                    let data = self
                        .get_record(&id)
                        .await?
                        .unwrap_or(serde_json::Value::Null);
                    let label = node_label(&kind, &data).unwrap_or_else(|| id.clone());
                    out.push(Neighbor {
                        rel: (*edge).to_string(),
                        outgoing,
                        id,
                        kind,
                        label,
                        data,
                    });
                }
            }
        }
        Ok(out)
    }

    /// A record's data by `table:key` id.
    pub async fn get_record(&self, id: &str) -> Result<Option<serde_json::Value>> {
        let Some((table, key)) = id.split_once(':') else {
            bail!("record id must look like table:key, got {id:?}");
        };
        get(&self.db, table, key).await
    }
}

/// Relations [`Store::neighbors`] follows.
const EDGE_TABLES: &[&str] = &[
    "has_ast",
    "has_indicators",
    "has_packages",
    "has_event",
    "in_file",
    "at_ast",
    "flagged_by",
    "from_dataset",
    "from_source",
    "includes",
    "contained_in",
];

/// A neighbouring node and the edge that leads to it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Neighbor {
    /// The edge relation (`in_file`, `flagged_by`, …).
    pub rel: String,
    /// Edge points from the queried node to this one.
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

/// Short display label for a node, used by the graph navigator.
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
        "packages" => Some(format!(
            "packages ({})",
            data.as_array().map_or(0, |a| a.len())
        )),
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

/// blake3 of name and pattern, so a rule in two datasets is stored once.
fn rule_id(rule: &Rule) -> String {
    // The whole rule, not just its name and pattern: two datasets with the
    // same pattern at different severities keep a record each, instead of
    // the last one written changing the other's findings.
    let data = serde_json::to_vec(rule).unwrap_or_default();
    blake3::hash(&data).to_hex().to_string()
}

/// What the stat cache knows about a stored file. Same size and mtime means
/// we assume the content is unchanged and reuse the hash.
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
    /// Whether the file on disk still matches this record, so it can skip a
    /// reread. Keep this the only place that decides it. No readable mtime
    /// means no.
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
    /// From `scan --name`, or made up from the start time.
    #[serde(default)]
    pub name: String,
    /// The directory tree that was scanned.
    pub root: String,
    /// Hostname the scan ran on.
    pub host: String,
    /// Start time, in milliseconds since the Unix epoch.
    pub started_at: u64,
    /// Regular files recorded.
    pub files: u64,
    /// Total matches found.
    pub matches: u64,
    /// Fingerprint of the ruleset used, so the next scan can tell the rules
    /// changed and reread files.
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

        // Write a row and read it back.
        put(
            store.db(),
            "file",
            "abc123",
            to_json(&FileRow {
                path: "src/main.rs".into(),
            })
            .expect("encode row"),
        )
        .await
        .expect("create file record");
        let fetched = get(store.db(), "file", "abc123")
            .await
            .expect("select back")
            .expect("fetched row");
        let fetched: FileRow = serde_json::from_value(fetched).expect("decode row");
        assert_eq!(fetched.path, "src/main.rs");

        Store::release(&dir).await;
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
            ..Default::default()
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
        let edges = store
            .sql_count("SELECT count(*) FROM edge WHERE rel = 'in_file'", &[])
            .await
            .unwrap();
        assert_eq!(edges, 4);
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
        // Best of several rounds, as for clearing: a commit's disk sync on a
        // shared runner can stall for milliseconds.
        let (mut a, mut b) = (std::time::Duration::MAX, std::time::Duration::MAX);
        for _ in 0..5 {
            a = a.min(per_write(&small, 0, 20).await);
            b = b.min(per_write(&big, 980, 20).await);
        }
        eprintln!("small store {a:?}/write, big store {b:?}/write");
        assert!(b < a * 5, "small store {a:?}/write, big store {b:?}/write");
        // Rewriting keeps one edge per file, not one per write.
        let edges = small
            .sql_count(
                "SELECT count(*) FROM edge WHERE rel = 'has_indicators'",
                &[],
            )
            .await
            .unwrap();
        assert_eq!(edges, 20);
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
        let meta = sample_meta("inner", "a.zip!x.py");
        let w = FileWrite {
            matches: &[
                sample_match("a", "a.zip!x.py"),
                sample_match("b", "a.zip!x.py"),
            ],
            ast: Some(("py", serde_json::json!([{"name": "f"}]))),
            indicators: Some(ind.clone()),
            contained_in: Some("outer"),
            ..FileWrite::new(&meta)
        };
        store.write_file(&w).await.unwrap();
        // Rewriting replaces rather than adds.
        store.write_file(&w).await.unwrap();
        assert_eq!(store.search_findings("").await.unwrap().len(), 2);
        let count = |table: &'static str| {
            let store = &store;
            async move {
                store
                    .sql_count("SELECT count(*) FROM edge WHERE rel = ?", &[table])
                    .await
                    .unwrap()
            }
        };
        assert_eq!(count("in_file").await, 2);
        assert_eq!(count("has_ast").await, 1);
        assert_eq!(count("has_indicators").await, 1);
        assert_eq!(count("contained_in").await, 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn every_attached_kind_is_exported_and_browsable() {
        for (rel, tb) in ATTACHED {
            assert!(EDGE_TABLES.contains(rel), "{rel} missing from EDGE_TABLES");
            assert!(
                RECORD_TABLES.contains(tb),
                "{tb} missing from RECORD_TABLES"
            );
        }
    }

    #[tokio::test]
    async fn a_rewrite_without_attached_records_drops_the_old_ones() {
        let (store, dir) = filled_store("write-file-stale", 0, 0).await;
        let meta = sample_meta("h", "x.py");
        let mut w = FileWrite {
            meta: &meta,
            matches: &[],
            ast: Some(("py", serde_json::json!([{"name": "f"}]))),
            indicators: Some(serde_json::json!({"urls": ["http://x"]})),
            packages: Some(
                serde_json::json!([{"name": "a", "version": "1", "purl": "pkg:npm/a@1"}]),
            ),
            contained_in: None,
            redacted: true,
            ruleset: "",
        };
        store.write_file(&w).await.unwrap();
        assert_eq!(store.packages().await.unwrap().len(), 1);
        w.ast = None;
        w.indicators = None;
        w.packages = None;
        store.write_file(&w).await.unwrap();
        for (_, tb) in ATTACHED {
            let n = store
                .sql_count("SELECT count(*) FROM record WHERE tb = ?", &[tb])
                .await
                .unwrap();
            assert_eq!(n, 0, "stale {tb} record");
        }
        let edges = store
            .sql_count(
                "SELECT count(*) FROM edge WHERE rel IN ('has_ast', 'has_indicators', 'has_packages')",
                &[],
            )
            .await
            .unwrap();
        assert_eq!(edges, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn write(meta: &FileMeta, matches: &[Match], redacted: bool) -> FileWrite<'static> {
        FileWrite {
            matches: Box::leak(matches.to_vec().into_boxed_slice()),
            redacted,
            ..FileWrite::new(Box::leak(Box::new(meta.clone())))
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
                    indicators: Some(ind.clone()),
                    ..FileWrite::new(m)
                })
                .await
                .unwrap();
        }
        eprintln!("write_file: {:?}/file", t.elapsed() / 1000);
        let t = std::time::Instant::now();
        for _ in 0..1000 {
            let _ = store.sql_count("SELECT 1", &[]).await.unwrap();
        }
        eprintln!("SELECT 1: {:?}/query", t.elapsed() / 1000);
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

    /// Every scan clears findings per file, so this has to stay flat as the
    /// store grows or scans go quadratic.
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
        // Best of several rounds: one slow moment on a shared CI runner
        // shouldn't read as the store getting slower. Real quadratic
        // growth would be about 20x here, far past the bound.
        let (mut a, mut b) = (std::time::Duration::MAX, std::time::Duration::MAX);
        for _ in 0..5 {
            a = a.min(per_clear(&small, 20).await);
            b = b.min(per_clear(&big, 20).await);
        }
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
        // Spaces around `=` used to break `run=`.
        assert_eq!(store.search_findings("run = t1").await.unwrap().len(), 2);
        assert_eq!(store.search_findings(" run=t1 ").await.unwrap().len(), 2);
        // Free text is trimmed like every other branch.
        assert_eq!(store.search_findings("aws-key ").await.unwrap().len(), 1);
        // Both entry points accept the same syntax.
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

        // Removing a run keeps its findings; other runs may share them.
        assert_eq!(store.remove_run("t1").await.unwrap(), 1);
        assert!(store.list_runs().await.unwrap().is_empty());
        // Its `includes` edges are gone too.
        let includes = store
            .sql_count("SELECT count(*) FROM edge WHERE rel = 'includes'", &[])
            .await
            .unwrap();
        assert_eq!(includes, 0);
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
        let n = store
            .sql_count(
                "SELECT count(*) FROM edge WHERE rel = 'in_file' AND dst = 'file:aaa'",
                &[],
            )
            .await
            .unwrap();
        assert_eq!(n, 1, "one finding relates to file:aaa");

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
    async fn one_dataset_s_severity_doesn_t_change_another_s_rule() {
        let dir = std::env::temp_dir().join(format!("exfil-catalog-sev-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::open(&dir, DB_CATALOG).await.unwrap();
        let corp = rule("aws-key", r"AKIA[0-9A-Z]{16}");
        let low = Rule {
            severity: Some(exfil_core::Severity::Low),
            ..corp.clone()
        };
        for (name, r) in [("corp", corp), ("community", low)] {
            store
                .upsert_dataset(&Dataset {
                    name: name.into(),
                    rules: vec![r],
                })
                .await
                .unwrap();
        }
        let mut sev: Vec<_> = store
            .all_rules()
            .await
            .unwrap()
            .into_iter()
            .map(|r| r.severity)
            .collect();
        sev.sort_by_key(|s| format!("{s:?}"));
        assert_eq!(
            sev,
            [
                Some(exfil_core::Severity::High),
                Some(exfil_core::Severity::Low)
            ]
        );
        let _ = std::fs::remove_dir_all(&dir);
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

        // Bad field names are rejected.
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

        // Removing a missing override returns 0, not an error.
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
        // "a.b"+"c" and "a"+"b.c" must stay separate.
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
        let cfg = DbConfig {
            endpoint: "mem://".into(),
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

    /// Open, write, drop, reopen straight away (what each MCP call does) and
    /// read back everything written.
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
        Store::release(&dir).await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sqlite_endpoint_is_absolute() {
        let ep = sqlite_endpoint(Path::new("relative/store"));
        let path = ep.strip_prefix("sqlite://").expect("sqlite scheme");
        assert!(Path::new(path).is_absolute(), "{ep}");
        #[cfg(unix)]
        assert_eq!(
            sqlite_endpoint(Path::new("/abs/store")),
            "sqlite:///abs/store"
        );
    }

    #[tokio::test]
    async fn remote_endpoints_are_refused_with_a_hint() {
        for endpoint in ["ws://db:8000", "https://db", "surrealkv:///x"] {
            let cfg = DbConfig {
                endpoint: endpoint.into(),
            };
            let err = Store::connect(&cfg, DB_FINDINGS)
                .await
                .err()
                .expect(endpoint);
            assert!(err.to_string().contains("sqlite://"), "{endpoint}: {err}");
        }
    }

    #[tokio::test]
    async fn each_mem_endpoint_is_its_own_database() {
        let cfg = DbConfig {
            endpoint: "mem://".into(),
        };
        let a = Store::connect(&cfg, DB_FINDINGS).await.unwrap();
        a.upsert_file(&sample_meta("aaa", "a.env")).await.unwrap();
        let b = Store::connect(&cfg, DB_FINDINGS).await.unwrap();
        assert_eq!(a.counts().await.unwrap().0, 1);
        assert_eq!(b.counts().await.unwrap().0, 0);
    }

    #[tokio::test]
    async fn deleting_a_record_deletes_its_edges() {
        let store = Store::connect(
            &DbConfig {
                endpoint: "mem://".into(),
            },
            DB_FINDINGS,
        )
        .await
        .unwrap();
        store
            .upsert_file(&sample_meta("box", "a.zip"))
            .await
            .unwrap();
        store
            .upsert_file(&sample_meta("in", "a.zip!x"))
            .await
            .unwrap();
        store.relate_contained_in("in", "box").await.unwrap();
        store
            .add_finding(&sample_match("aws-key", "a.zip!x"), "in")
            .await
            .unwrap();
        store.drop_files(&["box".to_string()]).await.unwrap();
        // Container, extracted file, finding and edges all gone.
        assert_eq!(store.counts().await.unwrap().0, 0);
        assert!(store.search_findings("").await.unwrap().is_empty());
        assert_eq!(
            store
                .sql_count("SELECT count(*) FROM edge", &[])
                .await
                .unwrap(),
            0
        );
    }

    /// Two identical archives yield entries with one id. Dropping one archive
    /// keeps the entry the other still holds.
    #[tokio::test]
    async fn an_entry_another_container_holds_is_kept() {
        let store = Store::connect(
            &DbConfig {
                endpoint: "mem://".into(),
            },
            DB_FINDINGS,
        )
        .await
        .unwrap();
        for key in ["box-a", "box-b", "in"] {
            store.upsert_file(&sample_meta(key, key)).await.unwrap();
        }
        store.relate_contained_in("in", "box-a").await.unwrap();
        store.relate_contained_in("in", "box-b").await.unwrap();
        store
            .add_finding(&sample_match("aws-key", "lib.zip!x"), "in")
            .await
            .unwrap();
        store.drop_files(&["box-a".to_string()]).await.unwrap();
        assert_eq!(store.counts().await.unwrap().0, 2);
        assert_eq!(store.search_findings("").await.unwrap().len(), 1);

        store.drop_files(&["box-b".to_string()]).await.unwrap();
        assert_eq!(store.counts().await.unwrap().0, 0);
        assert!(store.search_findings("").await.unwrap().is_empty());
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
        // Same path as enrich: an id from findings_with_ids works with set_field.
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

        // A scan without a fingerprint (remote target) must not hide the last
        // one that was recorded.
        store.commit_scan(&rec(20, ""), &[]).await.unwrap();
        assert_eq!(store.last_ruleset().await.unwrap().as_deref(), Some("bbbb"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
