# 6 · The Graph Store (`exfil-store`)

← [The other scanners](./scanners.md) · Next: [The CLI →](./cli.md)

Everything a scan produces — files, findings, ASTs, datasets, scan records — lands
in one place: an **embedded SQLite database, shaped as a graph**. This page
explains what that means, how records are identified by *content*, how the graph
edges work, and how garbage collection keeps the store from growing without
bound.

Source: [`crates/exfil-store/src/lib.rs`](../../crates/exfil-store/src/lib.rs).

---

## 1. A graph, stored in SQLite

exfil's data is naturally a **graph**: a finding is *in* a file; a file *has* an
AST; a file is *contained in* an archive; a scan *includes* files; a rule is *from*
a dataset. Those "is/has/in/from" relationships are edges, and the most useful
questions ("what findings are in files from this archive?") follow them.

exfil stores that graph in [SQLite](https://sqlite.org), through the
[SeaORM](https://www.sea-ql.org/SeaORM/) library. SQLite is **embedded**: there
is no server to run, the database is a file on disk (`.exfil/findings.db` by
default), opened in-process. That fits an offline tool. (exfil used SurrealDB
until its Business Source License, which is not an open-source license, led to
the move.)

```mermaid
flowchart LR
    subgraph APP["exfil process"]
        ENG[engine] -->|writes| ST[Store handle]
        CLI[cli/mcp] -->|reads| ST
    end
    ST <--> DB[(".exfil/findings.db<br/>SQLite")]
```

The graph lives in two tables, each a SeaORM entity:

| Table | Columns | Holds |
|-------|---------|-------|
| `record` | `tb`, `key`, `data` | every node: its kind (`file`, `finding`, …), its id within that kind, and its fields as JSON |
| `edge` | `rel`, `src`, `dst` | every relationship, endpoints written `tb:key` (e.g. `file:af3c…`) |

Fields that queries filter on (a file's path, a finding's rule, CWE, severity)
have SQLite expression indexes over `json_extract(data, '$.field')`.

The `Store` type wraps the database connection and is `#[derive(Clone)]`.
Clones share the connection, so it can be handed to threads and async tasks. Each store keeps one connection: SQLite allows
one writer at a time anyway, and another process using the same file (an
`exfil mcp` server, say) waits for its turn.

Two logical stores share the same code, differing only in database name:

- the **findings** store (`DB_FINDINGS`), your scan results — removed by
  `exfil store clean`;
- the **catalog** store (`DB_CATALOG`), your rule datasets — persistent, located
  via `$EXFIL_CATALOG_DIR`.

---

## 2. The data model: nodes and edges

The schema is applied idempotently on every open (`CREATE … IF NOT EXISTS`), so
an old store migrates forward automatically.

**Node kinds** (the `tb` column of `record`):

| Table | Holds | Identified by |
|-------|-------|---------------|
| `file` | `FileMeta` — path, ownership, size, hash | **blake3 of path + content** |
| `ast` | `{ lang, symbols }` | the file's record id |
| `finding` | `Match` — rule, location, snippet, severity | random id |
| `scan` | `ScanRecord` — root, host, timestamp, counts | random id |
| `dataset` | `{ name, rule count }` | dataset name |
| `rule` | `Rule` — name, pattern, severity | **blake3 of name + pattern** |
| `source` | (reserved for dataset provenance) | — |

**Relations** (the `rel` column of `edge`):

```mermaid
flowchart LR
    SCAN[scan] -->|includes| FILE[file]
    FIND[finding] -->|in_file| FILE
    FIND -->|flagged_by| RULE[rule]
    FIND -->|at_ast| AST[ast]
    FILE -->|has_ast| AST
    FILE -->|contained_in| FILE2[file - archive container]
    RULE -->|from_dataset| DS[dataset]
    DS -->|from_source| SRC[source]

    classDef n fill:#1e40af,color:#fff
    class SCAN,FILE,FIND,RULE,AST,FILE2,DS,SRC n
```

That is the whole shape of exfil's world. When the [engine](./engine.md#8-persistence-replace-dont-append)
writes a finding, it creates a `finding` node and an `in_file` edge to the file;
when it stores an AST it adds a `has_ast` edge; when it expands an archive it adds
a `contained_in` edge. Graph traversal later *walks* these edges (see
`neighbors` below).

---

## 3. Content addressing: identity from bytes

The single most important idea in the store: **a file's record id *is* the blake3
hash of its content**.

```mermaid
flowchart LR
    C["file content bytes"] --> B["blake3 hash<br/>e.g. af3c9e...2b"] --> ID["record id: file:af3c9e...2b"]
```

Consequences that ripple through the whole design:

- **Automatic deduplication.** The same content at two paths is *one* node — the
  second `upsert_file` just updates the path. A secret copied into ten files is one
  `file` record, not ten.
- **Archives just work.** A file inside a zip is hashed the same way as a file on
  disk; if they're identical, they're the same node.
- **Rescans are safe.** Editing a file changes its bytes, so it gets a *new* id;
  the rescan drops the old content's record, what was expanded out of it and
  their findings, and a scan drops the records of files that are gone from
  disk. Findings hang off the file's record, so they are never duplicated and
  a fixed file stops failing `--fail-on`.
- **Portable, diffable snapshots.** Two machines scanning the same file at the same path produce the
  same ids, so an [exported snapshot](#7-export) diffs cleanly.

Rules are addressed the same way — `rule_id`
 is the blake3 of
`name + "\0" + pattern` — so a rule shared by two datasets is stored once with two
`from_dataset` edges.

---

## 4. How edges work

An edge is a row `(rel, src, dst)`, e.g. `('in_file', 'finding:k2x…', 'file:af3c…')`.
Following edges is an ordinary join on those columns.

Three rules keep the graph consistent:

- **An edge is unique.** `(rel, src, dst)` is the primary key, and edges are
  written with `INSERT OR IGNORE`, so relating twice leaves one edge.
- **Deleting a node deletes its edges.** A trigger on `record` removes every edge
  that starts or ends at a deleted node, so nothing dangles.
- **Parameters bind *values*, not identifiers.** User input is always passed as
  a bound `?` parameter, never pasted into the SQL, so a rule name or search
  term can't change a query's structure. Where an *identifier* (a field
  name) must vary, it is whitelisted or character-validated instead. `set_field`
  validates the field name is `[A-Za-z0-9_]` before use; `search_findings`
  whitelists which fields you can filter on. There is a test that a `set_field`
  injection attempt is rejected.

---

## 5. Traversal: `neighbors`

The core method for walking the graph is
`neighbors`: given a node id, return every directly connected node, tagged
with the relationship and direction.

```mermaid
flowchart TD
    N["node id, e.g. file:af3c...2b"] --> LOOP["for each relation"]
    LOOP --> OUT["outgoing: SELECT dst WHERE src = node"]
    LOOP --> IN["incoming: SELECT src WHERE dst = node"]
    OUT & IN --> BUILD["for each neighbor:<br/>load record + derive kind + label"]
    BUILD --> LIST["Vec of Neighbor { rel, outgoing, id, kind, label, data }"]
```

It checks both directions of every relation, so from a `file` node you reach
its `ast` (outgoing `has_ast`), its `finding`s (incoming `in_file`), its container
(outgoing `contained_in`), and the scans that included it (incoming `includes`) —
all in one call. Each neighbor gets a human `label` via `node_label` for breadcrumbs.

The engine's AST test walks exactly this: from a file it reaches the AST and the
finding, then from the finding hops back to the file
([`engine/src/lib.rs:835`](../../crates/exfil-engine/src/lib.rs#L835)).

---

## 6. Garbage collection {#gc}

Scans of other roots and older runs leave records the latest scan does not reach; `gc`
 prunes everything not
reachable from the **latest scan**:

```mermaid
flowchart TD
    START["gc()"] --> LATEST["find latest scan (max started_at)"]
    LATEST --> DEL1["delete other scans + their includes edges"]
    DEL1 --> LIVE["live = files the latest scan includes"]
    LIVE --> DEL2["delete in_file / has_ast / contained_in<br/>edges pointing outside live set"]
    DEL2 --> DEL3["delete findings with no in_file edge<br/>delete asts with no has_ast edge<br/>delete files not in live set"]
    DEL3 --> STATS["return GcStats { scans, files, findings }"]
```

`gc` is **idempotent** — a second pass removes nothing
([`engine/src/lib.rs:784`](../../crates/exfil-engine/src/lib.rs#L784) asserts a
second `gc()` returns `GcStats::default()`). The timestamp is millisecond-precision
(`started_at`), which matters: an earlier second-resolution version could tie two
scans and pick the wrong "latest."

> **Why keep only the latest scan?** exfil's model is "the current state of this
> tree," not "an audit log of every scan ever." `gc` collapses history to the most
> recent complete picture, reclaiming space from files that no longer exist or have
> changed.

---

## 7. Export snapshots {#export}

`export_snapshot` writes every node and edge as JSON (the CLI can also emit
[CBOR](./integrations.md)). Nodes carry their id as `rid` (`tb:key`), edges are
`{ rid, from, to }`. Ids come from content hashes, so snapshots from different
machines can be diffed.

---

## 8. The store API at a glance

Grouped by what they do (all `async`, all on `Store`):

| Group | Methods |
|-------|---------|
| **Open** | `open`, `open_findings`, `open_catalog`, `apply_schema` |
| **Write scan results** | `upsert_file`, `add_finding`, `clear_findings`, `upsert_ast`, `relate_contained_in`, `commit_scan` |
| **Query findings** | `search_findings`, `graph`, `counts`, `file_index` |
| **Navigate/edit graph** | `neighbors`, `get_record`, `set_field`, `create_edge`, `delete_edge` |
| **Datasets (catalog)** | `upsert_dataset`, `list_datasets`, `get_dataset`, `all_rules`, `remove_dataset` |
| **Maintenance** | `gc`, `export_snapshot` |

`search_findings` is the
one you'll use most: empty string returns all findings; `field=value` filters on a
whitelisted field (`rule`/`cwe`/`severity`/`path`); anything else matches against
rule names. It's the same filter syntax the [CLI `search`](./cli.md) and the
[MCP `search` tool](./integrations.md) share.

> **Rust note: JSON at the boundary.** exfil's domain types (`Match`,
> `FileMeta`, `Rule`) live in `exfil-core`, which must not depend on the
> database, and derive only serde. The store keeps each node's fields as JSON
> text and decodes rows with `serde_json`, so a shape mismatch is a *runtime*
> error: the type you decode into must match what was stored. See the
> [primer](./rust-primer.md#generics).

---

**Next:** the [CLI](./cli.md) is how a human drives all of this — running scans,
searching findings, and walking the graph.
