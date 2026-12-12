# 6 · The Graph Store (`exfil-store`)

← [The other scanners](./scanners.md) · Next: [The CLI →](./cli.md)

Everything a scan produces (files, findings, ASTs, datasets, scan records) goes
into an embedded SQLite database laid out as a graph. This page covers how records
are identified by their content, how edges work, and how garbage collection keeps
the store from growing forever.

Source: [`crates/exfil-store/src/lib.rs`](https://github.com/rangertaha/exfil/blob/main/crates/exfil-store/src/lib.rs).

---

## 1. A graph, stored in SQLite

exfil's data is a graph. A finding is in a file, a file has an AST, a file is
contained in an archive, a scan includes files, a rule is from a dataset. Those
relationships are edges, and the useful questions ("what findings are in files
from this archive?") follow them.

exfil stores that graph in [SQLite](https://sqlite.org), through the
[SeaORM](https://www.sea-ql.org/SeaORM/) library. SQLite is embedded, so there's
no server to run. The database is a file on disk (`.exfil/findings.db` by default)
opened in-process, which suits an offline tool. exfil used SurrealDB until its
Business Source License, which isn't an open-source license, led to the move.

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

The `Store` type wraps the database connection and is `#[derive(Clone)]`. Clones
share the connection, so it can be handed to threads and async tasks. Each store
keeps one connection. SQLite allows one writer at a time anyway, and another
process using the same file (an `exfil mcp` server, say) waits its turn.

Two logical stores share the same code, differing only in database name:

- the findings store (`DB_FINDINGS`): your scan results, removed by
  `exfil store clean`
- the catalog store (`DB_CATALOG`): your rule datasets, persistent, found
  via `$EXFIL_CATALOG_DIR`

---

## 2. The data model: nodes and edges

The schema is applied on every open (`CREATE … IF NOT EXISTS`), so an old store
migrates forward on its own.

Node kinds (the `tb` column of `record`):

| Table | Holds | Identified by |
|-------|-------|---------------|
| `file` | `FileMeta`: path, ownership, size, hash | blake3 of path + content |
| `ast` | `{ lang, symbols }` | the file's record id |
| `finding` | `Match`: rule, location, snippet, severity | random id |
| `scan` | `ScanRecord`: root, host, timestamp, counts | random id |
| `dataset` | `{ name, rule count }` | dataset name |
| `rule` | `Rule`: name, pattern, severity | blake3 of name + pattern |
| `source` | (reserved for dataset provenance) | n/a |

Relations (the `rel` column of `edge`):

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

When the [engine](./engine.md#8-persistence-replace-dont-append) writes a finding,
it creates a `finding` node and an `in_file` edge to the file. Storing an AST adds
a `has_ast` edge, and expanding an archive adds a `contained_in` edge. Traversal
walks these edges (see `neighbors` below).

---

## 3. Content addressing: identity from bytes

A file's record id is the blake3 hash of its content.

```mermaid
flowchart LR
    C["file content bytes"] --> B["blake3 hash<br/>e.g. af3c9e...2b"] --> ID["record id: file:af3c9e...2b"]
```

What follows from that:

- Deduplication. The same content at two paths is one node, and the second
  `upsert_file` just updates the path. A secret copied into ten files is one
  `file` record, not ten.
- Archives. A file inside a zip is hashed the same way as one on disk. If they're
  identical, they're the same node.
- Rescans. Editing a file changes its bytes, so it gets a new id. The rescan drops
  the old content's record, anything expanded out of it and their findings, and a
  scan drops the records of files that are gone from disk. Findings hang off the
  file's record, so they're never duplicated and a fixed file stops failing
  `--fail-on`.
- Snapshots. Two machines scanning the same file at the same path get the same
  ids, so an [exported snapshot](#export) diffs cleanly.

Rules work the same way. `rule_id` is the blake3 of `name + "\0" + pattern`, so a
rule shared by two datasets is stored once with two `from_dataset` edges.

---

## 4. How edges work

An edge is a row `(rel, src, dst)`, e.g. `('in_file', 'finding:k2x…', 'file:af3c…')`.
Following edges is an ordinary join on those columns.

Three rules keep the graph consistent:

- Edges are unique. `(rel, src, dst)` is the primary key and edges are written
  with `INSERT OR IGNORE`, so relating twice leaves one edge.
- Deleting a node deletes its edges. A trigger on `record` removes every edge that
  starts or ends at a deleted node, so nothing dangles.
- User input is always a bound `?` parameter, never pasted into the SQL, so a rule
  name or search term can't change a query's structure. Where an identifier (a
  field name) has to vary, it's whitelisted or character-checked instead.
  `set_field` checks the field name is `[A-Za-z0-9_]`, and `search_findings`
  whitelists which fields you can filter on. A test checks that a `set_field`
  injection attempt is rejected.

---

## 5. Traversal: `neighbors`

`neighbors` walks the graph. Given a node id, it returns every directly connected
node, tagged with the relationship and direction.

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
(outgoing `contained_in`) and the scans that included it (incoming `includes`), in
one call. Each neighbor gets a readable `label` from `node_label` for breadcrumbs.

The engine's AST test walks this path: from a file to the AST and the finding,
then from the finding back to the file.

---

## 6. Garbage collection {#gc}

Scans of other roots and older runs leave records the latest scan doesn't reach.
`gc` prunes everything not reachable from the latest scan:

```mermaid
flowchart TD
    START["gc()"] --> LATEST["find latest scan (max started_at)"]
    LATEST --> DEL1["delete other scans + their includes edges"]
    DEL1 --> LIVE["live = files the latest scan includes"]
    LIVE --> DEL2["delete in_file / has_ast / contained_in<br/>edges pointing outside live set"]
    DEL2 --> DEL3["delete findings with no in_file edge<br/>delete asts with no has_ast edge<br/>delete files not in live set"]
    DEL3 --> STATS["return GcStats { scans, files, findings }"]
```

`gc` is idempotent: a second pass removes nothing (an engine test checks that a
second `gc()` returns `GcStats::default()`). The `started_at` timestamp has
millisecond precision. An earlier version used seconds and could tie two scans and
pick the wrong "latest".

exfil keeps the current state of a tree, not an audit log of every scan. `gc`
keeps the most recent picture and frees the space used by files that are gone or
have changed.

---

## 7. Export snapshots {#export}

`export_snapshot` writes every node and edge as JSON (the CLI can also write
[CBOR](./integrations.md)). Nodes carry their id as `rid` (`tb:key`) and edges are
`{ rid, from, to }`. Ids come from content hashes, so you can diff snapshots from
different machines.

---

## 8. The store API at a glance

All `async`, all on `Store`:

| Group | Methods |
|-------|---------|
| Open | `open`, `open_findings`, `open_catalog`, `apply_schema` |
| Write scan results | `upsert_file`, `add_finding`, `clear_findings`, `upsert_ast`, `relate_contained_in`, `commit_scan` |
| Query findings | `search_findings`, `graph`, `counts`, `file_index` |
| Navigate/edit graph | `neighbors`, `get_record`, `set_field`, `create_edge`, `delete_edge` |
| Datasets (catalog) | `upsert_dataset`, `list_datasets`, `get_dataset`, `all_rules`, `remove_dataset` |
| Maintenance | `gc`, `export_snapshot` |

`search_findings` is the one you'll use most. An empty string returns all
findings, `field=value` filters on a whitelisted field (`rule`/`cwe`/`severity`/`path`),
and anything else matches rule names. The [CLI `search`](./cli.md) and the
[MCP `search` tool](./integrations.md) use the same syntax.

The domain types (`Match`, `FileMeta`, `Rule`) live in `exfil-core`, which doesn't
depend on the database. The store keeps each node's fields as JSON text and
decodes rows with `serde_json`, so a shape mismatch shows up at runtime, not at
compile time.

---

Next: the [CLI](./cli.md), which is how you run scans, search findings and walk
the graph.
