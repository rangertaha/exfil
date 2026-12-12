# exfil Architecture Guide

A tour of how exfil is built, one page per component. Each page covers what the
component does, why it's built that way and where it lives in the source.

exfil is an offline, cross-platform, plugin-based filesystem analysis and SAST
engine. It walks a directory tree (or a host's processes, a service's banners, a
crawled site), reads each file once, runs a set of analysis plugins over it and
stores every result in an embedded graph database. You can then query, navigate
and report on it.

## How to read this guide

Read the pages in order, each one assumes the ones above it. If you're new to
Rust, keep the [Rust primer](./rust-primer.md) open in another tab.

| # | Page | What it covers |
|---|------|----------------|
| 0 | [Overview & layers](./overview.md) | The system as layers, the crate map, how a scan flows end to end |
| 1 | [The plugin DAG](./pipeline.md) | `FileTask`, `Artifact`, and the `Pipeline` that schedules plugins by data type |
| 2 | [The engine](./engine.md) | Parallel walk, incremental rescan, archive expansion, remote scans |
| 3 | [The AST scanner](./ast.md) | tree-sitter parsing, the `LangSpec` table, dangerous-call detection, 12 languages |
| 4 | [Taint analysis](./taint.md) | Following untrusted input into dangerous sinks |
| 5 | [The other scanners](./scanners.md) | regex secrets, archive expand, IOC, supply-chain, ClamAV, YARA |
| 6 | [The graph store](./store.md) | SQLite (SeaORM), content-addressed records, graph edges, garbage collection |
| 7 | [The CLI](./cli.md) | The commands and the interactive progress gauge |
| 8 | [Integrations](./integrations.md) | The MCP server's 30 agent tools, process/TCP/web scan sources, reporting |
| 9 | [Ranked scanning](./ranking.md) | The path model, work budgets, and the ruleset fingerprint |
| 10 | [Rust primer](./rust-primer.md) | The Rust concepts the codebase uses |

## The one-paragraph version

The [engine](./engine.md) (`exfil-engine`) walks the filesystem on many threads.
For each file it builds a [`Pipeline`](./pipeline.md) of plugins. Each plugin
declares what kind of data it takes and what kind it produces. The pipeline sorts
itself so every plugin runs after its inputs exist, and no plugin calls another
directly. Results become findings, which the engine writes to a
[graph store](./store.md). You read them back through the [CLI](./cli.md), an
[MCP server](./integrations.md) for AI agents, or a [report](./integrations.md).

## The mental model in one diagram

The nested boxes group each stage's parts by scope (source types, scanner
families, read paths):

```mermaid
flowchart TD
    subgraph Input["Data sources · exfil-remote"]
        FS[Local filesystem]
        PROC[Local processes]
        subgraph NetSrc["network sources"]
            TCP[tcp banners · netscan]
            WEBSRC[web crawl · webdriver]
        end
    end
    subgraph Eng["Engine — orchestration · exfil-engine"]
        WALK[Parallel walk<br/>read + hash each file]
        PIPE[Per-file plugin DAG]
    end
    subgraph Plugins["Analysis plugins · exfil-scan"]
        subgraph Content["content"]
            REGEX[regex secrets · supply]
            PII[pii · leak]
        end
        subgraph Structural["structural"]
            AST[AST / tree-sitter]
            TAINT[taint]
        end
        subgraph Sig["signature / IOC"]
            MORE[yara · clamav · ioc]
        end
    end
    subgraph Store["Graph store · exfil-store"]
        FILES[(file · finding · ast)]
        REF[(rule · cwe · dataset)]
        EDGES[(graph edges)]
    end
    subgraph Out["Read paths"]
        CLI[CLI]
        MCP[MCP for AI]
        REP[reports]
    end

    FS --> WALK
    PROC & TCP & WEBSRC --> WALK
    WALK --> PIPE
    PIPE --> REGEX & AST & MORE & PII
    AST --> TAINT
    REGEX & AST & TAINT & MORE & PII --> FILES
    FILES -.edges.- EDGES
    REF -. enrich .-> FILES
    FILES & REF & EDGES --> CLI & MCP & REP
```

Next: [Overview & layers →](./overview.md)
