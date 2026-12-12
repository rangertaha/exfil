//! The tool catalog: what an agent can call, and what each call runs.
//!
//! Tools cover exfil's whole surface, not just the graph — scanning, catalog
//! management, post-scan passes, and store maintenance alongside the read-only
//! queries. Each entry pairs an advertised JSON schema with the [`ops`] call it
//! dispatches to, so the two cannot drift.
//!
//! Tools are grouped by [`Access`], which is advertised in each description.
//! An agent should be able to tell, before calling, whether a tool reads, writes
//! to the local store, reaches the network, or destroys data.

use serde_json::{json, Value};

use crate::error::{ErrorKind, ToolError};
use crate::ops::{self, Ctx};
use exfil_remote::target::Options;

/// What a tool does beyond reading — surfaced in its description so an agent
/// (and whoever is reading its transcript) can see the consequence before the
/// call, not after.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// Reads stored state; changes nothing.
    Read,
    /// Writes to the local findings store or catalog.
    Write,
    /// Reaches out over the network.
    Network,
    /// Irreversibly deletes stored data.
    Destructive,
}

impl Access {
    /// The tag prefixed to the tool's advertised description.
    fn tag(self) -> &'static str {
        match self {
            Access::Read => "[read-only]",
            Access::Write => "[writes to the local store]",
            Access::Network => "[network: reaches remote systems]",
            Access::Destructive => "[DESTRUCTIVE: deletes stored data]",
        }
    }
}

/// The JSON type of one argument.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A JSON string.
    String,
    /// A whole number.
    Integer,
    /// Any JSON number.
    Number,
    /// `true` or `false`.
    Boolean,
}

impl Kind {
    /// The JSON Schema `type` word.
    pub fn word(self) -> &'static str {
        match self {
            Kind::String => "string",
            Kind::Integer => "integer",
            Kind::Number => "number",
            Kind::Boolean => "boolean",
        }
    }
}

/// An argument's default, advertised as the schema's `default`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum DefaultValue {
    /// A string default.
    Str(&'static str),
    /// An integer default.
    Int(i64),
    /// A number default.
    Num(f64),
    /// A boolean default.
    Bool(bool),
}

impl DefaultValue {
    fn json(self) -> Value {
        match self {
            DefaultValue::Str(s) => json!(s),
            DefaultValue::Int(n) => json!(n),
            DefaultValue::Num(n) => json!(n),
            DefaultValue::Bool(b) => json!(b),
        }
    }
}

/// One argument a tool accepts: everything its input schema advertises and
/// the validator checks.
#[derive(Debug, Clone, Copy)]
pub struct Param {
    /// The argument's name.
    pub name: &'static str,
    /// Its JSON type.
    pub kind: Kind,
    /// What it means, for the model.
    pub description: &'static str,
    /// Whether a call must give it.
    pub required: bool,
    /// The only values allowed, when non-empty.
    pub choices: &'static [&'static str],
    /// The value used when it is left out.
    pub default: Option<DefaultValue>,
    /// The smallest number allowed.
    pub min: Option<f64>,
    /// The largest number allowed.
    pub max: Option<f64>,
    /// Example values.
    pub examples: &'static [&'static str],
}

impl Param {
    const fn of(name: &'static str, kind: Kind, description: &'static str) -> Self {
        Param {
            name,
            kind,
            description,
            required: false,
            choices: &[],
            default: None,
            min: None,
            max: None,
            examples: &[],
        }
    }
    /// A string argument.
    pub const fn string(name: &'static str, description: &'static str) -> Self {
        Self::of(name, Kind::String, description)
    }
    /// An integer argument.
    pub const fn integer(name: &'static str, description: &'static str) -> Self {
        Self::of(name, Kind::Integer, description)
    }
    /// A number argument.
    pub const fn number(name: &'static str, description: &'static str) -> Self {
        Self::of(name, Kind::Number, description)
    }
    /// A boolean argument.
    pub const fn boolean(name: &'static str, description: &'static str) -> Self {
        Self::of(name, Kind::Boolean, description)
    }
    /// Mark it required.
    pub const fn required(mut self) -> Self {
        self.required = true;
        self
    }
    /// Allow only these values.
    pub const fn choices(mut self, choices: &'static [&'static str]) -> Self {
        self.choices = choices;
        self
    }
    /// Advertise a default.
    pub const fn default(mut self, default: DefaultValue) -> Self {
        self.default = Some(default);
        self
    }
    /// Bound a number.
    pub const fn range(mut self, min: Option<f64>, max: Option<f64>) -> Self {
        self.min = min;
        self.max = max;
        self
    }
    /// Example values.
    pub const fn examples(mut self, examples: &'static [&'static str]) -> Self {
        self.examples = examples;
        self
    }

    /// This argument's JSON Schema.
    fn schema(&self) -> Value {
        let mut p = json!({ "type": self.kind.word(), "description": self.description });
        if !self.choices.is_empty() {
            p["enum"] = json!(self.choices);
        }
        if let Some(d) = self.default {
            p["default"] = d.json();
        }
        if let Some(min) = self.min {
            p["minimum"] = json!(min);
        }
        if let Some(max) = self.max {
            p["maximum"] = json!(max);
        }
        if !self.examples.is_empty() {
            p["examples"] = json!(self.examples);
        }
        p
    }
}

/// One advertised tool.
pub(crate) struct Tool {
    pub(crate) name: &'static str,
    title: &'static str,
    access: Access,
    description: &'static str,
    pub(crate) params: &'static [Param],
}

/// Tools that remove something. They are class Write, but a client should ask
/// before running any of them.
const REMOVES: &[&str] = &[
    "feed_rm",
    "dataset_rm",
    "plugin_remove",
    "run_remove",
    "model_remove",
    "gc",
];

/// Write tools where a repeat call changes nothing more.
const IDEMPOTENT_WRITES: &[&str] = &[
    "feed_add",
    "plugin_set",
    "plugin_remove",
    "normalize",
    "annotate_cwe",
    "feed_rm",
    "dataset_rm",
    "run_remove",
    "model_remove",
    "gc",
];

/// The MCP `annotations` a client uses to decide what needs approval.
fn annotations(t: &Tool) -> Value {
    let (read_only, destructive, idempotent, open_world) = match t.access {
        Access::Read => (true, false, true, false),
        Access::Write => (
            false,
            REMOVES.contains(&t.name),
            IDEMPOTENT_WRITES.contains(&t.name),
            false,
        ),
        Access::Network => (false, false, false, true),
        Access::Destructive => (false, true, false, false),
    };
    json!({
        "title": t.title,
        "readOnlyHint": read_only,
        "destructiveHint": destructive,
        "idempotentHint": idempotent,
        "openWorldHint": open_world,
    })
}

/// The tool named `name`, if it is advertised.
pub(crate) fn find(name: &str) -> Option<&'static Tool> {
    TOOLS.iter().find(|t| t.name == name)
}

/// Every tool the server advertises.
const TOOLS: &[Tool] = &[
    // ── Reading the findings graph ──
    Tool {
        name: "search",
        title: "Search findings",
        access: Access::Read,
        description: "Search stored findings, worst first, a page at a time. Empty query returns \
                      all; 'field=value' filters on rule/cwe/severity/path/run; other text \
                      matches rule names. Each finding's id works with get and neighbors.",
        params: &[
            Param::string("query", "filter expression or free text")
                .examples(&["severity=high", "run=<name>", "aws"]),
            Param::integer("limit", "findings per page")
                .default(DefaultValue::Int(50))
                .range(Some(1.0), Some(500.0)),
            Param::string(
                "cursor",
                "next_cursor from the previous page of the same query",
            ),
        ],
    },
    Tool {
        name: "graph",
        title: "Findings graph",
        access: Access::Read,
        description: "The findings graph (finding→file/rule nodes and edges) for findings \
                      matching an optional filter.",
        params: &[
            Param::string("query", "optional finding filter"),
        ],
    },
    Tool {
        name: "neighbors",
        title: "Show a node's neighbors",
        access: Access::Read,
        description: "Nodes connected to a graph node (table:key) by any edge.",
        params: &[
            Param::string("id", "node id, e.g. file:<hash>").required(),
        ],
    },
    Tool {
        name: "get",
        title: "Get a record",
        access: Access::Read,
        description: "Fetch one record (table:key) as JSON.",
        params: &[
            Param::string("id", "record id, e.g. finding:… or file:<hash>").required(),
        ],
    },
    Tool {
        name: "analyze",
        title: "Analyze findings",
        access: Access::Read,
        description: "A report over the findings graph (counts, risk score). Formats: text, \
                      json, markdown, junit, sarif.",
        params: &[
            Param::string("query", "optional finding filter"),
            Param::string("format", "report format (default: text)").choices(&["text", "json", "markdown", "junit", "sarif"]).default(DefaultValue::Str("text")),
        ],
    },
    Tool {
        name: "stats",
        title: "Store statistics",
        access: Access::Read,
        description: "Store counts (files, scans, findings) and the CIM event tally.",
        params: &[],
    },
    Tool {
        name: "export",
        title: "Export the findings graph",
        access: Access::Read,
        description: "The whole findings graph as a portable JSON snapshot.",
        params: &[],
    },
    // ── Reading the catalog and config ──
    Tool {
        name: "rules",
        title: "List rules",
        access: Access::Read,
        description: "The rules a scan would apply — built-ins plus catalog datasets — \
                      optionally filtered by name, description, CWE, or severity.",
        params: &[
            Param::string("filter", "optional substring filter"),
            Param::integer("limit", "rules to show")
                .default(DefaultValue::Int(100))
                .range(Some(1.0), Some(1000.0)),
        ],
    },
    Tool {
        name: "cwe",
        title: "Look up a CWE",
        access: Access::Read,
        description: "Look up a weakness in the local MITRE CWE catalog.",
        params: &[
            Param::string("id", "CWE id, e.g. CWE-798 or 798").required(),
        ],
    },
    Tool {
        name: "datasets",
        title: "List datasets",
        access: Access::Read,
        description: "Catalog datasets and their rule counts.",
        params: &[],
    },
    Tool {
        name: "feeds",
        title: "List feeds",
        access: Access::Read,
        description: "Configured URL feeds.",
        params: &[],
    },
    Tool {
        name: "sources",
        title: "List dataset sources",
        access: Access::Read,
        description: "The dataset source plugins and the reference schemes they handle.",
        params: &[],
    },
    Tool {
        name: "config",
        title: "Show the config",
        access: Access::Read,
        description: "The resolved config path and its contents.",
        params: &[],
    },
    Tool {
        name: "plugin_settings",
        title: "Show a plugin's settings",
        access: Access::Read,
        description: "A plugin's stored setting overrides.",
        params: &[
            Param::string("plugin", "plugin name, e.g. scan").required(),
        ],
    },
    // ── Scanning ──
    Tool {
        name: "scan",
        title: "Scan a target",
        access: Access::Network,
        description: "Scan a target and store the findings. A local path or 'processes' stays \
                      on this machine; 'host:port' (comma-separated), a host/CIDR with ports, \
                      or an http(s):// URL reaches remote systems — authorized testing only.",
        params: &[
            Param::string("target", "path, 'processes', host:port, host/CIDR, or http(s):// URL").required(),
            Param::string("ports", "port list/ranges (22,80,8000-8010) or 'common'; makes target a sweep"),
            Param::integer("max_pages", "max pages to fetch when crawling").range(Some(1.0), None),
            Param::integer("max_depth", "max link depth when crawling").range(Some(1.0), None),
            Param::string("driver", "WebDriver URL to render JS-heavy pages"),
            Param::boolean("static", "crawl a URL with plain HTTP, without running its JavaScript. By default \
                 pages are rendered in headless Chrome, downloaded on first use (~100 MB)").default(DefaultValue::Bool(false)),
            Param::string("platform", "os/arch[/variant] to pull from a multi-platform image:// target"),
            Param::boolean("ignore_unfixed", "leave out vulnerabilities with no fixed version yet").default(DefaultValue::Bool(false)),
            Param::string("budget", "cap the work, most-promising files first: '30s', '20%', '500mb', \
                 or a file count. A budgeted result states its coverage and is NOT \
                 evidence the target is clean."),
            Param::string("name", "name this run, so later calls can ask for its findings with \
                 'run=<name>'. Defaults to the start time."),
        ],
    },
    // ── Catalog maintenance ──
    Tool {
        name: "pull",
        title: "Pull a dataset",
        access: Access::Network,
        description: "Download a dataset into the catalog by reference (builtin://, a path, an \
                      https:// URL, osv://all or osv://<ecosystem>, mitre://cwe, cisa://kev, \
                      first://epss, or browser://chrome for the headless Chrome rendered crawls \
                      use). Empty pulls every configured [[update]].",
        params: &[
            Param::string("reference", "dataset reference; empty for all"),
            Param::boolean("from_source", "build OSV/CWE/KEV/EPSS from their upstream sources instead of the published copies").default(DefaultValue::Bool(false)),
        ],
    },
    Tool {
        name: "feed_add",
        title: "Add a feed",
        access: Access::Write,
        description: "Add or update a URL feed in the catalog.",
        params: &[
            Param::string("name", "feed name").required(),
            Param::string("url", "feed URL").required(),
        ],
    },
    Tool {
        name: "feed_rm",
        title: "Remove a feed",
        access: Access::Write,
        description: "Remove a URL feed from the catalog.",
        params: &[
            Param::string("name", "feed name").required(),
        ],
    },
    Tool {
        name: "dataset_rm",
        title: "Remove a dataset",
        access: Access::Write,
        description: "Remove a dataset and its rules from the catalog.",
        params: &[
            Param::string("name", "dataset name").required(),
        ],
    },
    Tool {
        name: "plugin_set",
        title: "Set a plugin setting",
        access: Access::Write,
        description: "Store a per-plugin setting override in the catalog. Validated against \
                      the plugin's schema; an invalid value is refused rather than stored.",
        params: &[
            Param::string("plugin", "plugin name").required(),
            Param::string("key", "setting key").required(),
            Param::string("value", "setting value").required(),
        ],
    },
    Tool {
        name: "plugin_remove",
        title: "Remove plugin settings",
        access: Access::Write,
        description: "Drop a stored plugin override, restoring the config file's value or the \
                      built-in default. Omit the key to clear every override on the plugin.",
        params: &[
            Param::string("plugin", "plugin name").required(),
            Param::string("key", "setting key; omit to clear them all"),
        ],
    },
    // ── Post-scan passes ──
    Tool {
        name: "normalize",
        title: "Normalize findings",
        access: Access::Write,
        description: "Normalize stored findings into CIM events for cross-source correlation.",
        params: &[],
    },
    Tool {
        name: "annotate_cwe",
        title: "Annotate findings with CWE names",
        access: Access::Write,
        description: "Annotate findings with authoritative CWE names from a pulled MITRE catalog.",
        params: &[],
    },
    Tool {
        name: "check_dns",
        title: "Check domains by DNS",
        access: Access::Network,
        description: "Resolve every observed domain and flag those pointing at reserved \
                      addresses. Makes DNS queries.",
        params: &[],
    },
    Tool {
        name: "check_whois",
        title: "Check domains by WHOIS",
        access: Access::Network,
        description: "WHOIS-check observed domains and flag newly-registered ones. Makes \
                      port-43 queries.",
        params: &[
            Param::integer("recent_days", "flag domains registered within this many days (default 30)").default(DefaultValue::Int(30)).range(Some(1.0), None),
        ],
    },
    // ── The path model ──
    Tool {
        name: "train",
        title: "Train the path model",
        access: Access::Write,
        description: "Train the path model that ranks what a scan looks at first, on the \
                      scans already in this store. Every recorded file is a sample; whether \
                      a finding hangs off it is the label.",
        params: &[
            Param::integer("states", "latent states per chain (default 8)").default(DefaultValue::Int(8)).range(Some(1.0), Some(64.0)),
            Param::integer("iterations", "max Baum-Welch iterations (default 30)").default(DefaultValue::Int(30)).range(Some(1.0), Some(1000.0)),
        ],
    },
    Tool {
        name: "model_score",
        title: "Score a path",
        access: Access::Read,
        description: "The trained model's P(finding) for a path, with each path component's \
                      contribution in log-odds. The path need not exist.",
        params: &[
            Param::string("path", "path to score").required(),
        ],
    },
    Tool {
        name: "model_eval",
        title: "Evaluate the path model",
        access: Access::Read,
        description: "Measure whether the path model actually helps: fit on part of the stored \
                      scans and report how much of the findings a budgeted scan recovers on the \
                      rest, against a directory-frequency baseline and blind selection. Use this \
                      before trusting a budgeted scan.",
        params: &[
            Param::number("holdout", "fraction held out for measurement (default 0.3)").default(DefaultValue::Num(0.3)).range(Some(0.05), Some(0.95)),
            Param::integer("states", "latent states per chain (default 8)").default(DefaultValue::Int(8)).range(Some(1.0), Some(64.0)),
        ],
    },
    Tool {
        name: "model_get",
        title: "Show the path model",
        access: Access::Read,
        description: "Summarize a trained path model, and warn when it was trained under a \
                      different ruleset than this store now applies.",
        params: &[],
    },
    Tool {
        name: "run_list",
        title: "List scan runs",
        access: Access::Read,
        description: "List the recorded scan runs, newest first. A run's name is what \
                      'search' filters on with 'run=<name>'.",
        params: &[],
    },
    Tool {
        name: "run_get",
        title: "Show a scan run",
        access: Access::Read,
        description: "Show one scan run's details by name.",
        params: &[
            Param::string("name", "run name").required(),
        ],
    },
    Tool {
        name: "run_remove",
        title: "Remove a scan run",
        access: Access::Write,
        description: "Forget a scan run record. Its files and findings stay, since another \
                      run may still stand behind them; 'gc' reclaims what nothing references.",
        params: &[
            Param::string("name", "run name").required(),
        ],
    },
    Tool {
        name: "model_list",
        title: "List path models",
        access: Access::Read,
        description: "List the trained path models in the catalog.",
        params: &[],
    },
    Tool {
        name: "model_remove",
        title: "Remove a path model",
        access: Access::Write,
        description: "Forget a trained path model.",
        params: &[
            Param::string("name", "model name").required(),
        ],
    },
    // ── Store maintenance ──
    Tool {
        name: "gc",
        title: "Collect garbage",
        access: Access::Write,
        description: "Garbage-collect records unreachable from the newest scan.",
        params: &[],
    },
    Tool {
        name: "clean",
        title: "Delete the findings store",
        access: Access::Destructive,
        description: "Delete the entire findings store directory. Irreversible. The catalog \
                      (datasets, rules, CWE) lives elsewhere and is untouched.",
        params: &[],
    },
];

/// The advertised tool list, as MCP `tools/list` expects it, in catalog order.
pub fn definitions() -> Value {
    let tools: Vec<Value> = TOOLS
        .iter()
        .map(|t| {
            let properties: serde_json::Map<String, Value> = t
                .params
                .iter()
                .map(|p| (p.name.to_string(), p.schema()))
                .collect();
            let mut schema = json!({ "type": "object", "additionalProperties": false });
            if !properties.is_empty() {
                schema["properties"] = Value::Object(properties);
            }
            let required: Vec<&str> = t
                .params
                .iter()
                .filter(|p| p.required)
                .map(|p| p.name)
                .collect();
            if !required.is_empty() {
                schema["required"] = json!(required);
            }
            let mut def = json!({
                "name": t.name,
                "title": t.title,
                "description": format!("{} {}", t.access.tag(), t.description),
                "inputSchema": schema,
                "annotations": annotations(t),
            });
            if let Some(out) = output_schema(t.name) {
                def["outputSchema"] = out;
            }
            def
        })
        .collect();
    Value::Array(tools)
}

/// Whether `name` is an advertised tool. Lets the protocol layer tell an
/// unknown tool (a caller mistake, a JSON-RPC error) from a tool that ran and
/// failed (an `isError` result the agent should read).
pub fn exists(name: &str) -> bool {
    find(name).is_some()
}

/// The JSON type of a value, as an error message names it.
fn json_type(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// Check a call's arguments against the tool's [`Param`]s before it runs, and
/// return them normalized: a whole-number float given for an integer becomes
/// an integer, and `null`, or an empty string for an optional argument, is
/// dropped (both mean "not given"). The first failure wins, and names the field at fault.
///
/// `tool` must be an advertised tool.
pub fn validate(tool: &str, args: &Value) -> Result<Value, ToolError> {
    let t = find(tool).expect("validate is only called for advertised tools");
    let given = match args {
        Value::Null => serde_json::Map::new(),
        Value::Object(map) => map.clone(),
        _ => {
            return Err(ToolError::invalid(
                "arguments",
                "arguments must be an object",
            ))
        }
    };
    let param = |k: &str| t.params.iter().find(|p| p.name == k);

    for k in given.keys() {
        if param(k).is_none() {
            let takes = if t.params.is_empty() {
                format!("{tool} takes no arguments")
            } else {
                let names: Vec<&str> = t.params.iter().map(|p| p.name).collect();
                format!("{tool} takes: {}", names.join(", "))
            };
            return Err(ToolError::invalid(
                k,
                format!("unknown argument {k:?}; {takes}"),
            ));
        }
    }

    let mut out = serde_json::Map::new();
    for (k, v) in given {
        let p = param(&k).expect("checked above");
        // null means "not given", as many agent frameworks send it for an
        // unset optional field; a required one is then reported missing.
        if v.is_null() {
            continue;
        }
        let ok = match p.kind {
            Kind::String => v.is_string(),
            Kind::Boolean => v.is_boolean(),
            Kind::Number => v.is_number(),
            Kind::Integer => {
                v.is_i64() || v.is_u64() || v.as_f64().is_some_and(|f| f.fract() == 0.0)
            }
        };
        if !ok {
            return Err(ToolError::invalid(
                &k,
                format!("expected {}, got {}", p.kind.word(), json_type(&v)),
            ));
        }
        let v = match (p.kind, v.as_f64()) {
            (Kind::Integer, Some(f)) if !v.is_i64() && !v.is_u64() => json!(f as i64),
            _ => v,
        };
        if !p.required && v.as_str() == Some("") {
            continue;
        }
        out.insert(k, v);
    }

    for p in t.params {
        let v = out.get(p.name);
        if p.required && v.is_none_or(|v| v.as_str() == Some("")) {
            return Err(ToolError::invalid(
                p.name,
                format!("missing required argument {:?}", p.name),
            ));
        }
        let Some(v) = v else { continue };
        if !p.choices.is_empty() && !v.as_str().is_some_and(|s| p.choices.contains(&s)) {
            return Err(ToolError::invalid(
                p.name,
                format!("must be one of: {}", p.choices.join(", ")),
            ));
        }
        if let Some(n) = v.as_f64() {
            if let Some(min) = p.min.filter(|&min| n < min) {
                return Err(ToolError::invalid(p.name, format!("must be >= {min}")));
            }
            if let Some(max) = p.max.filter(|&max| n > max) {
                return Err(ToolError::invalid(p.name, format!("must be <= {max}")));
            }
        }
    }
    Ok(Value::Object(out))
}

/// A typed op's result as the JSON sent as `structuredContent` (and, verbatim,
/// as the text block).
fn data<T: serde::Serialize>(r: Result<T, ToolError>) -> Result<Value, ToolError> {
    serde_json::to_value(r?).map_err(|e| ToolError::from(anyhow::Error::from(e)))
}

/// The `outputSchema` of a tool that returns typed data.
pub fn output_schema(tool: &str) -> Option<Value> {
    use crate::output::*;
    Some(match tool {
        "search" => schema_for::<SearchResult>(),
        "get" => schema_for::<GetResult>(),
        "stats" => schema_for::<StatsResult>(),
        "analyze" => schema_for::<AnalyzeResult>(),
        "rules" => schema_for::<RulesResult>(),
        "cwe" => schema_for::<CweResult>(),
        "datasets" => schema_for::<DatasetsResult>(),
        "scan" => schema_for::<ScanResult>(),
        "graph" => schema_for::<GraphResult>(),
        "neighbors" => schema_for::<NeighborsResult>(),
        "export" => schema_for::<ExportResult>(),
        "feeds" => schema_for::<FeedsResult>(),
        "sources" => schema_for::<SourcesResult>(),
        "config" => schema_for::<ConfigResult>(),
        "plugin_settings" => schema_for::<PluginSettingsResult>(),
        "run_list" => schema_for::<RunsResult>(),
        "run_get" => schema_for::<RunOut>(),
        "run_remove" | "model_remove" => schema_for::<RemoveResult>(),
        "train" => schema_for::<TrainResult>(),
        "model_score" => schema_for::<ScoreResult>(),
        "model_eval" => schema_for::<EvalResult>(),
        "model_get" => schema_for::<ModelResult>(),
        "model_list" => schema_for::<ModelsResult>(),
        "pull" => schema_for::<PullResult>(),
        "feed_add" | "plugin_set" => schema_for::<ChangeResult>(),
        "feed_rm" | "dataset_rm" | "plugin_remove" | "clean" => schema_for::<RemoveResult>(),
        "normalize" | "annotate_cwe" => schema_for::<CountResult>(),
        "check_dns" | "check_whois" => schema_for::<FlaggedResult>(),
        "gc" => schema_for::<GcResult>(),
        _ => return None,
    })
}

/// Run one named tool with its (validated) arguments.
///
/// A bad `budget` is an `invalid_argument`; any other failure of a text tool
/// is `failed`. Typed tools raise their own kinds.
pub async fn dispatch(ctx: &Ctx, name: &str, args: &Value) -> Result<Value, ToolError> {
    let str_arg = |k: &str| args.get(k).and_then(Value::as_str).unwrap_or("");
    match name {
        "search" => {
            let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(50) as usize;
            let cursor = args.get("cursor").and_then(Value::as_str);
            data(ops::search(ctx, str_arg("query"), limit, cursor).await)
        }
        "get" => data(ops::get(ctx, str_arg("id")).await),
        "stats" => data(ops::stats(ctx).await),
        "analyze" => data(ops::analyze(ctx, str_arg("query"), str_arg("format")).await),
        "rules" => {
            let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(100) as usize;
            data(ops::rules(ctx, str_arg("filter"), limit).await)
        }
        "cwe" => data(ops::cwe(ctx, str_arg("id")).await),
        "datasets" => data(ops::datasets(ctx).await),
        "scan" => scan_tool(ctx, args).await,
        "graph" => data(ops::graph(ctx, str_arg("query")).await),
        "neighbors" => data(ops::neighbors(ctx, str_arg("id")).await),
        "export" => data(ops::export(ctx).await),
        "feeds" => data(ops::feeds(ctx).await),
        "sources" => data(Ok(ops::sources())),
        "config" => data(ops::config(ctx)),
        "plugin_settings" => data(ops::plugin_settings(ctx, str_arg("plugin")).await),
        "train" => {
            let states = args.get("states").and_then(Value::as_u64).unwrap_or(8) as usize;
            let iterations = args.get("iterations").and_then(Value::as_u64).unwrap_or(30) as usize;
            data(ops::model_train(ctx, states, iterations).await)
        }
        "model_score" => data(ops::model_score(ctx, str_arg("path")).await),
        "model_eval" => {
            let holdout = args.get("holdout").and_then(Value::as_f64).unwrap_or(0.3);
            let states = args.get("states").and_then(Value::as_u64).unwrap_or(8) as usize;
            data(ops::model_eval(ctx, holdout, states).await)
        }
        "model_get" => data(ops::model_status(ctx).await),
        "run_list" => data(ops::run_list(ctx).await),
        "run_get" => data(ops::run_get(ctx, str_arg("name")).await),
        "run_remove" => data(ops::run_remove(ctx, str_arg("name")).await),
        "model_list" => data(ops::model_list(ctx).await),
        "model_remove" => data(ops::model_remove(ctx, str_arg("name")).await),
        "pull" => {
            let from_source = args
                .get("from_source")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            data(ops::pull(ctx, str_arg("reference"), from_source).await)
        }
        "feed_add" => data(ops::feed_add(ctx, str_arg("name"), str_arg("url")).await),
        "feed_rm" => data(ops::feed_rm(ctx, str_arg("name")).await),
        "dataset_rm" => data(ops::dataset_rm(ctx, str_arg("name")).await),
        "plugin_set" => {
            data(ops::plugin_set(ctx, str_arg("plugin"), str_arg("key"), str_arg("value")).await)
        }
        "plugin_remove" => {
            let key = str_arg("key");
            data(ops::plugin_remove(ctx, str_arg("plugin"), (!key.is_empty()).then_some(key)).await)
        }
        "normalize" => data(ops::normalize(ctx).await),
        "annotate_cwe" => data(ops::annotate_cwe(ctx).await),
        "check_dns" => data(ops::check_dns(ctx).await),
        "check_whois" => {
            let days = args
                .get("recent_days")
                .and_then(Value::as_i64)
                .unwrap_or(30);
            data(ops::check_whois(ctx, days).await)
        }
        "gc" => data(ops::gc(ctx).await),
        "clean" => data(ops::clean(ctx).await),
        other => Err(ToolError::new(
            ErrorKind::Failed,
            format!("tool {other:?} has no implementation"),
        )),
    }
}

/// The scan tool's target options: its arguments, and otherwise the same
/// settings the CLI resolves (a stored override, the config file, the
/// plugin's schema default).
async fn scan_options(ctx: &Ctx, args: &Value) -> Options {
    let text = |k: &str| {
        args.get(k)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    };
    let number = |k: &str| args.get(k).and_then(Value::as_u64).map(|n| n as usize);
    let ports = text("ports");
    let driver = text("driver");
    let platform = text("platform");
    let cfg = ctx.config();
    Options {
        ports: (!ports.is_empty()).then_some(ports),
        max_pages: Some(match number("max_pages") {
            Some(n) => n,
            None => exfil_remote::plugin_number(cfg, "web", "max-pages", 64).await,
        }),
        max_depth: Some(match number("max_depth") {
            Some(n) => n,
            None => exfil_remote::plugin_number(cfg, "web", "max-depth", 2).await,
        }),
        driver: (!driver.is_empty()).then_some(driver),
        // The argument beats config: `render = false` only changes the
        // default.
        static_crawl: args.get("static").and_then(Value::as_bool).unwrap_or(false)
            || !exfil_remote::render_by_default(cfg).await,
        top_ports: exfil_remote::plugin_number(cfg, "scan", "top-ports", 100).await as u16,
        platform: (!platform.is_empty()).then_some(platform),
    }
}

/// `scan`, with its arguments turned into scan options. A bad `budget` is an
/// `invalid_argument`.
async fn scan_tool(ctx: &Ctx, args: &Value) -> Result<Value, ToolError> {
    let text = |k: &str| {
        args.get(k)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    };
    let budget = match args.get("budget").and_then(Value::as_str) {
        Some(raw) if !raw.is_empty() => Some(
            raw.parse::<exfil_engine::Budget>()
                .map_err(|e| ToolError::invalid("budget", e.to_string()))?,
        ),
        _ => None,
    };
    let opts = scan_options(ctx, args).await;
    let ignore_unfixed = args
        .get("ignore_unfixed")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    data(
        ops::scan(
            ctx,
            &text("target"),
            &opts,
            budget,
            &text("name"),
            ignore_unfixed,
        )
        .await,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Without arguments, the MCP scan uses the configured crawl and port
    /// settings, as `exfil scan` does, not fixed numbers.
    #[tokio::test]
    async fn scan_options_come_from_config_when_not_given() {
        let dir = std::env::temp_dir().join(format!("exfil-mcp-opts-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let config = dir.join("config.toml");
        std::fs::write(
            &config,
            "[database]\nendpoint = \"mem://\"\n[plugins.scan]\ntop-ports = 7\n\
             [plugins.web]\nmax-pages = 5\nmax-depth = 1\nrender = false\n",
        )
        .unwrap();
        let ctx = Ctx {
            store_dir: dir.join("store"),
            config: Some(config),
        };
        let o = scan_options(&ctx, &json!({})).await;
        assert_eq!(o.top_ports, 7);
        assert_eq!(o.max_pages, Some(5));
        assert_eq!(o.max_depth, Some(1));
        assert!(o.static_crawl);
        // An argument still wins.
        let o = scan_options(&ctx, &json!({"max_pages": 9})).await;
        assert_eq!(o.max_pages, Some(9));
    }

    #[test]
    fn every_tool_is_dispatchable_and_tagged() {
        let defs = definitions();
        let list = defs.as_array().unwrap();
        assert_eq!(list.len(), TOOLS.len());
        for tool in list {
            let desc = tool["description"].as_str().unwrap();
            assert!(
                desc.starts_with('['),
                "{} lacks an access tag: {desc}",
                tool["name"]
            );
            assert_eq!(tool["inputSchema"]["type"], "object");
        }
    }

    #[test]
    fn destructive_and_network_tools_are_marked() {
        let by_name = |n: &str| TOOLS.iter().find(|t| t.name == n).unwrap().access;
        assert_eq!(by_name("clean"), Access::Destructive);
        assert_eq!(by_name("scan"), Access::Network);
        assert_eq!(by_name("check_whois"), Access::Network);
        assert_eq!(by_name("search"), Access::Read);
        assert_eq!(by_name("gc"), Access::Write);
    }

    fn def(n: &str) -> Value {
        definitions()
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["name"] == n)
            .unwrap()
            .clone()
    }

    #[test]
    fn every_tool_has_a_title_and_a_strict_schema() {
        let mut titles = std::collections::HashSet::new();
        for t in definitions().as_array().unwrap() {
            let name = t["name"].as_str().unwrap();
            let title = t["title"].as_str().unwrap_or_default();
            assert!(
                !title.is_empty() && title != name,
                "{name}: title {title:?}"
            );
            assert!(titles.insert(title.to_string()), "duplicate title {title}");
            let s = &t["inputSchema"];
            assert_eq!(s["type"], "object");
            assert_eq!(s["additionalProperties"], json!(false), "{name}");
            for r in s["required"].as_array().into_iter().flatten() {
                assert!(
                    s["properties"][r.as_str().unwrap()].is_object(),
                    "{name}: {r}"
                );
            }
        }
    }

    #[test]
    fn annotations_follow_access_and_overrides() {
        let a = |n: &str| def(n)["annotations"].clone();
        assert_eq!(
            a("search"),
            json!({"title": "Search findings", "readOnlyHint": true,
                "destructiveHint": false, "idempotentHint": true, "openWorldHint": false})
        );
        assert_eq!(a("clean")["destructiveHint"], json!(true));
        assert_eq!(a("clean")["idempotentHint"], json!(false));
        for n in REMOVES {
            assert_eq!(a(n)["destructiveHint"], json!(true), "{n}");
        }
        assert_eq!(a("feed_add")["idempotentHint"], json!(true));
        assert_eq!(a("train")["idempotentHint"], json!(false));
        assert_eq!(a("scan")["openWorldHint"], json!(true));
        assert_eq!(a("scan")["readOnlyHint"], json!(false));
    }

    #[test]
    fn the_spec_pins_these_arguments() {
        let schema = |n: &str| def(n)["inputSchema"].clone();
        assert_eq!(schema("scan")["required"], json!(["target"]));
        assert_eq!(
            schema("plugin_set")["required"],
            json!(["plugin", "key", "value"])
        );
        assert_eq!(
            schema("analyze")["properties"]["format"]["enum"],
            json!(["text", "json", "markdown", "junit", "sarif"])
        );
        assert_eq!(schema("analyze")["properties"]["format"]["default"], "text");
        assert_eq!(
            schema("train")["properties"]["states"]["maximum"],
            json!(64.0)
        );
        assert_eq!(
            schema("check_whois")["properties"]["recent_days"]["default"],
            json!(30)
        );
        assert_eq!(
            schema("model_eval")["properties"]["holdout"]["minimum"],
            json!(0.05)
        );
        assert!(schema("stats").get("required").is_none());
        assert_eq!(schema("stats")["additionalProperties"], json!(false));
    }

    fn kind_field_msg(r: Result<Value, ToolError>) -> (ErrorKind, Option<String>, String) {
        let e = r.unwrap_err();
        (e.kind, e.field, e.message)
    }

    #[test]
    fn unknown_argument_lists_the_real_ones() {
        let (k, f, m) = kind_field_msg(validate("scan", &json!({"path": "/x"})));
        assert_eq!(k, ErrorKind::InvalidArgument);
        assert_eq!(f.as_deref(), Some("path"));
        assert!(
            m.starts_with("unknown argument \"path\"; scan takes: target, ports"),
            "{m}"
        );
        let (_, _, m) = kind_field_msg(validate("stats", &json!({"x": 1})));
        assert!(m.ends_with("stats takes no arguments"), "{m}");
    }

    #[test]
    fn missing_required_wrong_type_choices_and_range() {
        assert_eq!(
            kind_field_msg(validate("scan", &json!({}))).1.as_deref(),
            Some("target")
        );
        assert_eq!(
            kind_field_msg(validate("scan", &json!({"target": ""})))
                .1
                .as_deref(),
            Some("target")
        );
        let (_, f, m) = kind_field_msg(validate("scan", &json!({"target": 5})));
        assert_eq!(
            (f.as_deref(), m.as_str()),
            (Some("target"), "expected string, got number")
        );
        let (_, _, m) = kind_field_msg(validate("analyze", &json!({"format": "pdf"})));
        assert_eq!(m, "must be one of: text, json, markdown, junit, sarif");
        let (_, _, m) = kind_field_msg(validate("train", &json!({"states": 65})));
        assert_eq!(m, "must be <= 64");
    }

    #[test]
    fn integer_edges() {
        assert_eq!(
            validate("train", &json!({"states": 5.0})).unwrap()["states"],
            json!(5)
        );
        assert!(validate("train", &json!({"states": 5.5})).is_err());
        assert!(validate("train", &json!({"states": "5"})).is_err());
        assert_eq!(
            kind_field_msg(validate("scan", &json!({"target": "/t", "max_pages": 0}))).2,
            "must be >= 1"
        );
    }

    #[test]
    fn empty_optional_strings_mean_absent() {
        assert_eq!(
            validate("analyze", &json!({"format": ""})).unwrap(),
            json!({})
        );
        assert_eq!(
            validate("search", &json!({"query": ""})).unwrap(),
            json!({})
        );
    }

    #[test]
    fn null_means_absent() {
        // Many agent frameworks send null for an unset optional field.
        assert_eq!(
            validate("search", &json!({"query": null})).unwrap(),
            json!({})
        );
        assert_eq!(
            validate("scan", &json!({"target": "/t", "budget": null})).unwrap(),
            json!({"target": "/t"})
        );
        let (_, f, m) = kind_field_msg(validate("scan", &json!({"target": null})));
        assert_eq!(
            (f.as_deref(), m.as_str()),
            (Some("target"), "missing required argument \"target\"")
        );
    }

    #[test]
    fn arguments_that_are_not_an_object_are_invalid() {
        assert_eq!(validate("search", &Value::Null).unwrap(), json!({}));
        let (_, f, _) = kind_field_msg(validate("search", &json!(["q"])));
        assert_eq!(f.as_deref(), Some("arguments"));
    }

    #[test]
    fn tool_names_are_unique() {
        let mut names: Vec<&str> = TOOLS.iter().map(|t| t.name).collect();
        names.sort_unstable();
        let count = names.len();
        names.dedup();
        assert_eq!(names.len(), count, "duplicate tool name");
    }
}
