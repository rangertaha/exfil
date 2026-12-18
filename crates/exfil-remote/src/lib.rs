//! Non-interactive remote/local scan sources beyond a plain directory tree.
//!
//! Each of [`ProcessFs`], [`TcpFs`], [`WebFs`], and
//! [`webdriver::WebDriverFs`] implements the engine's
//! [`RemoteFs`](exfil_engine::RemoteFs) trait, so every scanner (secrets,
//! AST, taint, IOC, ClamAV, …) runs on their bytes exactly as on local files.
//! [`netscan`] expands a host/CIDR + port spec into `host:port` targets for
//! [`TcpFs`], and [`target`] resolves a user-typed spec to whichever of these
//! it names, so every front end dispatches a scan the same way.

pub mod browser;
pub mod cloud;
pub mod ftp;
pub mod git;
pub mod image;
pub mod netscan;
pub mod package;
pub mod proc;
pub mod search;
pub mod target;
pub mod tcp;
pub mod web;
pub mod webdriver;
pub use proc::ProcessFs;
pub use target::Target;
pub use tcp::TcpFs;
pub use web::WebFs;

/// Every plugin that publishes a config schema.
///
/// Lives here rather than in the CLI binary so the MCP server can validate
/// the overrides it writes: an invalid one is silently ignored at read time.
pub const PLUGIN_SCHEMAS: &[exfil_config::PluginSchema] = &[
    netscan::PLUGIN_SCHEMA,
    web::PLUGIN_SCHEMA,
    cloud::PLUGIN_SCHEMA,
];

/// Resolve a setting's effective value: a catalog override, else the config
/// file's `[plugins.<plugin>]` table, else the field's own schema default.
/// Best-effort: a store/config read failure, or a value that fails the
/// field's validation (e.g. a hand-edited config out of range), falls through
/// to the next layer with a warning instead of an error.
pub async fn resolve_plugin_setting(
    config: Option<&std::path::Path>,
    plugin: &str,
    field: &exfil_config::FieldSchema,
) -> String {
    if let Ok(catalog) = exfil_engine::setup::open_catalog(config).await {
        if let Ok(Some(v)) = catalog.get_plugin_setting(plugin, field.key).await {
            match field.validate(&v) {
                Ok(normalized) => return normalized,
                Err(e) => eprintln!(
                    "warning: stored {plugin}.{} override {v:?} is invalid ({e}); ignoring",
                    field.key
                ),
            }
        }
    }
    if let Ok(cfg) = exfil_config::load(config) {
        if let Some(v) = cfg.plugin_field(plugin, field.key) {
            match field.validate(&v) {
                Ok(normalized) => return normalized,
                Err(e) => eprintln!(
                    "warning: config [plugins.{plugin}] {}={v:?} is invalid ({e}); ignoring",
                    field.key
                ),
            }
        }
    }
    field.default.to_string()
}

/// A numeric plugin setting, resolved as [`resolve_plugin_setting`] does;
/// `fallback` only when the plugin stops publishing the field at all.
pub async fn plugin_number(
    config: Option<&std::path::Path>,
    plugin: &str,
    key: &str,
    fallback: usize,
) -> usize {
    match find_plugin_field(plugin, key) {
        Some((_, field)) => resolve_plugin_setting(config, plugin, field)
            .await
            .parse()
            .unwrap_or(fallback),
        None => fallback,
    }
}

/// Whether web targets render in a browser unless told otherwise
/// (`[plugins.web] render`).
pub async fn render_by_default(config: Option<&std::path::Path>) -> bool {
    match find_plugin_field("web", "render") {
        Some((_, field)) => resolve_plugin_setting(config, "web", field).await != "false",
        None => true,
    }
}

/// A boolean plugin setting, resolved like [`plugin_number`], or `default`
/// when the plugin has no such field.
pub async fn plugin_bool(
    config: Option<&std::path::Path>,
    plugin: &str,
    key: &str,
    default: bool,
) -> bool {
    match find_plugin_field(plugin, key) {
        Some((_, field)) => match resolve_plugin_setting(config, plugin, field).await.as_str() {
            "true" => true,
            "false" => false,
            _ => default,
        },
        None => default,
    }
}

/// Find a plugin's schema and one of its fields by name.
pub fn find_plugin_field(
    plugin: &str,
    key: &str,
) -> Option<(
    &'static exfil_config::PluginSchema,
    &'static exfil_config::FieldSchema,
)> {
    let schema = PLUGIN_SCHEMAS.iter().find(|p| p.name == plugin)?;
    let field = schema.fields.iter().find(|f| f.key == key)?;
    Some((schema, field))
}
