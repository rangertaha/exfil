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
pub mod image;
pub mod netscan;
pub mod proc;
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
/// Lives here, beside the plugins themselves, rather than in the CLI binary:
/// the MCP server writes plugin overrides too, and a registry only the binary
/// could see meant the server had nothing to validate against — it stored
/// whatever it was handed, and an invalid override is silently ignored at read
/// time, which looks exactly like the setting having no effect.
pub const PLUGIN_SCHEMAS: &[exfil_config::PluginSchema] =
    &[netscan::PLUGIN_SCHEMA, web::PLUGIN_SCHEMA];

/// Resolve a setting's effective value: a catalog override, else the config
/// file's `[plugins.<plugin>]` table, else the field's own schema default.
/// Best-effort — a store/config read failure, or a value that fails the
/// field's own validation (e.g. a hand-edited config out of range), just
/// falls through to the next layer rather than erroring, with a warning so
/// an ignored value isn't silently mistaken for one that took effect.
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
