//! Versions nuget.org lists for the `.csproj` requirements scans recorded
//! without a pinned version, kept in the catalog so later scans resolve
//! them offline. Only this step uses the network.

use std::path::Path;

use anyhow::Result;
use exfil_scan::versions::Cache;
use exfil_source::depsdev::Looked;
use exfil_source::nuget;
use exfil_store::Store;

/// The reference that runs [`update`].
pub const REFERENCE: &str = "versions://nuget";

/// Look up every NuGet requirement in `store` the cache in `catalog_dir`
/// hasn't seen, and save what the feed lists. `EXFIL_NUGET_URL` overrides
/// the feed's address.
pub async fn update(store: &Store, catalog_dir: &Path) -> Result<Looked> {
    let base = std::env::var("EXFIL_NUGET_URL").unwrap_or_else(|_| nuget::DEFAULT_BASE.into());
    let mut cache = Cache::load(catalog_dir);
    let looked = nuget::fill(&mut cache, store.requirements().await?, &base).await;
    cache.save(catalog_dir)?;
    Ok(looked)
}
