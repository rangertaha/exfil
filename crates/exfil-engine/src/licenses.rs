//! Licenses for the packages scans recorded, looked up on deps.dev and kept
//! in the catalog, so license checks and the SBOM cover lockfiles that don't
//! record them. Only this step uses the network; scans read the cache.

use std::path::Path;

use anyhow::Result;
use exfil_scan::license::Cache;
use exfil_source::depsdev;
use exfil_store::Store;

pub use depsdev::Looked;

/// The reference that runs [`update`].
pub const REFERENCE: &str = "licenses://deps.dev";

/// Ask deps.dev about every package in `store` the cache in `catalog_dir`
/// hasn't seen, and save what it says. `EXFIL_DEPSDEV_URL` overrides the
/// API's address.
pub async fn update(store: &Store, catalog_dir: &Path) -> Result<Looked> {
    let base = std::env::var("EXFIL_DEPSDEV_URL").unwrap_or_else(|_| depsdev::DEFAULT_BASE.into());
    let mut cache = Cache::load(catalog_dir);
    let mut looked = Looked::default();
    // Saved as it goes, so an interrupted first run over thousands of
    // packages keeps what it already learned.
    for chunk in store.packages().await?.chunks(SAVE_EVERY) {
        let got = depsdev::fill(&mut cache, chunk.to_vec(), &base).await;
        looked.asked += got.asked;
        looked.found += got.found;
        looked.failed += got.failed;
        cache.save(catalog_dir)?;
    }
    Ok(looked)
}

/// Packages looked up between saves of the cache.
const SAVE_EVERY: usize = 200;
