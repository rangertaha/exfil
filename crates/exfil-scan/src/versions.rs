//! The versions a registry has published, for dependencies a file names
//! without pinning one (NuGet's `1.0.*` or `(1.0,2.0)`). `exfil dataset
//! update versions://nuget` fills it for the requirements scans recorded;
//! scans read it offline.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::Result;
use serde::{Deserialize, Serialize};

use crate::vuln::Ecosystem;

/// Published versions by ecosystem and package.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct Cache {
    /// `<ecosystem>|<normalized name>` to the versions the registry lists.
    by_package: BTreeMap<String, Vec<String>>,
}

impl Cache {
    /// Where the cache lives in the catalog directory.
    pub const FILE: &'static str = "versions/registry.json";

    /// The cache in `catalog_dir`, or an empty one.
    pub fn load(catalog_dir: &Path) -> Self {
        std::fs::read(catalog_dir.join(Self::FILE))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    /// Write the cache to `catalog_dir`, replacing the old one whole.
    pub fn save(&self, catalog_dir: &Path) -> Result<()> {
        let path = catalog_dir.join(Self::FILE);
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec(self)?)?;
        std::fs::rename(&tmp, &path)?;
        Ok(())
    }

    fn key(eco: Ecosystem, name: &str) -> String {
        format!("{}|{}", eco.osv_name(), eco.normalize(name))
    }

    /// What the registry lists for `name`, when it was looked up.
    pub fn get(&self, eco: Ecosystem, name: &str) -> Option<&[String]> {
        self.by_package
            .get(&Self::key(eco, name))
            .map(Vec::as_slice)
    }

    /// Whether `name` was looked up already, found or not.
    pub fn has(&self, eco: Ecosystem, name: &str) -> bool {
        self.by_package.contains_key(&Self::key(eco, name))
    }

    /// Record what the registry lists for `name` (empty when it has none).
    pub fn insert(&mut self, eco: Ecosystem, name: &str, versions: Vec<String>) {
        self.by_package.insert(Self::key(eco, name), versions);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_looked_up_the_way_the_registry_compares_them() {
        let mut c = Cache::default();
        c.insert(Ecosystem::NuGet, "Newtonsoft.Json", vec!["13.0.1".into()]);
        assert_eq!(
            c.get(Ecosystem::NuGet, "newtonsoft.json"),
            Some(&["13.0.1".to_string()][..])
        );
        assert!(!c.has(Ecosystem::NuGet, "Serilog"));
    }
}
