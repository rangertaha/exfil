//! Debian's security tracker, for what OSV's Debian data leaves out: CVEs
//! still open in a release, and `TEMP-` issues that have no CVE yet. OSV only
//! carries Debian's advisories and fixed CVEs.
//!
//! <https://security-tracker.debian.org/tracker/data/json>

use std::collections::HashMap;
use std::io::{Read, Seek, Write};
use std::path::Path;

use anyhow::{Context, Result};
use exfil_core::Severity;
use exfil_scan::vuln::tracker::{write_tracker, State, TrackerEntry, TrackerIndex, TrackerIssue};
use exfil_scan::vuln::{os_key, Ecosystem, IndexMeta};
use serde::Deserialize;

/// The tracker's JSON export.
pub const TRACKER_URL: &str = "https://security-tracker.debian.org/tracker/data/json";

/// Longest title kept from an issue's description.
const TITLE_CHARS: usize = 160;

#[derive(Deserialize)]
struct Issue {
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    releases: HashMap<String, Release>,
}

#[derive(Deserialize)]
struct Release {
    #[serde(default)]
    status: String,
    #[serde(default)]
    fixed_version: Option<String>,
    #[serde(default)]
    urgency: Option<String>,
    #[serde(default)]
    nodsa_reason: Option<String>,
}

/// The release number OSV keys Debian data by, for a codename. `sid` has no
/// number and no image claims it.
fn release_number(codename: &str) -> Option<&'static str> {
    Some(match codename {
        "buster" => "10",
        "bullseye" => "11",
        "bookworm" => "12",
        "trixie" => "13",
        "forky" => "14",
        "duke" => "15",
        _ => return None,
    })
}

/// Debian's urgency as a severity. "not yet assigned" and "end-of-life" say
/// nothing about it.
fn urgency(label: &str) -> Option<Severity> {
    match label.trim() {
        "unimportant" | "low" => Some(Severity::Low),
        "medium" => Some(Severity::Medium),
        "high" => Some(Severity::High),
        _ => None,
    }
}

/// The first line of a description, cut to a title.
fn title(description: &str) -> String {
    let line = description.lines().next().unwrap_or("").trim();
    match line.char_indices().nth(TITLE_CHARS) {
        Some((at, _)) => format!("{}\u{2026}", &line[..at]),
        None => line.to_string(),
    }
}

/// The entry for one issue in one release, or `None` when there's nothing
/// OSV lacks: a resolved CVE is in OSV already, and a fix of `0` means the
/// release was never affected.
fn entry(id: &str, rel: &Release) -> Option<TrackerEntry> {
    let temp = id.starts_with("TEMP-");
    if !temp && !id.starts_with("CVE-") {
        return None;
    }
    let urgency_label = rel.urgency.as_deref().unwrap_or("");
    let (state, fixed) = match rel.status.as_str() {
        "resolved" if temp => {
            let v = rel.fixed_version.as_deref()?.trim();
            if v.is_empty() || v == "0" {
                return None;
            }
            (State::Fixed, Some(v.to_string()))
        }
        "open" | "undetermined" => {
            let state = if urgency_label == "end-of-life" {
                State::OutOfSupport
            } else {
                match rel.nodsa_reason.as_deref().map(str::trim) {
                    Some("ignored") => State::WillNotFix,
                    Some("postponed") => State::FixDeferred,
                    _ => State::Affected,
                }
            };
            (state, None)
        }
        _ => return None,
    };
    Some(TrackerEntry {
        id: id.to_string(),
        state,
        fixed,
        severity: urgency(urgency_label),
    })
}

/// Build the tracker index from the JSON export: source package, then issue
/// id, then release.
pub fn index_from_json<R: Read>(reader: R) -> Result<TrackerIndex> {
    let doc: HashMap<String, HashMap<String, Issue>> =
        serde_json::from_reader(reader).context("not Debian's security tracker JSON")?;
    let mut index = TrackerIndex::new(Ecosystem::Debian);
    for (source, issues) in &doc {
        let name = Ecosystem::Debian.normalize(source);
        for (id, issue) in issues {
            for (codename, rel) in &issue.releases {
                let Some(number) = release_number(codename) else {
                    continue;
                };
                let Some(e) = entry(id, rel) else {
                    continue;
                };
                index
                    .issues
                    .entry(id.clone())
                    .or_insert_with(|| TrackerIssue {
                        title: issue.description.as_deref().map(title).unwrap_or_default(),
                        ..Default::default()
                    });
                index
                    .by_package
                    .entry(os_key(number, &name))
                    .or_default()
                    .push(e);
            }
        }
    }
    // The tracker always has open issues; an export with none is broken and
    // would replace working data with data that says nothing is open.
    anyhow::ensure!(
        !index.by_package.is_empty(),
        "Debian's tracker export has no open issues; keeping the existing data"
    );
    for list in index.by_package.values_mut() {
        list.sort_by(|a, b| a.id.cmp(&b.id));
    }
    Ok(index)
}

/// Download the tracker export from `url` and write its index into `dir`
/// (the catalog's `tracker/`).
pub async fn update_from(url: &str, dir: &Path) -> Result<IndexMeta> {
    let client = crate::http::client_with_deadline(std::time::Duration::from_secs(30 * 60))?;
    let response = crate::http::get(&client, url).await?;
    std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    let mut file = tempfile::tempfile_in(dir).context("create download file")?;
    crate::http::stream_capped(
        response,
        crate::http::MAX_DATASET,
        "Debian tracker download",
        |chunk| {
            file.write_all(chunk)
                .context("write Debian tracker download")
        },
    )
    .await?;
    file.rewind().context("rewind Debian tracker download")?;
    let index = tokio::task::spawn_blocking(move || index_from_json(std::io::BufReader::new(file)))
        .await
        .context("index Debian tracker")??;
    let meta = IndexMeta {
        ecosystem: Ecosystem::Debian.osv_name().to_string(),
        downloaded_unix: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
        advisories: index.entries(),
    };
    write_tracker(dir, &index, &meta)?;
    Ok(meta)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TRACKER: &str = r#"{
      "openssl": {
        "CVE-2025-0001": {"description": "openssl: flaw in X\nmore text", "releases": {
          "bookworm": {"status": "open", "urgency": "low", "nodsa": "Minor issue", "nodsa_reason": "postponed"},
          "trixie": {"status": "resolved", "fixed_version": "3.5.1-1", "urgency": "low"},
          "sid": {"status": "open", "urgency": "low"}}},
        "CVE-2025-0002": {"description": "openssl: other", "releases": {
          "bookworm": {"status": "open", "urgency": "end-of-life"}}}
      },
      "aide": {
        "TEMP-0000000-1E0E6D": {"releases": {
          "bookworm": {"status": "resolved", "fixed_version": "0.18.3-1+deb12u5", "urgency": "not yet assigned"},
          "trixie": {"status": "resolved", "fixed_version": "0", "urgency": "not yet assigned"},
          "forky": {"status": "open", "urgency": "unimportant"}}}
      }
    }"#;

    #[test]
    fn open_issues_and_temp_entries_are_kept_per_release() {
        let index = index_from_json(TRACKER.as_bytes()).unwrap();
        let mut keys: Vec<&String> = index.by_package.keys().collect();
        keys.sort();
        // Trixie's openssl is fixed (OSV has that), sid has no number, and
        // trixie's aide was never affected.
        assert_eq!(keys, vec!["12|aide", "12|openssl", "14|aide"]);

        let ssl = &index.by_package["12|openssl"];
        assert_eq!(ssl.len(), 2);
        assert_eq!(ssl[0].state, State::FixDeferred);
        assert_eq!(ssl[0].severity, Some(Severity::Low));
        assert_eq!(ssl[1].state, State::OutOfSupport);
        assert_eq!(index.issues["CVE-2025-0001"].title, "openssl: flaw in X");

        let aide = &index.by_package["12|aide"][0];
        assert_eq!(aide.state, State::Fixed);
        assert_eq!(aide.fixed.as_deref(), Some("0.18.3-1+deb12u5"));
        assert_eq!(index.by_package["14|aide"][0].severity, Some(Severity::Low));
    }

    #[test]
    fn an_export_with_nothing_open_is_refused() {
        assert!(index_from_json(&b"{}"[..]).is_err());
        assert!(index_from_json(&b"[1]"[..]).is_err());
    }
}
