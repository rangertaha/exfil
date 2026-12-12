//! Helm charts, rendered with `helm template` so the Kubernetes checks see
//! the manifests the chart would install.
//!
//! A chart's templates are Go templates, not YAML, so they cannot be
//! checked as written. When `helm` is on `PATH`, the chart is rendered (with
//! its default values, offline: `helm template` fetches nothing) from its
//! `Chart.yaml`, and each rendered manifest is reported against the template
//! that produced it. Without `helm`, the chart is reported as not checked.
//!
//! A chart on disk is rendered from its directory. A packaged chart
//! (`web-1.0.0.tgz`), on disk or inside another archive, is written to a
//! temporary file and rendered from there.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};

/// How long one chart may take to render.
const TIMEOUT: Duration = Duration::from_secs(60);

/// The `helm` binary on `PATH`, if there is one.
pub fn find_on_path() -> Option<PathBuf> {
    let names: &[&str] = if cfg!(windows) {
        &["helm.exe", "helm"]
    } else {
        &["helm"]
    };
    std::env::split_paths(&std::env::var_os("PATH")?)
        .flat_map(|dir| names.iter().map(move |n| dir.join(n)))
        .find(|p| p.is_file())
}

/// The chart directory when `path` is a chart's `Chart.yaml` on disk.
pub fn chart_dir(path: &Path) -> Option<&Path> {
    if path.to_string_lossy().contains('!') || !path.is_file() {
        return None;
    }
    let dir = path.parent()?;
    (path.file_name()? == "Chart.yaml").then_some(dir)
}

/// Whether the chart at `dir` is a subchart, vendored under another chart's
/// `charts/`: rendering the parent renders it, so it is not rendered alone.
pub fn is_subchart(dir: &Path) -> bool {
    let Some(charts) = dir.parent() else {
        return false;
    };
    charts.file_name().is_some_and(|n| n == "charts")
        && charts
            .parent()
            .is_some_and(|parent| parent.join("Chart.yaml").is_file())
}

/// Whether `path` is one of a chart's templates on disk: rendering the
/// chart checks it, so it is not checked as written.
pub fn is_template(path: &Path) -> bool {
    path.ancestors().skip(1).any(|dir| {
        dir.file_name().is_some_and(|n| n == "templates")
            && dir
                .parent()
                .is_some_and(|chart| chart.join("Chart.yaml").is_file())
    })
}

/// The chart's directory name in a packaged chart (`web` for an archive
/// holding `web/Chart.yaml`), or `None` when `bytes` isn't one.
pub fn packaged_chart(bytes: &[u8]) -> Option<String> {
    if !bytes.starts_with(&[0x1f, 0x8b]) {
        return None;
    }
    let mut tar = tar::Archive::new(flate2::read::GzDecoder::new(bytes));
    // A chart's Chart.yaml comes first; don't read a large archive through
    // to find out it isn't one.
    for entry in tar.entries().ok()?.take(64) {
        let entry = entry.ok()?;
        let path = entry.path().ok()?.to_string_lossy().into_owned();
        let parts: Vec<&str> = path.trim_start_matches("./").split('/').collect();
        if let [dir, "Chart.yaml"] = parts[..] {
            return Some(dir.to_string());
        }
    }
    None
}

/// `helm template` of a packaged chart's bytes.
pub fn render_package(helm: &Path, bytes: &[u8]) -> Result<String> {
    let mut file = tempfile::Builder::new()
        .prefix("exfil-chart-")
        .suffix(".tgz")
        .tempfile()
        .context("create a temporary file for the chart")?;
    std::io::Write::write_all(&mut file, bytes).context("write the chart")?;
    render(helm, file.path())
}

/// Whether a path inside an archive is a template of a packaged chart:
/// `web-1.0.0.tgz!web/templates/x.yaml`. Rendering the package checks it.
pub fn is_packaged_template(path: &Path) -> bool {
    let path = path.to_string_lossy();
    let Some((container, inner)) = path.rsplit_once('!') else {
        return false;
    };
    let container = container.to_ascii_lowercase();
    if !(container.ends_with(".tgz") || container.ends_with(".tar.gz")) {
        return false;
    }
    let parts: Vec<&str> = inner.split('/').collect();
    // `<chart>/templates/…`, or a subchart's `<chart>/charts/<sub>/templates/…`.
    parts.len() > 2
        && parts
            .windows(2)
            .enumerate()
            .any(|(i, w)| w[1] == "templates" && (i == 0 || parts[i - 1] == "charts"))
}

/// `helm template` of the chart at `dir`: its manifests, as one YAML stream.
pub fn render(helm: &Path, dir: &Path) -> Result<String> {
    let mut child = Command::new(helm)
        .arg("template")
        .arg(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("run {}", helm.display()))?;
    // Read both pipes while waiting, so a chart with large output cannot
    // fill one and stall helm.
    let drain = |pipe: Option<Box<dyn Read + Send>>| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut p) = pipe {
                let _ = p.read_to_end(&mut buf);
            }
            buf
        })
    };
    let stdout = drain(child.stdout.take().map(|p| Box::new(p) as _));
    let stderr = drain(child.stderr.take().map(|p| Box::new(p) as _));
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if started.elapsed() > TIMEOUT {
            let _ = child.kill();
            let _ = child.wait();
            bail!("helm template took longer than {}s", TIMEOUT.as_secs());
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let stdout = stdout.join().unwrap_or_default();
    let stderr = stderr.join().unwrap_or_default();
    if !status.success() {
        let why = String::from_utf8_lossy(&stderr);
        let why: String = why.trim().chars().take(400).collect();
        bail!("helm template failed: {why}");
    }
    String::from_utf8(stdout).context("helm template printed text that is not UTF-8")
}

/// One rendered manifest and the template it came from, relative to the
/// chart directory (`templates/deployment.yaml`).
#[derive(Debug, PartialEq, Eq)]
pub struct Rendered {
    /// The template, relative to the chart directory.
    pub template: String,
    /// The rendered manifest.
    pub text: String,
}

/// Split `helm template` output on its `# Source: <chart>/<path>` comments.
pub fn documents(rendered: &str) -> Vec<Rendered> {
    let mut out: Vec<Rendered> = Vec::new();
    for doc in rendered.split("\n---") {
        let doc = doc.strip_prefix("---").unwrap_or(doc);
        let Some(source) = doc
            .lines()
            .find_map(|l| l.trim().strip_prefix("# Source: "))
        else {
            continue;
        };
        // The first part is the chart's name, which need not be its
        // directory's.
        let template = source
            .split_once('/')
            .map_or(source, |(_, rest)| rest)
            .to_string();
        out.push(Rendered {
            template,
            text: doc.to_string(),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rendered_output_splits_by_source() {
        let out = "---\n# Source: web/templates/sa.yaml\napiVersion: v1\nkind: ServiceAccount\n---\n# Source: web/charts/db/templates/pod.yaml\napiVersion: v1\nkind: Pod\n";
        let docs = documents(out);
        assert_eq!(docs.len(), 2);
        assert_eq!(docs[0].template, "templates/sa.yaml");
        assert!(docs[0].text.contains("ServiceAccount"));
        assert_eq!(docs[1].template, "charts/db/templates/pod.yaml");
        assert!(!docs[1].text.contains("ServiceAccount"));
    }

    #[test]
    fn chart_paths_are_recognised_on_disk_only() {
        let dir = tempfile::tempdir().unwrap();
        let chart = dir.path().join("web");
        std::fs::create_dir_all(chart.join("templates")).unwrap();
        std::fs::create_dir_all(chart.join("charts/db/templates")).unwrap();
        std::fs::write(chart.join("Chart.yaml"), "name: web\n").unwrap();
        std::fs::write(chart.join("charts/db/Chart.yaml"), "name: db\n").unwrap();
        std::fs::write(chart.join("templates/pod.yaml"), "x").unwrap();
        assert_eq!(chart_dir(&chart.join("Chart.yaml")), Some(chart.as_path()));
        assert_eq!(chart_dir(Path::new("charts.zip!web/Chart.yaml")), None);
        assert!(is_template(&chart.join("templates/pod.yaml")));
        assert!(is_template(&chart.join("charts/db/templates/x.yaml")));
        assert!(!is_template(&chart.join("values.yaml")));
        assert!(is_subchart(&chart.join("charts/db")));
        assert!(!is_subchart(&chart));
    }
}
