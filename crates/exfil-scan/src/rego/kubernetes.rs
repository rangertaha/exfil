//! Kubernetes manifests as the inputs Trivy's Kubernetes checks read: each
//! YAML document that names an `apiVersion` and a `kind`, on its own.

use serde_json::Value;

/// One manifest and the line its document starts on.
#[derive(Debug, Clone, PartialEq)]
pub struct Manifest {
    /// The 1-based line the document's content starts on.
    pub line: u32,
    /// The document, as the check's `input`.
    pub value: Value,
    /// The document's source.
    pub text: String,
}

/// The Kubernetes documents in `text`. A document that does not parse (a
/// Helm template, say) or is not a Kubernetes object is skipped.
pub fn manifests(text: &str) -> Vec<Manifest> {
    documents(text)
        .into_iter()
        .filter_map(|(line, doc)| {
            let value: Value = yaml_serde::from_str(&doc).ok()?;
            let named = |k: &str| {
                value
                    .get(k)
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.is_empty())
            };
            (named("apiVersion") && named("kind")).then_some(Manifest {
                line,
                value,
                text: doc,
            })
        })
        .collect()
}

/// The documents of a YAML stream, each with the line its content starts
/// on: split at `---` lines, leading comments and blank lines skipped.
fn documents(text: &str) -> Vec<(u32, String)> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut start: Option<u32> = None;
    let mut flush = |cur: &mut String, start: &mut Option<u32>| {
        if let Some(line) = start.take() {
            out.push((line, std::mem::take(cur)));
        }
        cur.clear();
    };
    for (i, line) in text.lines().enumerate() {
        let trimmed = line.trim_end();
        if trimmed == "---" || trimmed.starts_with("--- ") || trimmed == "..." {
            flush(&mut cur, &mut start);
            continue;
        }
        let content = line.trim_start();
        if start.is_none() && (content.is_empty() || content.starts_with('#')) {
            continue;
        }
        start.get_or_insert(i as u32 + 1);
        cur.push_str(line);
        cur.push('\n');
    }
    flush(&mut cur, &mut start);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_kubernetes_document_is_its_own_input() {
        let text = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: a\n---\nnot: kubernetes\n---\n# a comment\napiVersion: v1\nkind: ConfigMap\n";
        let found = manifests(text);
        assert_eq!(found.len(), 2, "{found:?}");
        assert_eq!(found[0].line, 1);
        assert_eq!(found[0].value["kind"], "Pod");
        assert_eq!(found[1].line, 9, "after the leading comment");
        assert_eq!(found[1].value["kind"], "ConfigMap");
    }

    #[test]
    fn a_template_that_is_not_yaml_is_skipped() {
        let text = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: {{ .Values.name }\n";
        assert!(manifests(text).is_empty());
        assert!(manifests("key: [unclosed\n").is_empty());
    }
}
