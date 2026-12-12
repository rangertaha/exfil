//! Just enough XML for the build files the Maven and NuGet parsers read:
//! single-line attributes and elements, and the leaf elements of a document
//! with the path of tags above each one.
//!
//! These files are written by hand or by tools that put one element per
//! line, so this works line by line and never fails. Anything it can't read
//! is left out, and the parsers report what's missing as unparsed.

/// The value of attribute `key` on `line` (key matched case-insensitively,
/// at a name boundary), for single- or double-quoted values. Only the first
/// match on the line is returned.
pub(super) fn attr<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let lower = line.to_ascii_lowercase();
    let key = key.to_ascii_lowercase();
    let mut from = 0;
    while let Some(rel) = lower[from..].find(&key) {
        let at = from + rel;
        let boundary = line[..at]
            .chars()
            .next_back()
            .is_none_or(|c| c.is_whitespace() || c == '<');
        let after = line[at + key.len()..].trim_start();
        if boundary {
            if let Some(rest) = after.strip_prefix('=') {
                let rest = rest.trim_start();
                let quote = rest.chars().next()?;
                if quote == '"' || quote == '\'' {
                    let end = rest[1..].find(quote)?;
                    return Some(&rest[1..1 + end]);
                }
            }
        }
        from = at + key.len();
    }
    None
}

/// The text of a `<tag>…</tag>` element on `line` (tag case-insensitive).
pub(super) fn element<'a>(line: &'a str, tag: &str) -> Option<&'a str> {
    let lower = line.to_ascii_lowercase();
    let tag = tag.to_ascii_lowercase();
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let s = lower.find(&open)? + open.len();
    let e = lower[s..].find(&close)? + s;
    Some(line[s..e].trim())
}

/// An element that holds text, not other elements.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Leaf {
    /// Tag names from the root down to this element.
    pub path: Vec<String>,
    /// A distinct number for each element on the path, so two sibling
    /// `<dependency>` blocks can be told apart.
    pub ids: Vec<usize>,
    /// The element's text, trimmed.
    pub text: String,
    /// 1-based line it opens on.
    pub line: u32,
}

impl Leaf {
    /// The tag of the element `up` levels above this one (0 is this one).
    pub fn ancestor(&self, up: usize) -> Option<&str> {
        let i = self.path.len().checked_sub(up + 1)?;
        Some(&self.path[i])
    }

    /// The id of the element `up` levels above this one.
    pub fn ancestor_id(&self, up: usize) -> Option<usize> {
        let i = self.ids.len().checked_sub(up + 1)?;
        Some(self.ids[i])
    }

    /// Whether `tag` is anywhere on the path.
    pub fn under(&self, tag: &str) -> bool {
        self.path.iter().any(|t| t == tag)
    }
}

/// Every leaf element in `content`, in document order. Comments, processing
/// instructions and CDATA markers are skipped; namespace prefixes are kept.
pub(super) fn leaves(content: &str) -> Vec<Leaf> {
    let mut out = Vec::new();
    let mut path: Vec<String> = Vec::new();
    let mut ids: Vec<usize> = Vec::new();
    let mut next_id = 0usize;
    // Text since the last tag, and the line the innermost element opened on.
    let mut text = String::new();
    let mut opened_at = 0u32;
    let mut has_child = false;
    let mut in_comment = false;

    let line_starts: Vec<usize> = std::iter::once(0)
        .chain(content.match_indices('\n').map(|(i, _)| i + 1))
        .collect();
    let line_of = |pos: usize| line_starts.partition_point(|&s| s <= pos) as u32;

    let mut i = 0;
    let b = content.as_bytes();
    while i < b.len() {
        if in_comment {
            match content[i..].find("-->") {
                Some(end) => {
                    i += end + 3;
                    in_comment = false;
                    continue;
                }
                None => break,
            }
        }
        if b[i] != b'<' {
            let end = content[i..].find('<').map_or(content.len(), |e| i + e);
            text.push_str(&content[i..end]);
            i = end;
            continue;
        }
        let rest = &content[i..];
        if rest.starts_with("<!--") {
            in_comment = true;
            i += 4;
            continue;
        }
        let Some(close) = rest.find('>') else { break };
        let tag = &rest[1..close];
        let at = i;
        i += close + 1;
        if tag.starts_with('?') || tag.starts_with('!') {
            continue;
        }
        if let Some(name) = tag.strip_prefix('/') {
            let name = name.trim();
            if path.last().is_some_and(|t| t == name) {
                if !has_child {
                    out.push(Leaf {
                        path: path.clone(),
                        ids: ids.clone(),
                        text: text.trim().to_string(),
                        line: opened_at,
                    });
                }
                path.pop();
                ids.pop();
                has_child = true;
            }
            text.clear();
            continue;
        }
        let self_closing = tag.ends_with('/');
        let name = tag
            .trim_end_matches('/')
            .split(|c: char| c.is_whitespace())
            .next()
            .unwrap_or_default();
        if name.is_empty() {
            continue;
        }
        if self_closing {
            has_child = true;
            continue;
        }
        path.push(name.to_string());
        ids.push(next_id);
        next_id += 1;
        opened_at = line_of(at);
        has_child = false;
        text.clear();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leaves_carry_their_path_line_and_parent() {
        let doc = "<?xml version=\"1.0\"?>\n<project>\n  <!-- a <comment> -->\n  \
                   <a>\n    <b> one </b>\n    <c/>\n  </a>\n  <a><b>two</b></a>\n</project>\n";
        let l = leaves(doc);
        assert_eq!(l.len(), 2);
        assert_eq!(l[0].path, ["project", "a", "b"]);
        assert_eq!((l[0].text.as_str(), l[0].line), ("one", 5));
        assert_eq!((l[1].text.as_str(), l[1].line), ("two", 8));
        assert_ne!(l[0].ancestor_id(1), l[1].ancestor_id(1));
        assert_eq!(l[1].ancestor(1), Some("a"));
        assert!(l[1].under("project"));
    }

    #[test]
    fn attributes_and_elements_on_one_line() {
        let line = r#"<PackageReference Include="Newtonsoft.Json" Version='13.0.1' />"#;
        assert_eq!(attr(line, "include"), Some("Newtonsoft.Json"));
        assert_eq!(attr(line, "Version"), Some("13.0.1"));
        assert_eq!(attr(line, "sion"), None);
        assert_eq!(element("<Version> 1.2 </Version>", "version"), Some("1.2"));
    }
}
