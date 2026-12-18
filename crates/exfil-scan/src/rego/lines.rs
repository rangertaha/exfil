//! Source lines for every object in a YAML (or JSON) input, the way Trivy's
//! parsers give them: each object gets `__defsec_metadata` with its
//! `startline` and `endline`. A check that calls `result.new(msg, obj)` is
//! then reported at `obj`'s line, such as the one container that runs
//! privileged, not at the top of the manifest.

use saphyr_parser::{Event, Parser, Span, StrInput};
use serde_json::{json, Value as Json};

/// One step into a YAML node.
#[derive(Debug, Clone, PartialEq)]
enum Step {
    Key(String),
    Index(usize),
    /// A complex key, which no JSON path can name.
    Unnamed,
}

/// Add `__defsec_metadata` to every object in `value` that `text` (its
/// source, starting on line `first_line`) shows a place for. Objects that
/// already carry one keep it. Does nothing when `text` doesn't parse.
pub fn stamp(value: &mut Json, text: &str, first_line: u32) {
    let Some(spans) = spans(text) else {
        return;
    };
    let offset = first_line.saturating_sub(1);
    for (path, start, end) in spans {
        if let Some(Json::Object(obj)) = lookup(value, &path) {
            obj.entry("__defsec_metadata")
                .or_insert_with(|| json!({ "startline": start + offset, "endline": end + offset }));
        }
    }
}

fn lookup<'a>(value: &'a mut Json, path: &[Step]) -> Option<&'a mut Json> {
    let mut at = value;
    for step in path {
        at = match step {
            Step::Key(k) => at.get_mut(k)?,
            Step::Index(i) => at.get_mut(*i)?,
            Step::Unnamed => return None,
        };
    }
    Some(at)
}

/// The first and last line of each mapping in the first document of `text`,
/// by path.
fn spans(text: &str) -> Option<Vec<(Vec<Step>, u32, u32)>> {
    let mut events = Parser::new_from_str(text);
    // Up to the document's first node.
    let (first, span) = loop {
        match events.next()?.ok()? {
            (Event::StreamStart | Event::DocumentStart(_) | Event::Nothing, _) => {}
            (Event::StreamEnd | Event::DocumentEnd, _) => return Some(Vec::new()),
            other => break other,
        }
    };
    let mut walk = Walk {
        events: &mut events,
        path: Vec::new(),
        out: Vec::new(),
    };
    walk.node(first, span)?;
    Some(walk.out)
}

struct Walk<'p, 'i> {
    events: &'p mut Parser<'i, StrInput<'i>>,
    path: Vec<Step>,
    out: Vec<(Vec<Step>, u32, u32)>,
}

impl<'i> Walk<'_, 'i> {
    fn next(&mut self) -> Option<(Event<'i>, Span)> {
        self.events.next()?.ok()
    }

    /// Walk the node that starts with `event`. Returns the last line it
    /// covers, or `None` when the YAML is broken.
    fn node(&mut self, event: Event<'i>, span: Span) -> Option<u32> {
        let line = |s: &Span| s.start.line() as u32;
        match event {
            Event::Scalar(..) => Some(last_line(&span)),
            Event::Alias(_) => Some(line(&span)),
            Event::SequenceStart(..) => {
                let mut last = line(&span);
                for i in 0.. {
                    let (e, s) = self.next()?;
                    if matches!(e, Event::SequenceEnd) {
                        break;
                    }
                    self.path.push(Step::Index(i));
                    last = self.node(e, s)?.max(last);
                    self.path.pop();
                }
                Some(last)
            }
            Event::MappingStart(..) => {
                let start = line(&span);
                let mut last = start;
                loop {
                    let (e, s) = self.next()?;
                    let key = match e {
                        Event::MappingEnd => break,
                        Event::Scalar(ref k, ..) => {
                            let k = Step::Key(k.to_string());
                            last = last_line(&s).max(last);
                            k
                        }
                        // A sequence or mapping as a key: walk past it.
                        other => {
                            self.path.push(Step::Unnamed);
                            last = self.node(other, s)?.max(last);
                            self.path.pop();
                            Step::Unnamed
                        }
                    };
                    let (e, s) = self.next()?;
                    self.path.push(key);
                    last = self.node(e, s)?.max(last);
                    self.path.pop();
                }
                self.out.push((self.path.clone(), start, last));
                Some(last)
            }
            _ => None,
        }
    }
}

/// The last line a node's span reaches. A span that ends at the start of a
/// line (a block scalar takes its line break) ends on the line before.
fn last_line(span: &Span) -> u32 {
    let (start, end) = (span.start.line(), span.end.line());
    let end = if end > start && span.end.col() == 0 {
        end - 1
    } else {
        end
    };
    end.max(start) as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    const POD: &str = "\
apiVersion: v1
kind: Pod
metadata:
  name: web
spec:
  containers:
    - name: app
      image: nginx
      securityContext:
        privileged: true
    - name: sidecar
      image: busybox
";

    #[test]
    fn every_object_gets_its_lines() {
        let mut v: Json = yaml_serde::from_str(POD).unwrap();
        stamp(&mut v, POD, 1);
        let at = |p: &str| {
            let m = &v.pointer(p).unwrap()["__defsec_metadata"];
            (
                m["startline"].as_u64().unwrap(),
                m["endline"].as_u64().unwrap(),
            )
        };
        assert_eq!(at(""), (1, 12));
        assert_eq!(at("/metadata"), (4, 4));
        assert_eq!(at("/spec/containers/0"), (7, 10));
        assert_eq!(at("/spec/containers/0/securityContext"), (10, 10));
        assert_eq!(at("/spec/containers/1"), (11, 12));
    }

    #[test]
    fn lines_are_offset_to_where_the_document_starts() {
        let mut v: Json = yaml_serde::from_str(POD).unwrap();
        stamp(&mut v, POD, 21);
        assert_eq!(
            v.pointer("/spec/containers/1/__defsec_metadata/startline"),
            Some(&json!(31))
        );
    }

    #[test]
    fn existing_metadata_and_flow_style_are_handled() {
        let text = "a: {b: 1, c: [ {d: 2} ]}\ne:\n  f: |\n    x\n    y\n";
        let mut v: Json = yaml_serde::from_str(text).unwrap();
        v["a"]["__defsec_metadata"] = json!({"startline": 99, "endline": 99});
        stamp(&mut v, text, 1);
        assert_eq!(v["a"]["__defsec_metadata"]["startline"], 99);
        assert_eq!(v["a"]["c"][0]["__defsec_metadata"]["startline"], 1);
        assert_eq!(
            v["e"]["__defsec_metadata"],
            json!({"startline": 3, "endline": 5})
        );
    }

    #[test]
    fn broken_yaml_changes_nothing() {
        let mut v = json!({"a": {"b": 1}});
        stamp(&mut v, "a: [unclosed\n", 1);
        assert_eq!(v, json!({"a": {"b": 1}}));
    }
}
