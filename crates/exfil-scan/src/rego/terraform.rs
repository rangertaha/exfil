//! Terraform (`.tf`) files as Rego input, in the shape conftest gives them:
//! `input.resource.aws_s3_bucket.logs.acl`.
//!
//! - A labeled block nests under its type and each label
//!   (`resource "aws_s3_bucket" "logs"` is `resource.aws_s3_bucket.logs`).
//!   When two blocks have the same labels (two `provider "aws"` blocks with
//!   different aliases), the first is kept.
//! - Unlabeled top-level blocks (`terraform`, `locals`) are one object each,
//!   merged when they repeat.
//! - A block nested in another is always a list under its type
//!   (`ingress: [{..}, {..}]`), however many there are, so a check never has
//!   to ask which. A labeled nested block (`dynamic "ingress"`) keeps its
//!   labels in `__labels`.
//! - Literal values are JSON values. `jsonencode(x)` is `x`. Anything that
//!   needs Terraform to evaluate it (`var.x`, `aws_kms_key.k.arn`, a
//!   conditional) is its source text as a string, `"${var.x}"`, so a check
//!   that compares against a literal does not match it: an unknown value is
//!   not reported.
//! - Every block object carries `__defsec_metadata` with its lines and the
//!   lines of each of its attributes, which `result.new` reads.
//!
//! Each file is checked on its own: a variable's default in `variables.tf`
//! is not substituted into `main.tf`, and modules are not followed.

use hcl_edit::expr::{Expression, ObjectKey};
use hcl_edit::structure::{Block, BlockLabel, Body};
use hcl_edit::Span;
use serde_json::{json, Map, Value as Json};

/// The file as Rego input, or `None` when it is not valid HCL.
pub fn input(text: &str) -> Option<Json> {
    let body = hcl_edit::parser::parse_body(text).ok()?;
    let lines = Lines::new(text);
    let mut root = Map::new();
    for block in body.blocks() {
        let value = block_value(block, &lines);
        let key = block.ident.as_str().to_string();
        let labels: Vec<&str> = block.labels.iter().map(label).collect();
        if labels.is_empty() {
            let slot = root.entry(key).or_insert_with(|| json!({}));
            if let (Some(slot), Json::Object(value)) = (slot.as_object_mut(), value) {
                for (k, v) in value {
                    slot.entry(k).or_insert(v);
                }
            }
            continue;
        }
        let mut at = root.entry(key).or_insert_with(|| json!({}));
        for (i, l) in labels.iter().enumerate() {
            let Some(obj) = at.as_object_mut() else {
                break;
            };
            if i + 1 == labels.len() {
                obj.entry(l.to_string()).or_insert(value);
                break;
            }
            at = obj.entry(l.to_string()).or_insert_with(|| json!({}));
        }
    }
    Some(Json::Object(root))
}

fn label(l: &BlockLabel) -> &str {
    match l {
        BlockLabel::Ident(i) => i.as_str(),
        BlockLabel::String(s) => s.as_str(),
    }
}

/// A block's body as an object, nested blocks as lists under their type.
fn block_value(block: &Block, lines: &Lines) -> Json {
    let mut out = body_value(&block.body, lines);
    let (start, end) = lines.range(block.span());
    if let Some(meta) = out
        .get_mut("__defsec_metadata")
        .and_then(Json::as_object_mut)
    {
        meta.insert("startline".into(), json!(start));
        meta.insert("endline".into(), json!(end));
    }
    if !block.labels.is_empty() {
        let labels: Vec<&str> = block.labels.iter().map(label).collect();
        out["__labels"] = json!(labels);
    }
    out
}

fn body_value(body: &Body, lines: &Lines) -> Json {
    let mut out = Map::new();
    let mut attr_lines = Map::new();
    for attr in body.attributes() {
        let key = attr.key.as_str().to_string();
        let (start, end) = lines.range(attr.span());
        attr_lines.insert(key.clone(), json!({"startline": start, "endline": end}));
        out.insert(key, expr_value(&attr.value));
    }
    for block in body.blocks() {
        let list = out
            .entry(block.ident.as_str().to_string())
            .or_insert_with(|| json!([]));
        if let Some(list) = list.as_array_mut() {
            list.push(block_value(block, lines));
        }
    }
    out.insert(
        "__defsec_metadata".into(),
        json!({"startline": 0, "endline": 0, "attributes": attr_lines}),
    );
    Json::Object(out)
}

fn expr_value(e: &Expression) -> Json {
    match e {
        Expression::Null(_) => Json::Null,
        Expression::Bool(b) => json!(*b.value()),
        Expression::Number(n) => {
            let text = n.value().to_string();
            text.parse::<serde_json::Number>()
                .map(Json::Number)
                .unwrap_or(Json::String(text))
        }
        Expression::String(s) => json!(s.as_str()),
        Expression::Array(a) => Json::Array(a.iter().map(expr_value).collect()),
        Expression::Object(o) => {
            let mut out = Map::new();
            for (k, v) in o.iter() {
                let key = match k {
                    ObjectKey::Ident(i) => i.as_str().to_string(),
                    ObjectKey::Expression(Expression::String(s)) => s.as_str().to_string(),
                    ObjectKey::Expression(other) => unknown(other),
                };
                out.insert(key, expr_value(v.expr()));
            }
            Json::Object(out)
        }
        Expression::Parenthesis(p) => expr_value(p.inner()),
        Expression::StringTemplate(_) => {
            // Its source, quotes off: `"logs-${var.env}"` → `logs-${var.env}`.
            let text = e.to_string();
            let text = text.trim();
            let text = text
                .strip_prefix('"')
                .and_then(|t| t.strip_suffix('"'))
                .unwrap_or(text);
            json!(text)
        }
        Expression::HeredocTemplate(h) => json!(h.template.to_string()),
        Expression::FuncCall(f)
            if f.name.namespace.is_empty()
                && f.name.name.as_str() == "jsonencode"
                && f.args.len() == 1 =>
        {
            f.args.get(0).map_or(Json::Null, expr_value)
        }
        other => json!(unknown(other)),
    }
}

/// What Terraform would have to evaluate, as `${source}`.
fn unknown(e: &Expression) -> String {
    format!("${{{}}}", e.to_string().trim())
}

/// Byte offsets to 1-based line numbers.
struct Lines(Vec<usize>);

impl Lines {
    fn new(text: &str) -> Self {
        let mut starts = vec![0];
        starts.extend(text.match_indices('\n').map(|(i, _)| i + 1));
        Self(starts)
    }

    fn line(&self, offset: usize) -> u32 {
        let i = self.0.partition_point(|&s| s <= offset);
        u32::try_from(i.max(1)).unwrap_or(u32::MAX)
    }

    /// The first and last lines of a span (`0, 0` without one).
    fn range(&self, span: Option<std::ops::Range<usize>>) -> (u32, u32) {
        match span {
            Some(r) => {
                let start = self.line(r.start);
                let end = self.line(r.end.saturating_sub(1).max(r.start));
                (start, end)
            }
            None => (0, 0),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAIN: &str = r#"terraform {
  required_version = ">= 1.5"
}

resource "aws_s3_bucket" "logs" {
  bucket = "logs-${var.env}"
  acl    = "public-read"
  tags = {
    team = "platform"
  }
}

resource "aws_security_group" "web" {
  name = "web"
  ingress {
    from_port   = 22
    to_port     = 22
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    from_port   = 443
    to_port     = 443
    cidr_blocks = [var.office]
  }
}

resource "aws_iam_policy" "admin" {
  policy = jsonencode({
    Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
  })
}

locals {
  env = "prod"
}
"#;

    #[test]
    fn blocks_nest_under_their_labels_with_their_lines() {
        let v = input(MAIN).unwrap();
        let logs = &v["resource"]["aws_s3_bucket"]["logs"];
        assert_eq!(logs["acl"], "public-read");
        assert_eq!(logs["bucket"], "logs-${var.env}");
        assert_eq!(logs["tags"]["team"], "platform");
        assert_eq!(logs["__defsec_metadata"]["startline"], 5);
        assert_eq!(logs["__defsec_metadata"]["endline"], 11);
        assert_eq!(
            logs["__defsec_metadata"]["attributes"]["acl"]["startline"],
            7
        );
        assert_eq!(v["terraform"]["required_version"], ">= 1.5");
        assert_eq!(v["locals"]["env"], "prod");
    }

    #[test]
    fn nested_blocks_are_lists_and_references_are_unknown_text() {
        let v = input(MAIN).unwrap();
        let ingress = v["resource"]["aws_security_group"]["web"]["ingress"]
            .as_array()
            .unwrap();
        assert_eq!(ingress.len(), 2);
        assert_eq!(ingress[0]["from_port"], 22);
        assert_eq!(ingress[0]["cidr_blocks"][0], "0.0.0.0/0");
        assert_eq!(ingress[0]["__defsec_metadata"]["startline"], 15);
        assert_eq!(ingress[1]["cidr_blocks"][0], "${var.office}");
    }

    #[test]
    fn jsonencode_is_its_argument() {
        let v = input(MAIN).unwrap();
        let policy = &v["resource"]["aws_iam_policy"]["admin"]["policy"];
        assert_eq!(policy["Statement"][0]["Action"], "*");
    }

    #[test]
    fn one_nested_block_is_still_a_list() {
        let v = input("resource \"aws_instance\" \"a\" {\n  root_block_device {\n    encrypted = false\n  }\n}\n").unwrap();
        let dev = &v["resource"]["aws_instance"]["a"]["root_block_device"];
        assert_eq!(dev[0]["encrypted"], false);
    }

    #[test]
    fn a_repeated_label_keeps_the_first_block() {
        let v = input("provider \"aws\" {\n  region = \"us-east-1\"\n}\nprovider \"aws\" {\n  alias  = \"eu\"\n  region = \"eu-west-1\"\n}\n").unwrap();
        assert_eq!(v["provider"]["aws"]["region"], "us-east-1");
    }

    #[test]
    fn text_that_is_not_hcl_is_none() {
        assert!(input("resource \"x\" {\n  a = \n").is_none());
    }
}
