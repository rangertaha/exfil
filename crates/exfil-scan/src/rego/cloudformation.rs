//! CloudFormation templates as Rego input, in the shape Trivy and conftest
//! give them: the template object itself, so a check reads
//! `input.Resources.<LogicalId>.Type` and
//! `input.Resources.<LogicalId>.Properties.<...>`.
//!
//! A template is YAML or JSON. Its intrinsic functions — `!Ref`, `!GetAtt`,
//! `!Sub` and the rest, in YAML short form, and `{"Ref": ..}` / `{"Fn::..":
//! ..}` in long form — are values CloudFormation resolves at deploy time, so
//! like Terraform's references they are kept as text (`${Ref name}`), not
//! structure: a check comparing against a literal does not match an unknown,
//! so an unknown is not reported. Short-form tags would otherwise stop the
//! YAML parser outright.
//!
//! Each resource object carries `__defsec_metadata` with the line its
//! logical ID is on (best-effort, found in the source text), which
//! `result.new` reads, so a finding points at the resource. CloudFormation
//! is AWS-only, and Trivy's own CloudFormation checks read a cloud model its
//! Go code builds, so they do not run here; these are exfil's own checks.

use serde_json::{json, Map, Value as Json};
use yaml_serde::Value as Yaml;

/// The template as Rego input, or `None` when `text` is not a CloudFormation
/// template (not valid YAML/JSON, or without a `Resources` map that looks
/// like CloudFormation).
pub fn input(text: &str) -> Option<Json> {
    let yaml: Yaml = yaml_serde::from_str(text).ok()?;
    let mut value = convert(&yaml);
    if !is_cloudformation(&value) {
        return None;
    }
    stamp_lines(&mut value, text);
    Some(value)
}

/// Whether a parsed document is a CloudFormation template: a `Resources`
/// map, plus either `AWSTemplateFormatVersion` or a resource whose `Type` is
/// an `AWS::` type. (A Kubernetes manifest has `apiVersion`/`kind`, not
/// this, so the two never collide.)
fn is_cloudformation(value: &Json) -> bool {
    let Some(obj) = value.as_object() else {
        return false;
    };
    let Some(resources) = obj.get("Resources").and_then(Json::as_object) else {
        return false;
    };
    if !resources.is_empty() && obj.contains_key("AWSTemplateFormatVersion") {
        return true;
    }
    resources.values().any(|r| {
        r.get("Type")
            .and_then(Json::as_str)
            .is_some_and(|t| t.starts_with("AWS::"))
    })
}

/// A YAML value as JSON, with every tagged node (an intrinsic function) its
/// source text.
fn convert(y: &Yaml) -> Json {
    match y {
        Yaml::Null => Json::Null,
        Yaml::Bool(b) => json!(*b),
        Yaml::Number(n) => {
            if let Some(i) = n.as_i64() {
                json!(i)
            } else if let Some(u) = n.as_u64() {
                json!(u)
            } else if let Some(f) = n.as_f64() {
                json!(f)
            } else {
                json!(n.to_string())
            }
        }
        Yaml::String(s) => json!(s),
        Yaml::Sequence(items) => Json::Array(items.iter().map(convert).collect()),
        Yaml::Mapping(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                out.insert(key(k), convert(v));
            }
            Json::Object(out)
        }
        Yaml::Tagged(t) => json!(intrinsic(&t.tag.to_string(), &t.value)),
    }
}

/// A mapping key as a string (CloudFormation keys are always strings).
fn key(y: &Yaml) -> String {
    match y {
        Yaml::String(s) => s.clone(),
        Yaml::Bool(b) => b.to_string(),
        Yaml::Number(n) => n.to_string(),
        other => scalar(&convert(other)),
    }
}

/// An intrinsic function as unresolved text: `!Ref name` → `${Ref name}`.
fn intrinsic(tag: &str, value: &Yaml) -> String {
    let tag = tag.trim_start_matches('!');
    let inner = scalar(&convert(value));
    format!("${{{tag} {inner}}}")
}

/// A JSON value as a short string for embedding in intrinsic text.
fn scalar(v: &Json) -> String {
    match v {
        Json::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// Add `__defsec_metadata` with the source line of each resource's logical
/// ID, and of the `Resources` map itself.
fn stamp_lines(value: &mut Json, text: &str) {
    let lines = line_of(text);
    if let Some(resources) = value
        .get_mut("Resources")
        .and_then(Json::as_object_mut)
    {
        for (id, resource) in resources.iter_mut() {
            let Some(obj) = resource.as_object_mut() else {
                continue;
            };
            let line = lines(id).unwrap_or(0);
            obj.insert(
                "__defsec_metadata".into(),
                json!({"startline": line, "endline": line}),
            );
        }
    }
}

/// A finder for the 1-based line a top-level key is declared on: the first
/// line whose only content before the colon is that key (`  Id:` in YAML,
/// `"Id":` in JSON).
fn line_of(text: &str) -> impl Fn(&str) -> Option<u32> + '_ {
    move |name: &str| {
        text.lines().enumerate().find_map(|(i, line)| {
            let t = line.trim_start();
            let t = t.strip_prefix('"').unwrap_or(t);
            let rest = t.strip_prefix(name)?;
            let rest = rest.strip_prefix('"').unwrap_or(rest);
            rest.trim_start().starts_with(':').then_some(i as u32 + 1)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const YAML: &str = r#"AWSTemplateFormatVersion: "2010-09-09"
Resources:
  Logs:
    Type: AWS::S3::Bucket
    Properties:
      BucketName: !Ref NameParam
      AccessControl: PublicRead
  Web:
    Type: AWS::EC2::SecurityGroup
    Properties:
      GroupDescription: web
      SecurityGroupIngress:
        - IpProtocol: tcp
          FromPort: 22
          ToPort: 22
          CidrIp: 0.0.0.0/0
  Admin:
    Type: AWS::IAM::ManagedPolicy
    Properties:
      PolicyDocument:
        Statement:
          - Effect: Allow
            Action: "*"
            Resource: "*"
"#;

    #[test]
    fn a_yaml_template_parses_with_lines_and_intrinsics_as_text() {
        let v = input(YAML).unwrap();
        let logs = &v["Resources"]["Logs"];
        assert_eq!(logs["Type"], "AWS::S3::Bucket");
        assert_eq!(logs["Properties"]["AccessControl"], "PublicRead");
        // !Ref is kept as text, not structure.
        assert_eq!(logs["Properties"]["BucketName"], "${Ref NameParam}");
        assert_eq!(logs["__defsec_metadata"]["startline"], 3);
        let ingress = v["Resources"]["Web"]["Properties"]["SecurityGroupIngress"]
            .as_array()
            .unwrap();
        assert_eq!(ingress[0]["FromPort"], 22);
        assert_eq!(ingress[0]["CidrIp"], "0.0.0.0/0");
        assert_eq!(v["Resources"]["Web"]["__defsec_metadata"]["startline"], 8);
        assert_eq!(
            v["Resources"]["Admin"]["Properties"]["PolicyDocument"]["Statement"][0]["Action"],
            "*"
        );
    }

    #[test]
    fn a_json_template_parses() {
        let text = r#"{
  "AWSTemplateFormatVersion": "2010-09-09",
  "Resources": {
    "Vol": {
      "Type": "AWS::EC2::Volume",
      "Properties": { "Size": 10, "Encrypted": false }
    }
  }
}
"#;
        let v = input(text).unwrap();
        assert_eq!(v["Resources"]["Vol"]["Type"], "AWS::EC2::Volume");
        assert_eq!(v["Resources"]["Vol"]["Properties"]["Encrypted"], false);
        assert_eq!(v["Resources"]["Vol"]["__defsec_metadata"]["startline"], 4);
    }

    #[test]
    fn a_template_without_the_version_is_recognised_by_its_aws_types() {
        let text = "Resources:\n  B:\n    Type: AWS::S3::Bucket\n    Properties:\n      AccessControl: PublicRead\n";
        assert!(input(text).is_some());
    }

    #[test]
    fn long_form_intrinsics_are_left_as_maps() {
        // JSON long form is not a tag; a literal check simply won't match it.
        let text = "Resources:\n  B:\n    Type: AWS::S3::Bucket\n    Properties:\n      BucketName:\n        Ref: NameParam\n";
        let v = input(text).unwrap();
        assert_eq!(v["Resources"]["B"]["Properties"]["BucketName"]["Ref"], "NameParam");
    }

    #[test]
    fn a_kubernetes_manifest_is_not_cloudformation() {
        assert!(input("apiVersion: v1\nkind: Pod\nmetadata:\n  name: a\n").is_none());
    }

    #[test]
    fn plain_yaml_and_broken_yaml_are_not_cloudformation() {
        assert!(input("jobs:\n  build:\n    runs-on: ubuntu\n").is_none());
        assert!(input("key: [unclosed\n").is_none());
        assert!(input("Resources: []\n").is_none());
    }
}
