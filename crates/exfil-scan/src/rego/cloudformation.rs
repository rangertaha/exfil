//! CloudFormation templates as Rego input, in the shape Trivy and conftest
//! give them: the template object itself, so a check reads
//! `input.Resources.<LogicalId>.Type` and
//! `input.Resources.<LogicalId>.Properties.<...>`.
//!
//! A template is YAML or JSON. Intrinsics (`!Ref`, `!Sub` and the rest in
//! YAML short form, `{"Ref": ..}` / `{"Fn::..": ..}` in long form) are
//! resolved where the template alone knows the value: `!Ref` to a parameter's
//! `Default`, `!FindInMap` through `Mappings`, and the parameter parts of
//! `!Sub`. Anything only known at deploy time is kept as text (`${Ref
//! name}`), like Terraform's references, so a check comparing against a
//! literal does not match an unknown. Parameter defaults and mapping entries
//! cannot contain intrinsics, so one pass is enough. Short-form tags would
//! otherwise stop the YAML parser.
//!
//! Each resource object carries `__defsec_metadata` with the line its
//! logical ID is on (best-effort, found in the source text), which
//! `result.new` reads, so a finding points at the resource. CloudFormation
//! is AWS-only, and Trivy's own CloudFormation checks read a cloud model its
//! Go code builds, so they do not run here; these are exfil's own checks.

use std::collections::HashMap;

use serde_json::{json, Map, Value as Json};
use yaml_serde::Value as Yaml;

/// The template as Rego input, or `None` when `text` is not a CloudFormation
/// template (not valid YAML/JSON, or without a `Resources` map that looks
/// like CloudFormation).
pub fn input(text: &str) -> Option<Json> {
    // Every template has a `Resources` section, so skip the full parse for a
    // file without that word. This runs on every `.yaml` and `.json` file a
    // scan meets: on a 2.5 MB non-CFN JSON it is ~1 ms instead of ~290 ms.
    if !text.contains("Resources") {
        return None;
    }
    let yaml: Yaml = yaml_serde::from_str(text).ok()?;
    let mut value = convert(&yaml);
    if !is_cloudformation(&value) {
        return None;
    }
    let params = parameters(&value);
    let mappings = value.get("Mappings").cloned().unwrap_or(Json::Null);
    resolve(&mut value, &params, &mappings);
    render_unresolved(&mut value);
    stamp_lines(&mut value, text);
    Some(value)
}

/// Whether a parsed document is a CloudFormation template: a `Resources`
/// map, plus either `AWSTemplateFormatVersion` or a resource whose `Type` is
/// an `AWS::` type. A Kubernetes manifest has neither.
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

/// A YAML value as JSON. A short-form intrinsic tag (`!Ref`, `!Sub`, …)
/// becomes its long-form map (`{"Ref": ..}`, `{"Fn::Sub": ..}`), so both
/// forms are resolved the same way afterwards.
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
        Yaml::Tagged(t) => {
            let mut out = Map::new();
            out.insert(intrinsic_key(&t.tag.to_string()), convert(&t.value));
            Json::Object(out)
        }
    }
}

/// The long-form key for a short-form intrinsic tag: `!Ref` → `Ref`,
/// `!Condition` → `Condition`, and every other `!Name` → `Fn::Name`.
fn intrinsic_key(tag: &str) -> String {
    let name = tag.trim_start_matches('!');
    match name {
        "Ref" | "Condition" => name.to_string(),
        _ => format!("Fn::{name}"),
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

/// The parameters' default values, by name: the only parameter values known
/// without deploying. A parameter with no `Default` is left out, so a `!Ref`
/// to it stays unresolved.
fn parameters(value: &Json) -> Map<String, Json> {
    let mut out = Map::new();
    if let Some(params) = value.get("Parameters").and_then(Json::as_object) {
        for (name, spec) in params {
            if let Some(default) = spec.get("Default") {
                out.insert(name.clone(), default.clone());
            }
        }
    }
    out
}

/// Replace every intrinsic that resolves within the template with its value,
/// in place, recursing through the whole document.
fn resolve(value: &mut Json, params: &Map<String, Json>, mappings: &Json) {
    match value {
        Json::Object(obj) => {
            if obj.len() == 1 {
                let (k, arg) = obj.iter().next().expect("one entry");
                if let Some(resolved) = resolve_intrinsic(k, arg, params, mappings) {
                    *value = resolved;
                    return;
                }
            }
            for v in obj.values_mut() {
                resolve(v, params, mappings);
            }
        }
        Json::Array(items) => {
            for v in items {
                resolve(v, params, mappings);
            }
        }
        _ => {}
    }
}

/// The value of one intrinsic, when the template determines it: `Ref` to a
/// parameter default, `Fn::FindInMap` through `Mappings`, the parameter parts
/// of `Fn::Sub`. Otherwise `None`, and the intrinsic is left as it is.
fn resolve_intrinsic(
    k: &str,
    arg: &Json,
    params: &Map<String, Json>,
    mappings: &Json,
) -> Option<Json> {
    match k {
        "Ref" => params.get(arg.as_str()?).cloned(),
        "Fn::FindInMap" => {
            let path = arg.as_array()?;
            if path.len() != 3 {
                return None;
            }
            // The three keys may themselves be intrinsics; resolve them first.
            let mut keys = Vec::new();
            for key in path {
                let mut k = key.clone();
                resolve(&mut k, params, mappings);
                keys.push(k.as_str()?.to_string());
            }
            let mut at = mappings;
            for key in keys {
                at = at.get(&key)?;
            }
            Some(at.clone())
        }
        "Fn::Sub" => resolve_sub(arg, params, mappings),
        _ => None,
    }
}

/// `Fn::Sub`: substitute the `${Name}` placeholders a parameter (or the
/// function's own variable map) resolves. `${!Name}` is an escaped literal
/// `${Name}`. A placeholder that stays unknown (a resource attribute, a
/// pseudo-parameter) is left in place, so the known parts of the string
/// survive even when nothing resolves (`arn:${AWS::Region}:…` keeps its
/// literal text). `None` only when the argument is not a well-formed `Sub`,
/// so that form stays unresolved text.
fn resolve_sub(arg: &Json, params: &Map<String, Json>, mappings: &Json) -> Option<Json> {
    let (template, locals) = match arg {
        Json::String(s) => (s.as_str(), Map::new()),
        Json::Array(a) if a.len() == 2 => {
            let mut vars = a[1].as_object()?.clone();
            for v in vars.values_mut() {
                resolve(v, params, mappings);
            }
            (a[0].as_str()?, vars)
        }
        _ => return None,
    };
    let mut out = String::new();
    let mut rest = template;
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        rest = &rest[start + 2..];
        let Some(end) = rest.find('}') else {
            out.push_str("${");
            break;
        };
        let name = &rest[..end];
        rest = &rest[end + 1..];
        if let Some(literal) = name.strip_prefix('!') {
            // `${!X}` is an escaped literal `${X}`.
            out.push_str("${");
            out.push_str(literal);
            out.push('}');
        } else if let Some(v) = locals.get(name).or_else(|| params.get(name)) {
            out.push_str(&scalar(v));
        } else {
            out.push_str("${");
            out.push_str(name);
            out.push('}');
        }
    }
    out.push_str(rest);
    Some(json!(out))
}

/// Render every intrinsic left unresolved as text, so a check sees the same
/// `${Ref name}` form Terraform's unresolved references take and does not
/// match it against a literal.
fn render_unresolved(value: &mut Json) {
    match value {
        Json::Object(obj) => {
            if obj.len() == 1 {
                let (k, arg) = obj.iter().next().expect("one entry");
                if k == "Ref" || k == "Condition" || k.starts_with("Fn::") {
                    let label = k.strip_prefix("Fn::").unwrap_or(k);
                    let text = format!("${{{label} {}}}", scalar(arg));
                    *value = json!(text);
                    return;
                }
            }
            for v in obj.values_mut() {
                render_unresolved(v);
            }
        }
        Json::Array(items) => {
            for v in items {
                render_unresolved(v);
            }
        }
        _ => {}
    }
}

/// A JSON value as a short string for embedding in intrinsic text.
fn scalar(v: &Json) -> String {
    match v {
        Json::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// Add `__defsec_metadata` with the source line of each resource's logical
/// ID.
fn stamp_lines(value: &mut Json, text: &str) {
    let ids = resource_lines(text);
    if let Some(resources) = value.get_mut("Resources").and_then(Json::as_object_mut) {
        for (id, resource) in resources.iter_mut() {
            let Some(obj) = resource.as_object_mut() else {
                continue;
            };
            // Unknown is left out, so lines::stamp can still place it.
            let Some(&line) = ids.get(id.as_str()) else {
                continue;
            };
            obj.insert(
                "__defsec_metadata".into(),
                json!({"startline": line, "endline": line}),
            );
        }
    }
}

/// The 1-based line each resource's logical ID is declared on, found in the
/// source. The search is scoped to the `Resources` section and to the exact
/// indentation of its direct children, so a property or a parameter that
/// happens to share a resource's name is not mistaken for the resource. Best
/// effort: a minified single-line template, or one indented in a way this
/// does not follow, leaves a resource without a line (0).
fn resource_lines(text: &str) -> HashMap<String, u32> {
    let mut out = HashMap::new();
    let lines: Vec<&str> = text.lines().collect();
    let indent = |l: &str| l.len() - l.trim_start().len();
    let is_skippable = |l: &str| {
        let t = l.trim();
        t.is_empty() || t.starts_with('#')
    };
    // The `Resources` section header (`Resources:` in YAML, `"Resources":` in
    // JSON), then the indentation its direct children sit at.
    let Some(res) = lines.iter().position(|l| {
        let t = l.trim_start();
        t.starts_with("Resources:") || t.starts_with("\"Resources\"")
    }) else {
        return out;
    };
    let section_indent = indent(lines[res]);
    let Some(child_indent) = lines[res + 1..]
        .iter()
        .find(|l| !is_skippable(l) && indent(l) > section_indent)
        .map(|l| indent(l))
    else {
        return out;
    };
    for (off, line) in lines[res + 1..].iter().enumerate() {
        if is_skippable(line) {
            continue;
        }
        let ind = indent(line);
        if ind <= section_indent {
            break; // left the Resources section
        }
        if ind != child_indent {
            continue; // a deeper property, not a logical ID
        }
        let t = line.trim_start();
        if t.starts_with('-') {
            continue;
        }
        let t = t.strip_prefix('"').unwrap_or(t);
        if let Some(end) = t.find(['"', ':']) {
            let id = &t[..end];
            if !id.is_empty() {
                out.entry(id.to_string())
                    .or_insert((res + 1 + off) as u32 + 1);
            }
        }
    }
    out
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
    fn a_resource_the_logical_id_search_misses_still_gets_a_line() {
        // Flow style, so nothing is indented under the logical ID.
        let text = "AWSTemplateFormatVersion: '2010-09-09'\nResources: {Logs: {Type: AWS::S3::Bucket, Properties: {AccessControl: PublicRead}}}\n";
        let mut v = input(text).unwrap();
        crate::rego::lines::stamp(&mut v, text, 1);
        let line = &v["Resources"]["Logs"]["__defsec_metadata"]["startline"];
        assert_eq!(line, 2, "{v}");
    }

    #[test]
    fn a_yaml_template_parses_with_lines_and_unresolved_intrinsics_as_text() {
        let v = input(YAML).unwrap();
        let logs = &v["Resources"]["Logs"];
        assert_eq!(logs["Type"], "AWS::S3::Bucket");
        assert_eq!(logs["Properties"]["AccessControl"], "PublicRead");
        // !Ref to a parameter with no Default stays unresolved, as text.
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
    fn a_ref_to_a_parameter_default_resolves() {
        let text = r#"Parameters:
  Acl:
    Type: String
    Default: public-read
  Port:
    Type: Number
    Default: 22
Resources:
  B:
    Type: AWS::S3::Bucket
    Properties:
      AccessControl: !Ref Acl
      Mapped: !Ref Port
"#;
        let v = input(text).unwrap();
        assert_eq!(
            v["Resources"]["B"]["Properties"]["AccessControl"],
            "public-read"
        );
        // A numeric default resolves to a number, not a string.
        assert_eq!(v["Resources"]["B"]["Properties"]["Mapped"], 22);
    }

    #[test]
    fn find_in_map_resolves_through_the_mappings_section() {
        let text = r#"Mappings:
  Config:
    prod:
      Acl: public-read
      Encrypted: false
Parameters:
  Env:
    Type: String
    Default: prod
Resources:
  B:
    Type: AWS::S3::Bucket
    Properties:
      AccessControl: !FindInMap [Config, !Ref Env, Acl]
  V:
    Type: AWS::EC2::Volume
    Properties:
      Encrypted:
        Fn::FindInMap: [Config, prod, Encrypted]
"#;
        let v = input(text).unwrap();
        // The map key is itself a !Ref, resolved first.
        assert_eq!(
            v["Resources"]["B"]["Properties"]["AccessControl"],
            "public-read"
        );
        // Long-form Fn::FindInMap resolves too.
        assert_eq!(v["Resources"]["V"]["Properties"]["Encrypted"], false);
    }

    #[test]
    fn sub_substitutes_parameters_and_leaves_the_rest() {
        let text = r#"Parameters:
  Env:
    Type: String
    Default: prod
Resources:
  B:
    Type: AWS::S3::Bucket
    Properties:
      BucketName: !Sub "logs-${Env}-${AWS::Region}"
      Other: !Sub ["${A}-${B}", {A: x}]
"#;
        let v = input(text).unwrap();
        // ${Env} resolves; the pseudo-parameter ${AWS::Region} is left.
        assert_eq!(
            v["Resources"]["B"]["Properties"]["BucketName"],
            "logs-prod-${AWS::Region}"
        );
        // The function's own variable map wins; ${B} stays.
        assert_eq!(v["Resources"]["B"]["Properties"]["Other"], "x-${B}");
    }

    #[test]
    fn sub_keeps_its_literal_text_when_nothing_resolves() {
        let text = "Resources:\n  B:\n    Type: AWS::S3::Bucket\n    Properties:\n      BucketName: !Sub \"arn:aws:s3:::${AWS::Region}-logs\"\n      Static: !Sub \"just-text\"\n";
        let v = input(text).unwrap();
        // The literal parts survive; the pseudo-parameter is left in place.
        assert_eq!(
            v["Resources"]["B"]["Properties"]["BucketName"],
            "arn:aws:s3:::${AWS::Region}-logs"
        );
        // A Sub with no placeholders is just its string.
        assert_eq!(v["Resources"]["B"]["Properties"]["Static"], "just-text");
    }

    #[test]
    fn a_resource_line_is_the_logical_id_not_a_property_of_the_same_name() {
        let text = "Resources:\n  Thing:\n    Type: AWS::IAM::Role\n    Properties:\n      Policy: arn:aws:iam::x\n  Policy:\n    Type: AWS::IAM::ManagedPolicy\n    Properties:\n      PolicyDocument:\n        Statement: []\n";
        let v = input(text).unwrap();
        // The "Policy" resource is on line 6, not the "Policy:" property on line 5.
        assert_eq!(
            v["Resources"]["Policy"]["__defsec_metadata"]["startline"],
            6
        );
        assert_eq!(v["Resources"]["Thing"]["__defsec_metadata"]["startline"], 2);
    }

    #[test]
    fn an_unresolved_ref_or_getatt_is_left_as_text() {
        let text = "Resources:\n  B:\n    Type: AWS::S3::Bucket\n    Properties:\n      BucketName: !Ref SomeResource\n      Arn: !GetAtt Other.Arn\n";
        let v = input(text).unwrap();
        assert_eq!(
            v["Resources"]["B"]["Properties"]["BucketName"],
            "${Ref SomeResource}"
        );
        assert_eq!(
            v["Resources"]["B"]["Properties"]["Arn"],
            "${GetAtt Other.Arn}"
        );
    }

    #[test]
    fn long_form_ref_without_a_default_stays_unresolved() {
        let text = "Resources:\n  B:\n    Type: AWS::S3::Bucket\n    Properties:\n      BucketName:\n        Ref: NameParam\n";
        let v = input(text).unwrap();
        assert_eq!(
            v["Resources"]["B"]["Properties"]["BucketName"],
            "${Ref NameParam}"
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
