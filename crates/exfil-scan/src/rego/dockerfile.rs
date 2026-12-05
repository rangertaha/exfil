//! A Dockerfile as the input Trivy's Dockerfile checks read: stages of
//! commands, each with its instruction, flags, arguments and lines.

use serde_json::{json, Value};

/// Parse `text` (the Dockerfile at `path`) into Trivy's input shape:
/// `{"Stages": [{"Name": .., "Commands": [{"Cmd", "SubCmd", "Flags",
/// "Value", "Original", "JSON", "Stage", "Path", "StartLine", "EndLine"}]}]}`.
/// Instructions before the first `FROM` (global `ARG`s) belong to no stage
/// and are left out, as Trivy leaves them out.
pub fn input(path: &str, text: &str) -> Value {
    let mut stages: Vec<(String, Vec<Value>)> = Vec::new();
    for ins in instructions(text) {
        let (cmd, rest) = split_word(&ins.text);
        let cmd = cmd.to_ascii_lowercase();
        if !KNOWN.contains(&cmd.as_str()) {
            continue;
        }
        if cmd == "from" {
            stages.push((
                rest.split_whitespace().collect::<Vec<_>>().join(" "),
                Vec::new(),
            ));
        }
        let stage = stages.len().saturating_sub(1);
        let Some((_, commands)) = stages.last_mut() else {
            continue;
        };
        let (sub, body) = if cmd == "onbuild" {
            let (s, b) = split_word(rest);
            (s.to_ascii_lowercase(), b)
        } else {
            (String::new(), rest)
        };
        let parsed = arguments(if sub.is_empty() { &cmd } else { &sub }, body);
        commands.push(json!({
            "Cmd": cmd,
            "SubCmd": sub,
            "Flags": parsed.flags,
            "Value": parsed.value,
            "Original": ins.original,
            "JSON": parsed.json,
            "Stage": stage,
            "Path": path,
            "StartLine": ins.start,
            "EndLine": ins.end,
        }));
    }
    let stages: Vec<Value> = stages
        .into_iter()
        .map(|(name, commands)| json!({ "Name": name, "Commands": commands }))
        .collect();
    json!({ "Stages": stages })
}

/// The instructions Docker knows; a line starting with anything else is not
/// an instruction (and a file of none is not a Dockerfile).
const KNOWN: [&str; 18] = [
    "from",
    "run",
    "cmd",
    "label",
    "maintainer",
    "expose",
    "env",
    "add",
    "copy",
    "entrypoint",
    "volume",
    "user",
    "workdir",
    "arg",
    "onbuild",
    "stopsignal",
    "healthcheck",
    "shell",
];

/// One instruction with its continuation lines joined.
struct Instruction {
    /// The instruction as one line: continuations joined by a space.
    text: String,
    /// The lines exactly as written.
    original: String,
    start: usize,
    end: usize,
}

/// Split `text` into instructions: comments and blank lines dropped, lines
/// ending in the escape character joined to the next, heredocs (`<<EOF`)
/// kept with the instruction that opens them.
fn instructions(text: &str) -> Vec<Instruction> {
    let escape = escape_char(text);
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i].trim();
        if line.is_empty() || line.starts_with('#') {
            i += 1;
            continue;
        }
        let start = i;
        let mut joined = String::new();
        let mut original = vec![lines[i]];
        let mut cur = line;
        loop {
            let continued = cur.ends_with(escape);
            let part = if continued {
                &cur[..cur.len() - escape.len_utf8()]
            } else {
                cur
            };
            let part = part.trim();
            if !part.is_empty() {
                if !joined.is_empty() {
                    joined.push(' ');
                }
                joined.push_str(part);
            }
            if !continued || i + 1 >= lines.len() {
                break;
            }
            // Comment lines inside a continued instruction are dropped.
            i += 1;
            original.push(lines[i]);
            cur = lines[i].trim();
            while cur.starts_with('#') && i + 1 < lines.len() {
                i += 1;
                original.push(lines[i]);
                cur = lines[i].trim();
            }
        }
        // A heredoc's body runs to its terminator line.
        for word in heredoc_terminators(&joined) {
            while i + 1 < lines.len() {
                i += 1;
                original.push(lines[i]);
                let body = lines[i];
                if body.trim() == word {
                    break;
                }
                joined.push('\n');
                joined.push_str(body);
            }
        }
        out.push(Instruction {
            text: joined,
            original: original.join("\n"),
            start: start + 1,
            end: i + 1,
        });
        i += 1;
    }
    out
}

/// The `# escape=` parser directive, which must come before anything else;
/// a backslash otherwise.
fn escape_char(text: &str) -> char {
    for line in text.lines() {
        let Some(directive) = line.trim().strip_prefix('#') else {
            break;
        };
        let directive = directive.trim();
        if let Some((key, value)) = directive.split_once('=') {
            if key.trim().eq_ignore_ascii_case("escape") {
                if let Some(c) = value.trim().chars().next() {
                    return c;
                }
            }
            continue;
        }
        break;
    }
    '\\'
}

/// The terminators of the heredocs an instruction opens: `<<EOF`, `<<-EOF`,
/// `<<"EOF"`.
fn heredoc_terminators(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(at) = rest.find("<<") {
        let word = rest[at + 2..].trim_start_matches('-');
        let word = word.trim_start_matches(['"', '\'']);
        let end = word
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(word.len());
        // A word, not a shift (`$((1<<2))`) or a here-string (`<<<`).
        if end > 0 && !word.starts_with(|c: char| c.is_ascii_digit()) {
            out.push(word[..end].to_string());
        }
        rest = &rest[at + 2..];
    }
    out
}

/// The first word of `s` and what follows it.
fn split_word(s: &str) -> (String, &str) {
    let s = s.trim_start();
    match s.find(char::is_whitespace) {
        Some(at) => (s[..at].to_string(), s[at..].trim_start()),
        None => (s.to_string(), ""),
    }
}

struct Arguments {
    flags: Vec<String>,
    value: Vec<String>,
    json: bool,
}

/// An instruction's flags and arguments, split the way BuildKit splits them.
fn arguments(cmd: &str, body: &str) -> Arguments {
    let mut rest = body.trim();
    let mut flags = Vec::new();
    if matches!(cmd, "from" | "add" | "copy" | "run" | "healthcheck") {
        while rest.starts_with("--") {
            let (flag, after) = split_word(rest);
            flags.push(flag);
            rest = after;
        }
    }
    if matches!(
        cmd,
        "run" | "cmd" | "entrypoint" | "shell" | "volume" | "add" | "copy"
    ) {
        if let Ok(list) = serde_json::from_str::<Vec<String>>(rest) {
            return Arguments {
                flags,
                value: list,
                json: true,
            };
        }
    }
    let value = match cmd {
        "run" | "cmd" | "entrypoint" | "shell" | "user" | "workdir" | "maintainer"
        | "stopsignal" | "arg" => vec![rest.to_string()],
        "env" | "label" => key_values(rest),
        "healthcheck" => {
            let (first, after) = split_word(rest);
            if after.is_empty() {
                vec![first]
            } else {
                vec![first, after.to_string()]
            }
        }
        _ => rest.split_whitespace().map(String::from).collect(),
    };
    Arguments {
        flags,
        value,
        json: false,
    }
}

/// `k=v k2="v 2"` (or the old `k v` form) as `[k, v, k2, v 2]`.
fn key_values(s: &str) -> Vec<String> {
    let words = shell_words(s);
    if !words.first().is_some_and(|w| w.contains('=')) {
        // `ENV KEY value with spaces`: one pair, the rest is the value.
        let (key, value) = split_word(s);
        return vec![key, value.to_string()];
    }
    words
        .into_iter()
        .flat_map(|w| match w.split_once('=') {
            Some((k, v)) => vec![k.to_string(), v.to_string()],
            None => vec![w, String::new()],
        })
        .collect()
}

/// Whitespace-separated words, with double or single quotes grouping and
/// removed and a backslash escaping the next character.
fn shell_words(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut started = false;
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (None, '"' | '\'') => {
                quote = Some(c);
                started = true;
            }
            (_, '\\') => {
                if let Some(n) = chars.next() {
                    cur.push(n);
                }
                started = true;
            }
            (None, c) if c.is_whitespace() => {
                if started {
                    out.push(std::mem::take(&mut cur));
                    started = false;
                }
            }
            (_, c) => {
                cur.push(c);
                started = true;
            }
        }
    }
    if started {
        out.push(cur);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE: &str = "# syntax=docker/dockerfile:1\n\
ARG BASE=alpine\n\
FROM alpine:3.19 AS build\n\
RUN apk add --no-cache \\\n    curl\n\
\n\
FROM scratch\n\
COPY --from=build /bin/curl /curl\n\
ENV MODE=prod LEVEL=\"two words\"\n\
USER root\n\
CMD [\"/curl\", \"-V\"]\n";

    fn cmds(v: &Value, stage: usize) -> Vec<Value> {
        v["Stages"][stage]["Commands"].as_array().unwrap().clone()
    }

    #[test]
    fn stages_hold_their_commands_with_lines() {
        let v = input("Dockerfile", FILE);
        let stages = v["Stages"].as_array().unwrap();
        assert_eq!(stages.len(), 2);
        assert_eq!(stages[0]["Name"], "alpine:3.19 AS build");
        let first = cmds(&v, 0);
        assert_eq!(first[0]["Cmd"], "from");
        assert_eq!(first[0]["Value"], json!(["alpine:3.19", "AS", "build"]));
        assert_eq!(first[0]["StartLine"], 3);
        assert_eq!(first[0]["Path"], "Dockerfile");
        let run = &first[1];
        assert_eq!(run["Cmd"], "run");
        assert_eq!(run["Value"], json!(["apk add --no-cache curl"]));
        assert_eq!(
            (run["StartLine"].as_u64(), run["EndLine"].as_u64()),
            (Some(4), Some(5))
        );
        assert_eq!(run["JSON"], false);
    }

    #[test]
    fn flags_json_form_and_key_values_are_split_out() {
        let v = input("Dockerfile", FILE);
        let second = cmds(&v, 1);
        let by = |c: &str| second.iter().find(|x| x["Cmd"] == c).unwrap().clone();
        let copy = by("copy");
        assert_eq!(copy["Flags"], json!(["--from=build"]));
        assert_eq!(copy["Value"], json!(["/bin/curl", "/curl"]));
        assert_eq!(copy["Stage"], 1);
        assert_eq!(
            by("env")["Value"],
            json!(["MODE", "prod", "LEVEL", "two words"])
        );
        assert_eq!(by("user")["Value"], json!(["root"]));
        assert_eq!(by("user")["StartLine"], 10);
        let cmd = by("cmd");
        assert_eq!(cmd["JSON"], true);
        assert_eq!(cmd["Value"], json!(["/curl", "-V"]));
        assert_eq!(cmd["Original"], "CMD [\"/curl\", \"-V\"]");
    }

    #[test]
    fn a_heredoc_is_one_command() {
        let v = input(
            "Dockerfile",
            "FROM alpine\nRUN <<EOF\necho hi\necho there\nEOF\nUSER app\n",
        );
        let c = cmds(&v, 0);
        assert_eq!(c.len(), 3, "{c:?}");
        assert_eq!(c[1]["EndLine"], 5);
        assert_eq!(c[2]["Cmd"], "user");
    }

    #[test]
    fn text_that_is_not_a_dockerfile_has_no_stages() {
        assert_eq!(input("Dockerfile", "hello world\n")["Stages"], json!([]));
    }
}
