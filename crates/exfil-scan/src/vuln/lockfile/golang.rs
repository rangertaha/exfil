//! Go: `go.mod` `require` directives, after `replace`.

use super::Parsed;
use crate::vuln::Ecosystem;

/// `go.mod`.
pub(super) fn go_mod(content: &str) -> Parsed {
    // (module, version, line) per require; then apply replaces.
    let mut requires: Vec<(String, String, u32)> = Vec::new();
    // module → Some((new module, new version)) or None for a local path.
    let mut replaces: Vec<(String, Option<(String, String)>)> = Vec::new();
    let mut block: Option<&str> = None;
    for (i, raw) in content.lines().enumerate() {
        let line = raw.split("//").next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let (directive, body) = match block {
            Some(_) if line == ")" => {
                block = None;
                continue;
            }
            Some(d) => (d, line),
            None => {
                let (d, rest) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
                let rest = rest.trim();
                if rest == "(" {
                    block = Some(match d {
                        "require" => "require",
                        "replace" => "replace",
                        _ => "other",
                    });
                    continue;
                }
                (d, rest)
            }
        };
        match directive {
            "require" => {
                let mut f = body.split_whitespace();
                if let (Some(m), Some(v)) = (f.next(), f.next()) {
                    requires.push((m.to_string(), v.to_string(), i as u32 + 1));
                }
            }
            "replace" => {
                let Some((from, to)) = body.split_once("=>") else {
                    continue;
                };
                let from = from.split_whitespace().next().unwrap_or("").to_string();
                let mut t = to.split_whitespace();
                let target = match (t.next(), t.next()) {
                    (Some(m), Some(v)) => Some((m.to_string(), v.to_string())),
                    _ => None, // `=> ../local`: a directory, not a module version
                };
                replaces.push((from, target));
            }
            _ => {}
        }
    }
    let mut out = Parsed::default();
    for (module, version, line) in requires {
        match replaces.iter().find(|(from, _)| *from == module) {
            Some((_, Some((m, v)))) => out.push(Ecosystem::Go, m, v, line),
            Some((_, None)) => out.skipped += 1,
            None => out.push(Ecosystem::Go, &module, &version, line),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::super::testutil::entries;
    use super::*;

    #[test]
    fn requires_single_and_block() {
        let m = "module example.com/app\n\ngo 1.21\n\nrequire golang.org/x/text v0.3.7\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.7.0\n\tgolang.org/x/net v0.0.0-20210101000000-abcdef123456 // indirect\n)\n";
        let p = go_mod(m);
        assert_eq!(
            entries(&p),
            vec![
                "github.com/gin-gonic/gin@v1.7.0:8",
                "golang.org/x/net@v0.0.0-20210101000000-abcdef123456:9",
                "golang.org/x/text@v0.3.7:5",
            ]
        );
    }

    #[test]
    fn replace_redirects_or_drops() {
        let m = "module app\n\nrequire (\n\tgithub.com/a/a v1.0.0\n\tgithub.com/b/b v1.0.0\n)\n\nreplace github.com/a/a => github.com/fork/a v1.2.3\n\nreplace (\n\tgithub.com/b/b => ../b\n)\n";
        let p = go_mod(m);
        assert_eq!(entries(&p), vec!["github.com/fork/a@v1.2.3:4"]);
        assert_eq!(p.skipped, 1);
    }
}
