//! Structural analysis: parse source with tree-sitter and reason over its
//! syntax tree instead of raw text.
//!
//! The `Bytes -> Ast -> Matches` chain:
//!
//! - [`AstExtractor`] (`Bytes -> Ast`) parses a source file into call sites
//!   and function definitions ([`Symbol`]s).
//! - [`DangerousCallScanner`] (`Ast -> Matches`) flags calls to dangerous
//!   sinks (`eval`, `os.system`, `child_process.exec`, ...), ignoring the same
//!   words in comments and strings.
//!
//! The [`Pipeline`](exfil_task::Pipeline) orders them by artifact kind.
//!
//! Languages: Python, JavaScript, TypeScript, C#, Rust, Go, C, C++, Java,
//! Ruby, Dart, Bash, Lua, PowerShell, Swift, Kotlin, and Groovy (including
//! `Jenkinsfile`s). Adding one is a `LangSpec` entry.
//!
//! - Calls + taint: Python, JS/TS, C#, Rust, Go, C, C++, Java, Ruby, Dart.
//! - Calls only (empty `assign_kinds`): Bash, Lua, PowerShell, Swift, Kotlin,
//!   Groovy. Their trees lack a named argument list or identifier assignment
//!   target, so sinks are matched by callee name only.
//!
//! Config formats (JSON, YAML, HCL, Dockerfile, ...) have no call sinks and
//! aren't modeled here. VB/VBScript have no maintained grammar.

use std::path::Path;

use anyhow::Result;
use exfil_core::{Match, Severity, Snippet, Symbol};
use exfil_task::{Artifact, ArtifactKind, Assign, Ast, Call, FileTask};
use tree_sitter::{Node, Parser};

/// A supported language: how to load its grammar and the node kinds that name
/// its call expressions, function definitions, and assignments.
pub(crate) struct LangSpec {
    /// Language tag stored on the [`Ast`].
    lang: &'static str,
    /// File extensions that select this language.
    extensions: &'static [&'static str],
    /// Load the tree-sitter grammar.
    language: fn() -> tree_sitter::Language,
    /// Grammar node kinds for a call expression. Usually one; Groovy has two
    /// (`method_invocation` for `sh(x)` and `juxt_function_call` for the
    /// paren-less `sh 'x'`).
    call_kinds: &'static [&'static str],
    /// Field on a call node holding the callee (usually `function`; Java's
    /// `method_invocation` uses `name`).
    fn_field: &'static str,
    /// Field on a call node holding its argument list (usually `arguments`).
    args_field: &'static str,
    /// Grammar node kind for a function definition (its `name` field).
    func_kind: &'static str,
    /// Grammar node kinds for assignments (their target/rhs are read by
    /// [`assignment_parts`]).
    assign_kinds: &'static [&'static str],
}

/// The default call-callee field (`function`) and argument-list field
/// (`arguments`) shared by most C-family grammars.
const DEFAULT_FN_FIELD: &str = "function";
const DEFAULT_ARGS_FIELD: &str = "arguments";

/// The languages this build understands. Most are C-family and share the
/// `function`/`arguments` call fields; the exceptions set `fn_field`.
fn specs() -> &'static [LangSpec] {
    &[
        LangSpec {
            lang: "python",
            extensions: &["py", "pyi"],
            language: || tree_sitter_python::LANGUAGE.into(),
            call_kinds: &["call"],
            fn_field: DEFAULT_FN_FIELD,
            args_field: DEFAULT_ARGS_FIELD,
            func_kind: "function_definition",
            assign_kinds: &["assignment"],
        },
        LangSpec {
            lang: "javascript",
            extensions: &["js", "jsx", "mjs", "cjs"],
            language: || tree_sitter_javascript::LANGUAGE.into(),
            call_kinds: &["call_expression"],
            fn_field: DEFAULT_FN_FIELD,
            args_field: DEFAULT_ARGS_FIELD,
            func_kind: "function_declaration",
            assign_kinds: &["assignment_expression", "variable_declarator"],
        },
        LangSpec {
            lang: "typescript",
            extensions: &["ts", "tsx", "mts", "cts"],
            language: || tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
            call_kinds: &["call_expression"],
            fn_field: DEFAULT_FN_FIELD,
            args_field: DEFAULT_ARGS_FIELD,
            func_kind: "function_declaration",
            assign_kinds: &["assignment_expression", "variable_declarator"],
        },
        LangSpec {
            lang: "rust",
            extensions: &["rs"],
            language: || tree_sitter_rust::LANGUAGE.into(),
            call_kinds: &["call_expression"],
            fn_field: DEFAULT_FN_FIELD,
            args_field: DEFAULT_ARGS_FIELD,
            func_kind: "function_item",
            assign_kinds: &["let_declaration", "assignment_expression"],
        },
        LangSpec {
            lang: "go",
            extensions: &["go"],
            language: || tree_sitter_go::LANGUAGE.into(),
            call_kinds: &["call_expression"],
            fn_field: DEFAULT_FN_FIELD,
            args_field: DEFAULT_ARGS_FIELD,
            func_kind: "function_declaration",
            assign_kinds: &["short_var_declaration", "assignment_statement"],
        },
        LangSpec {
            lang: "c",
            extensions: &["c", "h"],
            language: || tree_sitter_c::LANGUAGE.into(),
            call_kinds: &["call_expression"],
            fn_field: DEFAULT_FN_FIELD,
            args_field: DEFAULT_ARGS_FIELD,
            func_kind: "function_definition",
            assign_kinds: &["init_declarator", "assignment_expression"],
        },
        LangSpec {
            lang: "cpp",
            extensions: &["cc", "cpp", "cxx", "hpp", "hh"],
            language: || tree_sitter_cpp::LANGUAGE.into(),
            call_kinds: &["call_expression"],
            fn_field: DEFAULT_FN_FIELD,
            args_field: DEFAULT_ARGS_FIELD,
            func_kind: "function_definition",
            assign_kinds: &["init_declarator", "assignment_expression"],
        },
        // Java's `method_invocation` names the callee via the `name` field.
        LangSpec {
            lang: "java",
            extensions: &["java"],
            language: || tree_sitter_java::LANGUAGE.into(),
            call_kinds: &["method_invocation"],
            fn_field: "name",
            args_field: "arguments",
            func_kind: "method_declaration",
            assign_kinds: &["assignment_expression", "variable_declarator"],
        },
        // C# `invocation_expression` uses the default `function`/`arguments`
        // fields; its `variable_declarator` initializer is an unnamed child, so
        // taint on `var x = ...` relies on `assignment_parts`' positional
        // fallback.
        LangSpec {
            lang: "csharp",
            extensions: &["cs", "csx"],
            language: || tree_sitter_c_sharp::LANGUAGE.into(),
            call_kinds: &["invocation_expression"],
            fn_field: DEFAULT_FN_FIELD,
            args_field: DEFAULT_ARGS_FIELD,
            func_kind: "method_declaration",
            assign_kinds: &["assignment_expression", "variable_declarator"],
        },
        // Bash and PowerShell `command` nodes have no argument list or
        // identifier assignment target: calls only, empty `assign_kinds`.
        LangSpec {
            lang: "bash",
            extensions: &["sh", "bash"],
            language: || tree_sitter_bash::LANGUAGE.into(),
            call_kinds: &["command"],
            fn_field: "name",
            args_field: DEFAULT_ARGS_FIELD,
            func_kind: "function_definition",
            assign_kinds: &[],
        },
        LangSpec {
            lang: "lua",
            extensions: &["lua"],
            language: || tree_sitter_lua::LANGUAGE.into(),
            call_kinds: &["function_call"],
            fn_field: "name",
            args_field: DEFAULT_ARGS_FIELD,
            func_kind: "function_declaration",
            assign_kinds: &[],
        },
        LangSpec {
            lang: "powershell",
            extensions: &["ps1", "psm1"],
            language: || tree_sitter_powershell::LANGUAGE.into(),
            call_kinds: &["command"],
            fn_field: "command_name",
            args_field: "command_elements",
            func_kind: "function_statement",
            assign_kinds: &[],
        },
        // Ruby: `call method:/arguments:` with identifier assignment targets, so
        // it gets full taint. A receiver call (`IO.popen`) yields the method
        // name alone (`popen`), which the last-component sink match handles.
        LangSpec {
            lang: "ruby",
            extensions: &["rb"],
            language: || tree_sitter_ruby::LANGUAGE.into(),
            call_kinds: &["call"],
            fn_field: "method",
            args_field: "arguments",
            func_kind: "method",
            assign_kinds: &["assignment"],
        },
        // Dart: C-family call fields; the function name is on
        // `function_signature`, and `var x = e` is an
        // `initialized_variable_definition` (name/value).
        LangSpec {
            lang: "dart",
            extensions: &["dart"],
            language: || tree_sitter_dart::LANGUAGE.into(),
            call_kinds: &["call_expression"],
            fn_field: DEFAULT_FN_FIELD,
            args_field: DEFAULT_ARGS_FIELD,
            func_kind: "function_signature",
            assign_kinds: &["initialized_variable_definition"],
        },
        // Swift and Kotlin put the callee positionally and have no `arguments`
        // field: calls only. `callee_node` falls back to the first named child.
        LangSpec {
            lang: "swift",
            extensions: &["swift"],
            language: || tree_sitter_swift::LANGUAGE.into(),
            call_kinds: &["call_expression"],
            fn_field: DEFAULT_FN_FIELD,
            args_field: DEFAULT_ARGS_FIELD,
            func_kind: "function_declaration",
            assign_kinds: &[],
        },
        LangSpec {
            lang: "kotlin",
            extensions: &["kt", "kts"],
            language: || tree_sitter_kotlin_ng::LANGUAGE.into(),
            call_kinds: &["call_expression"],
            fn_field: DEFAULT_FN_FIELD,
            args_field: DEFAULT_ARGS_FIELD,
            func_kind: "function_declaration",
            assign_kinds: &[],
        },
        // Groovy: `method_invocation` for `sh(x)` and `juxt_function_call` for
        // paren-less `sh 'x'`. Also selected by the `Jenkinsfile` name.
        LangSpec {
            lang: "groovy",
            extensions: &["groovy", "gradle", "jenkinsfile"],
            language: || tree_sitter_groovy::LANGUAGE.into(),
            call_kinds: &["method_invocation", "juxt_function_call"],
            fn_field: "name",
            args_field: "arguments",
            func_kind: "function_declaration",
            assign_kinds: &[],
        },
    ]
}

/// The language spec for a path, by extension (or the `Jenkinsfile` name).
pub(crate) fn spec_for(path: &Path) -> Option<&'static LangSpec> {
    if let Some(name) = exfil_core::leaf_name(path) {
        if name.eq_ignore_ascii_case("Jenkinsfile") {
            return specs().iter().find(|s| s.lang == "groovy");
        }
    }
    let ext = path.extension()?.to_str()?.to_ascii_lowercase();
    specs()
        .iter()
        .find(|s| s.extensions.contains(&ext.as_str()))
}

/// Parse `content` in `spec`'s language into an [`Ast`]. Shared by the AST
/// extractor and the taint scanner.
pub(crate) fn parse(spec: &LangSpec, content: &[u8]) -> Ast {
    let mut parser = Parser::new();
    if parser.set_language(&(spec.language)()).is_err() {
        return Ast::default();
    }
    let Some(tree) = parser.parse(content, None) else {
        return Ast::default();
    };
    let mut ast = Ast {
        lang: spec.lang.to_string(),
        ..Ast::default()
    };
    walk(tree.root_node(), content, spec, &mut ast, 0);
    ast
}

/// Max depth for the recursive walks. Deeper nesting is ignored; a stack
/// overflow would abort the whole process.
const MAX_DEPTH: usize = 400;

/// Parses supported source files into an [`Ast`] of symbols, calls, and
/// assignments.
pub struct AstExtractor;

/// Split an assignment node into `(target, rhs)`, handling the per-grammar
/// field names (`left`/`right` for assignments, `name`/`value` for JS
/// variable declarators).
fn assignment_parts<'a>(node: Node<'a>) -> Option<(Node<'a>, Node<'a>)> {
    // Target field: `left` (assignments), `name` (JS declarators), `pattern`
    // (Rust `let`). RHS field: `right` or `value`.
    let target = node
        .child_by_field_name("left")
        .or_else(|| node.child_by_field_name("name"))
        .or_else(|| node.child_by_field_name("pattern"))?;
    let rhs = node
        .child_by_field_name("right")
        .or_else(|| node.child_by_field_name("value"))
        // Some declarators (C#'s `var x = expr`) have the initializer as an
        // unnamed child: use the last named child that isn't the target.
        .or_else(|| {
            let mut cursor = node.walk();
            node.named_children(&mut cursor)
                .filter(|n| n.id() != target.id())
                .last()
        })?;
    Some((target, rhs))
}

/// Collect identifiers in `node`'s subtree into `idents`, and callees plus
/// member accesses (`process.argv`, `request.args`) into `calls`. Most taint
/// sources are member reads, not calls.
fn collect_facts(
    node: Node,
    src: &[u8],
    call_kinds: &[&str],
    fn_field: &str,
    idents: &mut Vec<String>,
    calls: &mut Vec<String>,
    depth: usize,
) {
    if depth > MAX_DEPTH {
        return;
    }
    // `check=True`: the keyword's name isn't data, only its value is.
    if node.kind() == "keyword_argument" {
        if let Some(value) = node.child_by_field_name("value") {
            collect_facts(value, src, call_kinds, fn_field, idents, calls, depth + 1);
        }
        return;
    }
    match node.kind() {
        "identifier" => {
            if let Ok(t) = node.utf8_text(src) {
                idents.push(t.to_string());
            }
        }
        // Member/path access (`a.b.c`, `a::b::c`), checked as sources so
        // os.Args, r.FormValue, env::var are found.
        "attribute"
        | "member_expression"
        | "selector_expression"
        | "scoped_identifier"
        | "field_expression"
        | "member_access_expression"
        | "dot_index_expression"
        | "qualified_name"
        // Ruby constants (`ARGV`, `ENV`) are source candidates, not identifiers.
        | "constant" => {
            if let Ok(t) = node.utf8_text(src) {
                calls.push(t.to_string());
            }
        }
        _ => {}
    }
    if call_kinds.contains(&node.kind()) {
        if let Some(f) = callee_node(node, fn_field) {
            if let Ok(t) = f.utf8_text(src) {
                calls.push(t.to_string());
            }
        }
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_facts(child, src, call_kinds, fn_field, idents, calls, depth + 1);
    }
}

/// The callee node of a call: the `fn_field` child, else the first named
/// child (Swift, Kotlin).
fn callee_node<'a>(call: Node<'a>, fn_field: &str) -> Option<Node<'a>> {
    call.child_by_field_name(fn_field)
        .or_else(|| call.named_child(0))
}

/// The name of `node` if it is an identifier, else the first identifier in its
/// subtree (Go `expression_list`, patterns).
fn first_identifier(node: Node, src: &[u8], depth: usize) -> Option<String> {
    if depth > MAX_DEPTH {
        return None;
    }
    if node.kind() == "identifier" {
        return node.utf8_text(src).ok().map(String::from);
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if let Some(name) = first_identifier(child, src, depth + 1) {
            return Some(name);
        }
    }
    None
}

/// Depth-first walk collecting symbols, calls, and assignments. Call names are
/// the full callee text (`os.system`).
fn walk(node: Node, src: &[u8], spec: &LangSpec, ast: &mut Ast, depth: usize) {
    if depth > MAX_DEPTH {
        return;
    }
    let kind = node.kind();
    if spec.call_kinds.contains(&kind) {
        if let Some(callee) = callee_node(node, spec.fn_field) {
            if let Ok(name) = callee.utf8_text(src) {
                let line = callee.start_position().row as u32 + 1;
                ast.symbols.push(Symbol {
                    kind: "call".into(),
                    name: name.to_string(),
                    line,
                });
                let (mut arg_idents, mut arg_calls) = (Vec::new(), Vec::new());
                if let Some(args) = node.child_by_field_name(spec.args_field) {
                    collect_facts(
                        args,
                        src,
                        spec.call_kinds,
                        spec.fn_field,
                        &mut arg_idents,
                        &mut arg_calls,
                        depth,
                    );
                }
                ast.calls.push(Call {
                    callee: name.to_string(),
                    line,
                    arg_idents,
                    arg_calls,
                });
            }
        }
    } else if kind == spec.func_kind {
        if let Some(name_node) = node.child_by_field_name("name") {
            if let Ok(name) = name_node.utf8_text(src) {
                ast.symbols.push(Symbol {
                    kind: "function".into(),
                    name: name.to_string(),
                    line: name_node.start_position().row as u32 + 1,
                });
            }
        }
    } else if spec.assign_kinds.contains(&kind) {
        if let Some((target, rhs)) = assignment_parts(node) {
            // The target may be a bare identifier or wrap one (Go's
            // `expression_list`, a Rust pattern); take the first identifier.
            if let Some(name) = first_identifier(target, src, depth) {
                let (mut rhs_idents, mut rhs_calls) = (Vec::new(), Vec::new());
                collect_facts(
                    rhs,
                    src,
                    spec.call_kinds,
                    spec.fn_field,
                    &mut rhs_idents,
                    &mut rhs_calls,
                    depth,
                );
                ast.assigns.push(Assign {
                    target: name,
                    line: target.start_position().row as u32 + 1,
                    rhs_idents,
                    rhs_calls,
                });
            }
        }
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk(child, src, spec, ast, depth + 1);
    }
}

impl FileTask for AstExtractor {
    fn name(&self) -> &str {
        "ast"
    }

    fn needs(&self) -> ArtifactKind {
        ArtifactKind::Bytes
    }

    fn provides(&self) -> ArtifactKind {
        ArtifactKind::Ast
    }

    fn applies(&self, path: &Path) -> bool {
        spec_for(path).is_some()
    }

    fn run(&self, path: &Path, input: &Artifact) -> Result<Artifact> {
        let Artifact::Bytes(bytes) = input else {
            anyhow::bail!("ast: expected Bytes input");
        };
        let Some(spec) = spec_for(path) else {
            return Ok(Artifact::Ast(Ast::default()));
        };
        Ok(Artifact::Ast(parse(spec, bytes)))
    }
}

/// A dangerous sink: the classification carried onto a finding when a call to
/// it is seen.
struct Sink {
    rule: &'static str,
    severity: Severity,
    cwe: &'static str,
    what: &'static str,
}

/// Match a callee name to a dangerous sink, by full name or last component
/// (so both `system` and `os.system` resolve).
fn sink_for(name: &str) -> Option<Sink> {
    let last = name.rsplit('.').next().unwrap_or(name);
    let sink = |rule, severity, cwe, what| Sink {
        rule,
        severity,
        cwe,
        what,
    };
    // Rust/Go/C# exec sinks, matched on the full callee before the generic
    // last-component arms.
    if name.contains("Command::new") || name.contains("process::Command") {
        return Some(sink(
            "ast-process-command",
            Severity::High,
            "CWE-78",
            "process execution",
        ));
    }
    if name.contains("exec.Command") || name.contains("exec.CommandContext") {
        return Some(sink(
            "ast-exec-command",
            Severity::High,
            "CWE-78",
            "os/exec command",
        ));
    }
    if name.contains("Process.Start") {
        return Some(sink(
            "ast-process-start",
            Severity::High,
            "CWE-78",
            "Process.Start execution",
        ));
    }
    // C/C++ popen and exec*. Lua's `io.popen` lands here too.
    if last == "popen" || last.starts_with("execl") || last.starts_with("execv") {
        return Some(sink(
            "ast-c-exec",
            Severity::High,
            "CWE-78",
            "popen/exec process execution",
        ));
    }
    // PowerShell `Invoke-Expression`/`iex`, Lua `os.execute`/`loadstring`.
    // Bash `eval` hits the generic arm below.
    if name == "Invoke-Expression" || name.eq_ignore_ascii_case("iex") {
        return Some(sink(
            "ast-powershell-iex",
            Severity::High,
            "CWE-95",
            "PowerShell expression evaluation",
        ));
    }
    if name.contains("os.execute") {
        return Some(sink(
            "ast-lua-os-execute",
            Severity::High,
            "CWE-78",
            "Lua shell command execution",
        ));
    }
    if last == "loadstring" {
        return Some(sink(
            "ast-eval",
            Severity::High,
            "CWE-95",
            "code evaluation",
        ));
    }
    // Dart process execution (`Process.run`/`Process.start`/`Process.runSync`).
    if name.contains("Process.run") || name.contains("Process.start") {
        return Some(sink(
            "ast-dart-process",
            Severity::High,
            "CWE-78",
            "Dart process execution",
        ));
    }
    // Kotlin/JVM `ProcessBuilder(...)` construction to run a command.
    if name.contains("ProcessBuilder") {
        return Some(sink(
            "ast-process-builder",
            Severity::High,
            "CWE-78",
            "ProcessBuilder execution",
        ));
    }
    // Groovy `evaluate(...)` runs a string as code. Jenkins `sh`/`bat` aren't
    // flagged: without taint they're mostly literal commands.
    if last == "evaluate" {
        return Some(sink(
            "ast-groovy-evaluate",
            Severity::High,
            "CWE-95",
            "Groovy dynamic evaluation",
        ));
    }

    // Full names first, so `child_process.exec` isn't a bare `exec`.
    match (name, last) {
        ("child_process.exec" | "child_process.execSync", _) | (_, "execSync") => Some(sink(
            "ast-child-process",
            Severity::High,
            "CWE-78",
            "child_process shell execution",
        )),
        ("os.system", _) => Some(sink(
            "ast-os-command",
            Severity::High,
            "CWE-78",
            "shell command execution",
        )),
        ("yaml.load", _) => Some(sink(
            "ast-yaml-load",
            Severity::Medium,
            "CWE-502",
            "yaml.load without SafeLoader",
        )),
        (_, "loads") if name.starts_with("pickle") => Some(sink(
            "ast-pickle",
            Severity::High,
            "CWE-502",
            "pickle deserialization of untrusted data",
        )),
        // Generic sinks matched by the call's last component.
        (_, "eval") => Some(sink(
            "ast-eval",
            Severity::High,
            "CWE-95",
            "code evaluation",
        )),
        (_, "exec") => Some(sink(
            "ast-exec",
            Severity::High,
            "CWE-95",
            "dynamic code execution",
        )),
        (_, "system") => Some(sink(
            "ast-os-command",
            Severity::High,
            "CWE-78",
            "shell command execution",
        )),
        // `run` and `call` only count under `subprocess.`.
        ("subprocess.run" | "subprocess.call", _)
        | (_, "popen" | "Popen" | "check_output" | "check_call") => Some(sink(
            "ast-subprocess",
            Severity::Medium,
            "CWE-78",
            "subprocess execution (audit for shell=True / untrusted input)",
        )),
        _ => None,
    }
}

/// Flags calls to dangerous sinks found in the [`Ast`].
pub struct DangerousCallScanner;

impl FileTask for DangerousCallScanner {
    fn name(&self) -> &str {
        "ast-danger"
    }

    fn needs(&self) -> ArtifactKind {
        ArtifactKind::Ast
    }

    fn provides(&self) -> ArtifactKind {
        ArtifactKind::Matches
    }

    fn run(&self, path: &Path, input: &Artifact) -> Result<Artifact> {
        let Artifact::Ast(ast) = input else {
            anyhow::bail!("ast-danger: expected Ast input");
        };
        let path_str = path.to_string_lossy().into_owned();
        let mut matches = Vec::new();
        // `walk` pushes each call symbol together with its `Call`, so the
        // n-th call symbol is the n-th call.
        let mut calls = ast.calls.iter();
        for sym in &ast.symbols {
            if sym.kind != "call" {
                continue;
            }
            let call = calls
                .next()
                .filter(|c| c.callee == sym.name && c.line == sym.line);
            if let Some(sink) = sink_for(&sym.name) {
                // A subprocess call whose arguments are all literals runs a
                // fixed command: nothing to inject. `shell=True` with a
                // literal string is still fixed.
                if sink.rule == "ast-subprocess"
                    && call.is_some_and(|c| c.arg_idents.is_empty() && c.arg_calls.is_empty())
                {
                    continue;
                }
                matches.push(Match {
                    rule: sink.rule.into(),
                    path: path_str.clone(),
                    line: sym.line,
                    col: 1,
                    snippet: Snippet::describe(format!("call to {} ({})", sym.name, sink.what)),
                    severity: Some(sink.severity),
                    cwe: Some(sink.cwe.into()),
                    cve: None,
                    known_exploited: None,
                    epss: None,
                    key: None,
                });
            }
        }
        Ok(Artifact::Matches(matches))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deep nesting must not overflow the stack.
    #[test]
    fn deep_nesting_does_not_overflow_the_stack() {
        let n = 100_000;
        let src = format!("x = {}1{};\nfoo(y);\n", "[".repeat(n), "]".repeat(n));
        let ast = ast_of("deep.js", &src);
        assert_eq!(ast.lang, "javascript");
    }

    fn ast_of(path: &str, src: &str) -> Ast {
        let spec = spec_for(Path::new(path)).expect("supported language");
        parse(spec, src.as_bytes())
    }

    fn findings(path: &str, src: &str) -> Vec<Match> {
        let ast = ast_of(path, src);
        let Artifact::Matches(m) = DangerousCallScanner
            .run(Path::new(path), &Artifact::Ast(ast))
            .unwrap()
        else {
            unreachable!()
        };
        m
    }

    #[test]
    fn python_extracts_calls_and_functions() {
        let ast = ast_of("m.py", "def handler(req):\n    return os.system(req)\n");
        assert_eq!(ast.lang, "python");
        assert!(ast
            .symbols
            .iter()
            .any(|s| s.kind == "function" && s.name == "handler"));
        assert!(ast
            .symbols
            .iter()
            .any(|s| s.kind == "call" && s.name == "os.system"));
    }

    #[test]
    fn python_flags_os_system_and_eval() {
        let m = findings(
            "m.py",
            "x = eval(data)\nos.system('rm -rf ' + arg)\nsafe = len(items)\n",
        );
        let rules: Vec<&str> = m.iter().map(|x| x.rule.as_str()).collect();
        assert!(rules.contains(&"ast-eval"), "{rules:?}");
        assert!(rules.contains(&"ast-os-command"), "{rules:?}");
        assert_eq!(m.len(), 2, "len() is not a sink: {m:?}");
        // Line numbers come from the parse tree.
        let eval = m.iter().find(|x| x.rule == "ast-eval").unwrap();
        assert_eq!(eval.line, 1);
    }

    #[test]
    fn comments_and_strings_are_not_flagged() {
        // "eval" in a comment or string must not match.
        let m = findings("m.py", "# call eval here later\nmsg = 'do not eval this'\n");
        assert!(m.is_empty(), "{m:?}");
    }

    #[test]
    fn javascript_flags_child_process_exec() {
        let m = findings(
            "s.js",
            "function run(cmd) {\n  child_process.exec(cmd);\n}\n",
        );
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].rule, "ast-child-process");
        assert_eq!(m[0].severity, Some(Severity::High));
    }

    #[test]
    fn pickle_loads_is_deserialization() {
        let m = findings("m.py", "obj = pickle.loads(blob)\n");
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].rule, "ast-pickle");
        assert_eq!(m[0].cwe.as_deref(), Some("CWE-502"));
    }

    #[test]
    fn extractor_applies_by_extension_only() {
        assert!(AstExtractor.applies(Path::new("a/b.py")));
        assert!(AstExtractor.applies(Path::new("x.mjs")));
        assert!(!AstExtractor.applies(Path::new("x.txt")));
        assert!(!AstExtractor.applies(Path::new("Cargo.toml")));
    }

    #[test]
    fn unparsable_input_yields_empty_ast_not_error() {
        // Even gibberish parses (tree-sitter is error-tolerant); no sinks.
        let m = findings("m.py", ")(*&^%$ not python @@@");
        assert!(m.is_empty());
    }

    #[test]
    fn subprocess_run_and_call_are_flagged() {
        let m = findings("m.py", "subprocess.run(cmd)\nsubprocess.call(cmd)\n");
        let n = m.iter().filter(|x| x.rule == "ast-subprocess").count();
        assert_eq!(n, 2, "{m:?}");
    }

    #[test]
    fn a_subprocess_call_with_only_literals_is_not_flagged() {
        let m = findings(
            "m.py",
            "subprocess.run([\"ls\", \"-l\"], check=True)\nsubprocess.run([\"ls\", path], check=True)\n",
        );
        let lines: Vec<u32> = m
            .iter()
            .filter(|x| x.rule == "ast-subprocess")
            .map(|x| x.line)
            .collect();
        assert_eq!(lines, [2], "{m:?}");
    }

    #[test]
    fn a_literal_call_does_not_hide_another_on_its_line() {
        let m = findings(
            "m.py",
            "subprocess.run([\"true\"]) if dry else subprocess.run(cmd)\n",
        );
        let n = m.iter().filter(|x| x.rule == "ast-subprocess").count();
        assert_eq!(n, 1, "{m:?}");
    }

    #[test]
    fn subprocess_and_bare_exec_and_system() {
        let m = findings(
            "m.py",
            "subprocess.Popen(cmd)\nsubprocess.check_output(cmd)\nexec(src)\nsystem(cmd)\n",
        );
        let rules: Vec<&str> = m.iter().map(|x| x.rule.as_str()).collect();
        assert!(rules.contains(&"ast-subprocess"), "{rules:?}");
        assert!(rules.contains(&"ast-exec"), "{rules:?}");
        assert!(rules.contains(&"ast-os-command"), "{rules:?}");
        // Two subprocess calls (Popen + check_output) plus exec + system.
        assert_eq!(m.len(), 4, "{m:?}");
    }

    #[test]
    fn yaml_load_is_flagged() {
        let m = findings("m.py", "cfg = yaml.load(text)\n");
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].rule, "ast-yaml-load");
        assert_eq!(m[0].severity, Some(Severity::Medium));
    }

    #[test]
    fn safe_calls_produce_nothing() {
        let m = findings("m.py", "print(x)\nfoo.bar(y)\njson.dumps(z)\n");
        assert!(m.is_empty(), "{m:?}");
    }

    #[test]
    fn javascript_extracts_functions() {
        let ast = ast_of("s.js", "function greet(name) { return name; }\n");
        assert_eq!(ast.lang, "javascript");
        assert!(ast
            .symbols
            .iter()
            .any(|s| s.kind == "function" && s.name == "greet"));
    }

    #[test]
    fn extractor_run_on_unsupported_path_is_empty_ast() {
        let Artifact::Ast(ast) = AstExtractor
            .run(
                Path::new("notes.txt"),
                &Artifact::Bytes(b"eval(x)".to_vec()),
            )
            .unwrap()
        else {
            unreachable!()
        };
        assert!(ast.symbols.is_empty());
        assert!(ast.lang.is_empty());
    }

    #[test]
    fn tasks_reject_wrong_artifact_inputs() {
        let e1 = AstExtractor
            .run(Path::new("m.py"), &Artifact::Matches(vec![]))
            .unwrap_err();
        assert!(e1.to_string().contains("expected Bytes"), "{e1}");
        let e2 = DangerousCallScanner
            .run(Path::new("m.py"), &Artifact::Bytes(vec![]))
            .unwrap_err();
        assert!(e2.to_string().contains("expected Ast"), "{e2}");
    }

    #[test]
    fn go_flags_exec_command() {
        let m = findings(
            "m.go",
            "func run(c string) {\n  exec.Command(\"sh\", \"-c\", c)\n}\n",
        );
        assert!(m.iter().any(|x| x.rule == "ast-exec-command"), "{m:?}");
    }

    #[test]
    fn rust_flags_process_command() {
        let m = findings(
            "m.rs",
            "fn run(c: &str) {\n  std::process::Command::new(c);\n}\n",
        );
        assert!(m.iter().any(|x| x.rule == "ast-process-command"), "{m:?}");
    }

    #[test]
    fn java_flags_runtime_exec() {
        let m = findings(
            "M.java",
            "class M { void r(String c) { Runtime.getRuntime().exec(c); } }",
        );
        assert!(m.iter().any(|x| x.rule == "ast-exec"), "{m:?}");
    }

    #[test]
    fn c_flags_system_and_popen() {
        let m = findings("m.c", "void r(char* c){ system(c); popen(c, \"r\"); }");
        let rules: Vec<&str> = m.iter().map(|x| x.rule.as_str()).collect();
        assert!(rules.contains(&"ast-os-command"), "{rules:?}");
        assert!(rules.contains(&"ast-c-exec"), "{rules:?}");
    }

    #[test]
    fn typescript_flags_child_process() {
        let m = findings("s.ts", "function r(c: string) { child_process.exec(c); }");
        assert!(m.iter().any(|x| x.rule == "ast-child-process"), "{m:?}");
    }

    #[test]
    fn go_taint_from_form_value() {
        // Go: r.FormValue is a source; passing it to exec.Command is injection.
        let ast = ast_of(
            "h.go",
            "func h(r int) {\n  c := r.FormValue(\"cmd\")\n  exec.Command(c)\n}\n",
        );
        let Artifact::Matches(m) = crate::taint::TaintScanner
            .run(Path::new("h.go"), &Artifact::Ast(ast))
            .unwrap()
        else {
            unreachable!()
        };
        assert!(
            m.iter().any(|x| x.rule == "taint-command-injection"),
            "{m:?}"
        );
    }

    #[test]
    fn bash_flags_eval_but_not_ordinary_commands() {
        let m = findings("s.sh", "cat f.txt\neval \"$USER_INPUT\"\necho done\n");
        assert_eq!(m.len(), 1, "only eval is a sink: {m:?}");
        assert_eq!(m[0].rule, "ast-eval");
        assert_eq!(m[0].line, 2);
    }

    #[test]
    fn bash_extracts_functions_and_commands() {
        let ast = ast_of("s.bash", "deploy() {\n  rsync -a . host:/srv\n}\n");
        assert_eq!(ast.lang, "bash");
        assert!(ast
            .symbols
            .iter()
            .any(|s| s.kind == "function" && s.name == "deploy"));
        assert!(ast
            .symbols
            .iter()
            .any(|s| s.kind == "call" && s.name == "rsync"));
    }

    #[test]
    fn lua_flags_os_execute_popen_and_loadstring() {
        let m = findings(
            "s.lua",
            "os.execute(c)\nio.popen(c)\nloadstring(s)\nprint(x)\n",
        );
        let rules: Vec<&str> = m.iter().map(|x| x.rule.as_str()).collect();
        assert!(rules.contains(&"ast-lua-os-execute"), "{rules:?}");
        assert!(rules.contains(&"ast-c-exec"), "{rules:?}");
        assert!(rules.contains(&"ast-eval"), "{rules:?}");
        assert_eq!(m.len(), 3, "print is not a sink: {m:?}");
    }

    #[test]
    fn ruby_flags_system_and_eval() {
        let m = findings("s.rb", "def r(c)\n  system(c)\n  eval(s)\nend\n");
        let rules: Vec<&str> = m.iter().map(|x| x.rule.as_str()).collect();
        assert!(rules.contains(&"ast-os-command"), "{rules:?}");
        assert!(rules.contains(&"ast-eval"), "{rules:?}");
    }

    #[test]
    fn ruby_taint_from_argv() {
        // c = ARGV[0]; system(c): ARGV is a source, system a sink.
        let ast = ast_of("s.rb", "c = ARGV[0]\nsystem(c)\n");
        let Artifact::Matches(m) = crate::taint::TaintScanner
            .run(Path::new("s.rb"), &Artifact::Ast(ast))
            .unwrap()
        else {
            unreachable!()
        };
        assert!(
            m.iter().any(|x| x.rule == "taint-command-injection"),
            "{m:?}"
        );
    }

    #[test]
    fn dart_flags_process_run() {
        let m = findings("m.dart", "main() {\n  Process.run('sh', ['-c', c]);\n}\n");
        assert!(m.iter().any(|x| x.rule == "ast-dart-process"), "{m:?}");
    }

    #[test]
    fn swift_flags_system() {
        // Swift puts the callee positionally: the callee_node fallback.
        let m = findings("m.swift", "func r(c: String) {\n  system(c)\n}\n");
        assert!(m.iter().any(|x| x.rule == "ast-os-command"), "{m:?}");
    }

    #[test]
    fn kotlin_flags_process_builder() {
        let m = findings(
            "M.kt",
            "fun r(c: String) {\n  val p = ProcessBuilder(c)\n}\n",
        );
        assert!(m.iter().any(|x| x.rule == "ast-process-builder"), "{m:?}");
    }

    #[test]
    fn jenkinsfile_flags_groovy_evaluate() {
        // Selected by the `Jenkinsfile` filename (no extension), parsed as
        // Groovy; `evaluate(...)` is a dynamic-code sink.
        let m = findings(
            "Jenkinsfile",
            "node {\n  def c = params.CMD\n  evaluate(c)\n}\n",
        );
        assert_eq!(spec_for(Path::new("Jenkinsfile")).unwrap().lang, "groovy");
        assert!(m.iter().any(|x| x.rule == "ast-groovy-evaluate"), "{m:?}");
    }

    #[test]
    fn new_languages_selected_by_extension() {
        for (path, lang) in [
            ("x.rb", "ruby"),
            ("x.dart", "dart"),
            ("x.swift", "swift"),
            ("x.kt", "kotlin"),
            ("x.kts", "kotlin"),
            ("x.groovy", "groovy"),
            ("x.gradle", "groovy"),
        ] {
            assert_eq!(spec_for(Path::new(path)).expect(path).lang, lang, "{path}");
        }
    }

    #[test]
    fn powershell_flags_invoke_expression() {
        let m = findings("s.ps1", "$c = $args[0]\nInvoke-Expression $c\nGet-Date\n");
        assert_eq!(m.len(), 1, "only Invoke-Expression is a sink: {m:?}");
        assert_eq!(m[0].rule, "ast-powershell-iex");
        assert_eq!(m[0].cwe.as_deref(), Some("CWE-95"));
    }

    #[test]
    fn csharp_flags_process_start() {
        let m = findings("M.cs", "class M { void r(string c){ Process.Start(c); } }");
        assert!(m.iter().any(|x| x.rule == "ast-process-start"), "{m:?}");
    }

    #[test]
    fn csharp_taint_from_console_readline() {
        // `var x = Console.ReadLine()`: the initializer is an unnamed child,
        // so this hits the positional rhs fallback.
        let ast = ast_of(
            "M.cs",
            "class M { void r(){ var c = Console.ReadLine(); Process.Start(c); } }",
        );
        let Artifact::Matches(m) = crate::taint::TaintScanner
            .run(Path::new("M.cs"), &Artifact::Ast(ast))
            .unwrap()
        else {
            unreachable!()
        };
        assert!(
            m.iter().any(|x| x.rule == "taint-command-injection"),
            "{m:?}"
        );
    }

    #[test]
    fn script_languages_are_selected_by_extension() {
        for (path, lang) in [
            ("x.sh", "bash"),
            ("x.bash", "bash"),
            ("x.lua", "lua"),
            ("x.ps1", "powershell"),
            ("x.psm1", "powershell"),
            ("x.cs", "csharp"),
        ] {
            let spec = spec_for(Path::new(path)).expect(path);
            assert_eq!(spec.lang, lang, "{path}");
        }
    }

    #[test]
    fn every_grammar_loads() {
        // A grammar ABI mismatch fails `set_language` and silently gives an
        // empty AST, so parse something trivial in each language.
        for spec in specs() {
            let ast = parse(spec, b"x");
            assert_eq!(ast.lang, spec.lang, "{} failed to load", spec.lang);
        }
    }

    #[test]
    fn task_metadata_is_stable() {
        assert_eq!(AstExtractor.name(), "ast");
        assert_eq!(AstExtractor.needs(), ArtifactKind::Bytes);
        assert_eq!(AstExtractor.provides(), ArtifactKind::Ast);
        assert_eq!(DangerousCallScanner.name(), "ast-danger");
        assert_eq!(DangerousCallScanner.needs(), ArtifactKind::Ast);
        assert_eq!(DangerousCallScanner.provides(), ArtifactKind::Matches);
    }
}
