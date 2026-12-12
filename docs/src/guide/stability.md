# Versioning and Stability

What you can rely on between exfil releases, so a CI job or a script that
reads exfil's output doesn't break on an upgrade.

## Version numbers

exfil uses [semantic versioning](https://semver.org). Until 1.0:

- A patch release (`0.4.1` → `0.4.2`) only fixes things. Nothing you rely on
  below changes.
- A minor release (`0.4` → `0.5`) can change something below, and the
  changelog says what under a **Breaking** heading.

From 1.0 on, only a major release changes them.

## What's covered

- **Exit codes**: 0 passed, 1 exfil failed, 2 the `--fail-on` gate failed,
  130 interrupted.
- **Commands and flags**: the names and meaning of every documented command
  and flag.
- **The JSON report**: the field names and their meaning. The report carries
  `report_version` (now 1), which goes up whenever a field is renamed,
  removed or changes meaning.
- **SARIF**: SARIF 2.1.0, with rule ids as the `ruleId`.
- **Rule ids**: a rule keeps its id, since suppressions and baselines refer
  to it. Renaming one counts as a breaking change.
- **Suppressions**: `exfil:ignore`, `.exfilignore` and `.exfil-baseline.json`
  keep working the way [Suppressing Findings](suppressing.md) describes.
- **MCP**: tool names and their parameters.

## What isn't

- New findings. A new rule or new advisory data can fail a gate that passed
  yesterday, which is the point. Pin the data with the ruleset fingerprint
  if you need a repeatable result (see
  [What a report was built from](ci.md#what-a-report-was-built-from)).
- Adding things: new commands, flags, report fields, rules and MCP tools can
  come in any release. Readers of the JSON report should ignore fields they
  don't know.
- Text output, including the text and markdown reports, progress lines and
  warnings. Parse JSON or SARIF instead.
- The store's layout on disk. A new version may rescan to rebuild it.
- Rust crate APIs. The crates are published for exfil's own use.

## Deprecation

A flag, command, field or MCP tool that's going away first gets a warning
for at least one minor release, with what to use instead, and a line in the
changelog. Only then is it removed.
