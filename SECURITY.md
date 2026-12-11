# Security Policy

exfil is a security tool, so the security of exfil itself matters. This
document explains how to report a vulnerability and what support you can expect.

## Supported versions

exfil is pre-1.0 and moves fast. Security fixes are made against the `main`
branch and the most recent tagged release. There is no long-term-support
branch yet; once exfil reaches 1.0 this policy will name the supported release
lines.

| Version | Supported |
|---|---|
| `main` (unreleased) | ✅ |
| Latest `0.x` tag | ✅ |
| Older `0.x` tags | ❌ |

## Reporting a vulnerability

**Please do not open a public issue for a security vulnerability.**

Report privately through GitHub's
[security advisory form](https://github.com/Rangertaha/exfil/security/advisories/new),
which lets us discuss and fix the issue before it is disclosed. If you cannot
use that form, open a minimal public issue that says only "security report —
please provide a private channel" and we will follow up.

When reporting, please include:

- the exfil version (`exfil --version`) and platform;
- a description of the issue and its impact;
- steps to reproduce, ideally a minimal scan target or input file;
- any proof-of-concept, and whether the issue is already public.

## What to expect

- **Acknowledgement** within a few business days.
- An initial assessment (severity, affected versions) once reproduced.
- A fix on `main` and a patch release for the affected `0.x` line.
- Credit in the release notes and the published advisory, unless you prefer to
  remain anonymous.

## Scope

In scope: the exfil binary and crates, the MCP server, the dataset/source
fetchers, and anything that processes untrusted scan input (archives, package
manifests, images, remote targets).

Because exfil parses hostile input by design, we are especially interested in:

- memory-unsafety or panics reachable from a crafted scan target (`unsafe_code`
  is denied workspace-wide, but dependencies and parser logic still matter);
- decompression/parse resource-exhaustion (zip bombs, deeply nested archives)
  beyond the existing depth and size caps;
- path traversal or writes outside the intended store/output locations;
- SSRF or credential leakage in the remote/image/cloud target fetchers;
- a scan that silently fails to examine content without reporting it as
  unexamined (a correctness-of-coverage issue, which for a security tool is a
  security issue).

Out of scope: vulnerabilities in software that exfil *reports on*, and findings
produced by running exfil against third-party code.
