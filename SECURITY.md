# Security Policy

How to report a vulnerability in exfil and what to expect after you do.

## Supported versions

exfil is pre-1.0 and changes quickly. Security fixes go into `main` and the most
recent tagged release. There's no long-term-support branch yet. Once exfil hits
1.0 this page will list the supported release lines.

| Version | Supported |
|---|---|
| `main` (unreleased) | ✅ |
| Latest `0.x` tag | ✅ |
| Older `0.x` tags | ❌ |

## Reporting a vulnerability

Please don't open a public issue for a security vulnerability.

Report it privately through GitHub's
[security advisory form](https://github.com/Rangertaha/exfil/security/advisories/new)
so it can be fixed before it's disclosed. If you can't use that form, open a
public issue that says only "security report, please provide a private channel"
and we'll follow up.

Include:

- the exfil version (`exfil --version`) and platform
- what the issue is and its impact
- steps to reproduce, ideally a small scan target or input file
- any proof of concept, and whether the issue is already public

## What to expect

- Acknowledgement within a few business days.
- An initial assessment (severity, affected versions) once it's reproduced.
- A fix on `main` and a patch release for the affected `0.x` line.
- Credit in the release notes and the advisory, unless you'd rather stay
  anonymous.

## Scope

In scope: the exfil binary and crates, the MCP server, the dataset/source
fetchers, and anything that processes untrusted scan input (archives, package
manifests, images, remote targets).

exfil parses hostile input on purpose, so we especially want to hear about:

- memory-unsafety or panics reachable from a crafted scan target (`unsafe_code`
  is denied workspace-wide, but dependencies and parser logic still count)
- decompression or parse resource exhaustion (zip bombs, deeply nested
  archives) beyond the existing depth and size caps
- path traversal or writes outside the intended store/output locations
- SSRF or credential leaks in the remote/image/cloud target fetchers
- a scan that silently skips content without reporting it as unexamined (for a
  security tool, a coverage bug is a security bug)

Out of scope: vulnerabilities in software that exfil reports on, and findings
from running exfil against third-party code.
