# Rules

What each finding means and what to do about it. Findings link here by rule
id: SARIF reports carry the link as each rule's help URL, which GitHub code
scanning shows on the alert.

Rules that come from datasets you add (IOC feeds, gitleaks configs, YARA
and ClamAV signatures, Rego checks) are described by their own source.

## Secrets

A credential in a file is a credential anyone with the file has. Deleting it
isn't enough once it's been committed, shared or shipped: rotate it first,
then remove it, and if it was in git, assume it's in every clone.

### aws-access-key-id

An AWS access key ID (`AKIA…`, `ASIA…`). Deactivate the key in IAM, create
a new one if something still needs it, and check CloudTrail for use you don't
recognize. Move the key to a secrets manager or the instance's role.

### github-token

A GitHub token (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`). Revoke it under
Settings → Developer settings, or the organization's token list, and check
the audit log. GitHub may already have revoked it if it was pushed publicly.

### slack-token

A Slack API token. Revoke it from the app's OAuth settings and issue a new
one. Check the workspace's access logs for its use.

### private-key-block

A PEM private key (RSA, EC, DSA, OpenSSH or PGP). Treat the key as public:
replace it, revoke any certificate issued for it, and remove the old public
key from wherever it's trusted (`authorized_keys`, a CA, a keyserver).

### generic-api-key

A hard-coded value assigned to something named like an API key, secret key
or auth token. Rotate it with whoever issued it and load it from the
environment or a secrets manager instead.

### password-in-url

A URL with a username and password in it (`https://user:pass@host`). These
end up in logs, shell history and proxies. Change the password and pass
credentials separately.

## Dependencies

### vulnerable-dependency

A locked package version is affected by a published advisory (CVE, GHSA,
OSV). The finding names the advisory, the fixed version when there is one,
and the command that upgrades it with your lockfile's tool. When the advisory
is in CISA's Known Exploited list or has a high EPSS score, the finding says
so, and those go first.

If there's no fix yet, check whether you use the affected code path, and
suppress with a reason (see [Suppressing Findings](suppressing.md)) once
you've decided. `--ignore-unfixed` hides advisories with no fixed version.

### vulnerability-data-missing

A lockfile was found but there's no vulnerability data for its ecosystem, so
it wasn't checked. This isn't a clean result. Run the
`exfil dataset update` command the finding names.

### dependency-check-incomplete

A lockfile was only partly checked: it didn't parse, or some versions weren't
ones exfil could compare (a version range, a property from a parent POM, a
floating version). The finding lists them. Pin exact versions or commit the
real lockfile. For a `.csproj` with a floating version (`1.0.*`) or a range,
`exfil dataset update versions://nuget` looks up what nuget.org has, and the
next scan resolves it the way a restore would.

### os-packages-not-checked

An image's OS packages couldn't be checked: the distribution isn't one OSV
covers, or the package database format isn't supported yet.

### supply-chain-known-malware

A dependency is a published malicious package (an OSV `MAL-` report or the
known-malware list). Remove it, rotate any secrets the machine that installed
it could reach, and look for what its install script did.

### supply-chain-typosquat

A dependency's name is one typo or lookalike character away from a popular
package. Check that you meant this package and not the popular one.

### supply-chain-install-hook

A package runs a script when it's installed (`preinstall`, `postinstall`,
`install`). Read what it does. If you don't need it, install with scripts
turned off (`npm ci --ignore-scripts`).

### supply-chain-insecure-source

A dependency comes from an unencrypted (`http://`) or otherwise untrusted
source, where anyone on the path can swap it. Point it at an HTTPS registry.

### license-denied

A package's license is on your `[plugins.license] deny` list, and no choice
in its license expression avoids it. Replace the package, or get the use
cleared and suppress the finding with the reason.

### license-not-allowed

You set `[plugins.license] allow`, and no choice in this package's license
expression is all on it. Either the license is fine and belongs on the list,
or the package needs replacing.

## Code {#code}

### ast {#ast}

`ast-*` findings are calls that run code or commands built at run time:
`eval`, `exec`, `os.system`, `subprocess` with a shell, `child_process`,
PowerShell `Invoke-Expression`, `pickle.loads`, `yaml.load` and their
equivalents in other languages. Each is fine with fixed input and dangerous
with input an attacker controls. Pass arguments as a list instead of a shell
string, use a safe loader (`yaml.safe_load`, `json`), or validate the input
against an allowlist.

### taint {#taint}

`taint-*` findings follow data from a source an attacker controls (request
parameters, environment, files) into one of the calls above, through
variables and function calls. `taint-command-injection` reaches a command,
`taint-code-injection` reaches an interpreter. Fix it where the data enters:
validate it, or keep it out of the command or code entirely.

## Personal data {#pii}

`pii-*` findings are personal data in files: `pii-email`, `pii-phone`,
`pii-ssn` (US Social Security numbers), `pii-credit-card` (numbers that pass
the Luhn check) and `pii-iban`. Snippets are masked. Check whether the file
should hold it at all, and whether it's test data. Real card numbers fall
under PCI DSS.

### breach-email

An email address that appears in a breach list you loaded. The account's
password may be known to attackers: have it changed and turn on two-factor
authentication.

## Photo and document metadata

### exif-gps-location

A photo records where it was taken. The snippet is rounded to about 11 km.
Strip metadata before publishing (`exiftool -all= photo.jpg`, or the export
option in most editors).

### exif-camera-owner

A photo or document names its owner, photographer or author. Strip it before
publishing if that person shouldn't be identified.

### exif-device-serial

A camera or lens serial number, which ties every photo from that device
together. Strip it before publishing.

### xmp-editing-software

The software a file was made or edited with. Usually harmless, but it shows a
file was edited and tells an attacker what you run.

### xmp-document-id

The XMP document ID that links an edited copy to its original and to other
copies. It can connect an anonymous file to one you published under your
name.

## Logs {#logs}

`log-*` findings are security events in log files: failed and successful
logins (`log-auth-failure`, `log-auth-success`), attempts with unknown users
(`log-invalid-user`), `sudo` and `su` use (`log-sudo-command`,
`log-su-failure`) and root sessions (`log-root-session`). Many failures from
one address look like password guessing. A success right after them, or root
activity you can't explain, needs a closer look.

## Network and threat intelligence

### ioc {#ioc}

A file hash, fuzzy hash, domain, IP or URL from an IOC feed you loaded. The
finding names the feed. A hash match means the file is a known malicious
sample. Isolate the machine and investigate. A fuzzy-hash match means the
file is very similar to one.

### typosquat-domain

A domain that imitates a well-known one, as used in phishing. Check where it
appears and block it if nothing legitimate needs it.

### brand-subdomain

A domain that puts a well-known brand in a subdomain of an unrelated domain
(`paypal.com.example.net`). A common phishing trick.

### dns-private-resolution

A public name that resolves to a private address. This can be a split-horizon
setup, or DNS rebinding aimed at internal services.

### whois-newly-registered

A domain registered very recently. New domains are often used for phishing
and malware. Treat it with suspicion until you know what it is.

## Signatures and checks

### misconfig {#misconfig}

`misconfig:<id>` findings are infrastructure checks (Dockerfiles, Kubernetes,
Terraform, Helm, CloudFormation). The id is the check's own, and its message
says what to change.

### yara {#yara}

`yara:<rule>` findings are matches against YARA rules you loaded. The rule's
author describes what it detects.

### clamav {#clamav}

`clamav:<signature>` findings are ClamAV signature matches: known malware.
Isolate the file and investigate.
