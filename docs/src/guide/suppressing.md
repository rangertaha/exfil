# Suppressing Findings

Once you've looked at a finding and decided it's fine, you can hide it. Hidden
findings stay in the store. Reports and `--fail-on` leave them out, and the
text report says how many were hidden. The JSON report lists them under
`suppressed` with the reason, and SARIF marks them as suppressed so code
scanning shows them as dismissed.

There are three ways to hide a finding. Take one away and its findings come
back on the next report, no rescan needed.

exfil looks for these files where the scan found each file, so `exfil
search`, reports and the MCP server agree whatever directory you run them
from. Findings from URLs, images and other hosts skip the files on your disk.

## Inline comments

Put `exfil:ignore` in a comment on the line, or alone on the line above it.
Anything after it is the reason.

```python
API_KEY = "AKIA..."  # exfil:ignore test account, no permissions

# exfil:ignore[generic-password] placeholder for the docs
password = "changeme"
```

`exfil:ignore[rule-a,rule-b]` only hides those rules. A bare `exfil:ignore`
hides every rule on that line. Any comment style works (`#`, `//`, `/* */`,
`<!-- -->`, `--`).

Inline comments only apply to files on disk. Findings inside archives and
images can't carry one, so use `.exfilignore` for those.

## .exfilignore

A `.exfilignore` file hides findings in the files it matches. exfil uses the
closest one in or above the file's directory, up to where the scan started,
or the repository root when it can't tell. Files further up, like one someone
else left in `/tmp`, aren't read. Patterns follow `.gitignore`
rules. To hide only one rule, put the rule name before the pattern. Rule
names always have a dash, underscore or colon, so a pattern with a space in
it (`old notes.txt`) still reads as one pattern. Comment lines right above a
pattern are its reason. A `!pattern` keeps a file, and the closest file
decides, so a `!` in a subdirectory's `.exfilignore` wins over a pattern
further up.

```
# test fixtures hold fake keys
tests/fixtures/

# example URLs in the docs
http-url docs/**/*.md
```

## Baseline

A baseline hides everything a scan has already found, so only new findings
show up. That helps when you add exfil to an old project.

```sh
exfil scan .
exfil baseline .
git add .exfil-baseline.json
```

`exfil baseline` writes `.exfil-baseline.json` in the directory you give it.
Each finding is stored by rule, path and a hash of the matched value, but not
the line number. For a private key that's the whole key, not just its
`BEGIN` line, so a new key in the same file shows up. Editing above a finding or elsewhere on its line doesn't
bring it back, and neither does scanning with `--show-secrets`. Changing the
matched value does. Run `exfil baseline` again when you've fixed some
findings and want the file to shrink. A baseline is read up to where the
scan started, the same as `.exfilignore`.

Findings from log files are the exception: they're stored by the whole line,
since the matched words alone don't tell one log entry from the next.
