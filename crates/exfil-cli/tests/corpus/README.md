# Accuracy corpus

Files with known answers. `tests/accuracy.rs` scans them with the real
binary, next to the cases it generates (secrets are built at test time so the
repo never holds a whole one), and fails on anything it misses or anything
extra it reports.

`expect.toml` lists the rules each file must set off. A file that isn't in it
must stay quiet.

## A false positive someone reported

Put the file, or the smallest part of it that still fires, under
`false-positives/<short-name>/` with the same path it had, so the path-based
checks see it the same way. Don't add it to `expect.toml`. The test fails
until the false positive is fixed, which is the point. To merge the file before
the fix, list it in `KNOWN_FALSE_POSITIVES` in `tests/accuracy.rs` with the
reason.

Take out anything private first. A file that needs a real-looking secret to
reproduce belongs in the generated cases in `accuracy.rs` instead.
