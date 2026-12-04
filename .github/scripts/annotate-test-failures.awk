# Turn `cargo test` output into GitHub error annotations, which are public:
# one summary of every failed test, then each failure's captured output.
function esc(s) { gsub(/%/, "%25", s); gsub(/\r/, "", s); return s }
function title(s) { s = esc(s); gsub(/:/, "%3A", s); gsub(/,/, "%2C", s); return s }
function flush() {
    if (name != "" && shown < 8) { printf "::error title=%s::%s\n", title(name), buf; shown++ }
    name = ""
}
/^---- .* stdout ----$/ { flush(); name = $2; buf = ""; n = 0; next }
name != "" && (/^---- / || /^failures:$/ || /^test result:/ || /^successes:$/) { flush() }
name != "" { if (n < 25) { buf = buf esc($0) "%0A"; n++ } }
/^test .* \.\.\. FAILED$/ { failed = failed esc($2) "%0A" }
/^error(\[E[0-9]+\])?: / && !/^error: test failed/ && !/^error: [0-9]+ targets? failed/ { build = build esc($0) "%0A" }
END {
    flush()
    if (failed != "") printf "::error title=Failed tests::%s\n", failed
    if (build != "") printf "::error title=Build errors::%s\n", substr(build, 1, 3000)
}
