# METADATA
# title: ADD used for local files
# description: ADD also fetches URLs and unpacks archives; for a plain local file COPY says what it does and does nothing more.
# custom:
#   id: DS-0005
#   aliases:
#     - DS005
#   severity: LOW
#   recommended_action: Use COPY for local files.
#   input:
#     selector:
#     - type: dockerfile
package exfil.dockerfile.DS005

import rego.v1

deny contains res if {
	some s in input.Stages
	some c in s.Commands
	c.Cmd == "add"
	count(c.Value) > 1
	some src in array.slice(c.Value, 0, count(c.Value) - 1)
	not regex.match(`^(https?|git)://|^git@`, src)
	not regex.match(`\.(tar|tgz|tar\.gz|tar\.bz2|tbz2?|tar\.xz|txz|tar\.zst)$`, src)
	res := result.new(sprintf("ADD %q copies a local file; use COPY", [src]), c)
}
