# METADATA
# title: SSH port exposed
# description: Exposing port 22 means an SSH server in the container, one more way in and a sign the container is used like a VM.
# custom:
#   id: DS-0004
#   aliases:
#     - DS004
#   severity: MEDIUM
#   recommended_action: Remove port 22 from EXPOSE.
#   input:
#     selector:
#     - type: dockerfile
package exfil.dockerfile.DS004

import rego.v1

deny contains res if {
	some s in input.Stages
	some c in s.Commands
	c.Cmd == "expose"
	some p in c.Value
	split(p, "/")[0] == "22"
	res := result.new("EXPOSE opens port 22 (SSH)", c)
}
