# METADATA
# title: Image runs as root
# description: A container that runs as root turns any escape from the application into root in the container, and often on the host.
# custom:
#   id: DS-0002
#   aliases:
#     - DS002
#   severity: HIGH
#   recommended_action: Add a USER instruction naming a non-root user to the final stage.
#   input:
#     selector:
#     - type: dockerfile
package exfil.dockerfile.DS002

import rego.v1

final := input.Stages[count(input.Stages) - 1]

users := [c | some c in final.Commands; c.Cmd == "user"]

root(u) if split(u, ":")[0] in {"root", "0"}

deny contains res if {
	count(users) > 0
	last := users[count(users) - 1]
	root(last.Value[0])
	res := result.new("The image runs as root: the final stage's last USER is root", last)
}

deny contains res if {
	count(input.Stages) > 0
	count(users) == 0
	res := result.new("The final stage has no USER instruction, so the image runs as root", final.Commands[0])
}
