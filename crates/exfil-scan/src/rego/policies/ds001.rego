# METADATA
# title: Base image is not pinned
# description: An image with no tag, or the latest tag, changes under you; a rebuild can pull something else.
# custom:
#   id: DS-0001
#   aliases:
#     - DS001
#   severity: MEDIUM
#   recommended_action: Name a version tag or a digest in FROM.
#   input:
#     selector:
#     - type: dockerfile
package exfil.dockerfile.DS001

import rego.v1

# Names earlier stages give themselves (`FROM x AS build`): `FROM build` is
# one of those, not an image.
aliases contains lower(c.Value[2]) if {
	some s in input.Stages
	some c in s.Commands
	c.Cmd == "from"
	count(c.Value) == 3
	lower(c.Value[1]) == "as"
}

unpinned(image) if endswith(image, ":latest")

unpinned(image) if {
	parts := split(image, "/")
	not contains(parts[count(parts) - 1], ":")
}

deny contains res if {
	some s in input.Stages
	some c in s.Commands
	c.Cmd == "from"
	image := c.Value[0]
	lower(image) != "scratch"
	not contains(image, "@")
	not contains(image, "$")
	not lower(image) in aliases
	unpinned(image)
	res := result.new(sprintf("FROM %q has no version tag (or uses latest); pin a tag or digest", [image]), c)
}
