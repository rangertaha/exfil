# Helpers the built-in CloudFormation checks share.
package exfil.lib.cfn

import rego.v1

# The resources of a given AWS type, as id => resource.
by_type(t) := {id: r | some id, r in input.Resources; r.Type == t}

# A resource's Properties, or an empty object.
props(r) := object.get(r, "Properties", {})

# Addresses anyone on the internet comes from.
anywhere := {"0.0.0.0/0", "::/0"}

# Remote administration ports, SSH and RDP.
admin_ports := {22, 3389}

# Whether a from/to range includes an admin port. A range CloudFormation
# would resolve (an intrinsic, kept as text) is unknown, and not reported.
opens_admin(from, to) if {
	is_number(from)
	is_number(to)
	some p in admin_ports
	from <= p
	p <= to
}

# Every protocol, so every port. CloudFormation writes -1 for "all".
all_protocols := {"-1", -1}
