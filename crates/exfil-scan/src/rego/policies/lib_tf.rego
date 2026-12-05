# Helpers the built-in Terraform checks share.
package exfil.lib.tf

import rego.v1

# What a finding about attribute `name` of `block` points at: the
# attribute's own lines when the block has it, else the block.
attr(block, name) := {"__defsec_metadata": block.__defsec_metadata.attributes[name]} if {
	block.__defsec_metadata.attributes[name]
} else := block

# Addresses anyone on the internet comes from.
anywhere := {"0.0.0.0/0", "::/0"}

# Remote administration: SSH and RDP.
admin_ports := {22, 3389}

# Whether a from/to port range includes an admin port. A range Terraform
# would have to compute is unknown, and not reported.
opens_admin(from, to) if {
	is_number(from)
	is_number(to)
	some p in admin_ports
	from <= p
	p <= to
}

# Every protocol, and so every port.
all_protocols := {"-1", "all", -1}
