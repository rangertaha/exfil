# METADATA
# title: SSH or RDP open to the internet
# description: A firewall rule that lets any address reach port 22 or 3389 exposes remote administration to the whole internet, where it is scanned and brute-forced constantly.
# custom:
#   id: TF-0003
#   severity: CRITICAL
#   recommended_action: Allow remote administration only from known addresses, a VPN or a bastion, or use a session manager instead.
#   input:
#     selector:
#     - type: terraform
package exfil.terraform.TF0003

import data.exfil.lib.tf
import rego.v1

# AWS security group rules, inline or separate, in their three spellings.
open_rule(r) if {
	some cidr in array.concat(object.get(r, "cidr_blocks", []), object.get(r, "ipv6_cidr_blocks", []))
	cidr in tf.anywhere
	reaches_admin(r, "protocol")
}

open_rule(r) if {
	some cidr in [object.get(r, "cidr_ipv4", ""), object.get(r, "cidr_ipv6", "")]
	cidr in tf.anywhere
	reaches_admin(r, "ip_protocol")
}

reaches_admin(r, proto) if r[proto] in tf.all_protocols

reaches_admin(r, _) if tf.opens_admin(r.from_port, r.to_port)

deny contains res if {
	some name, sg in input.resource.aws_security_group
	some rule in sg.ingress
	open_rule(rule)
	res := result.new(sprintf("Security group %q lets the internet reach SSH or RDP", [name]), rule)
}

deny contains res if {
	some name, rule in input.resource.aws_security_group_rule
	rule.type == "ingress"
	open_rule(rule)
	res := result.new(sprintf("Security group rule %q lets the internet reach SSH or RDP", [name]), rule)
}

deny contains res if {
	some name, rule in input.resource.aws_vpc_security_group_ingress_rule
	open_rule(rule)
	res := result.new(sprintf("Security group rule %q lets the internet reach SSH or RDP", [name]), rule)
}

# Google Cloud firewall rules: ingress unless it says otherwise.
deny contains res if {
	some name, fw in input.resource.google_compute_firewall
	upper(object.get(fw, "direction", "INGRESS")) == "INGRESS"
	some cidr in object.get(fw, "source_ranges", [])
	cidr in tf.anywhere
	some allow in fw.allow
	gcp_admin(allow)
	res := result.new(sprintf("Firewall %q lets the internet reach SSH or RDP", [name]), allow)
}

gcp_admin(allow) if allow.protocol == "all"

gcp_admin(allow) if {
	allow.protocol in {"tcp", "6"}
	not allow.ports
}

gcp_admin(allow) if {
	allow.protocol in {"tcp", "6"}
	some p in allow.ports
	gcp_port_admin(p)
}

# A port ("22") or range ("20-30"); regorus fails on to_number of anything
# else, which would stop the whole rule, so the text is checked first.
gcp_port_admin(p) if {
	regex.match(`^[0-9]+$`, p)
	to_number(p) in tf.admin_ports
}

gcp_port_admin(p) if {
	regex.match(`^[0-9]+-[0-9]+$`, p)
	[from, to] := split(p, "-")
	tf.opens_admin(to_number(from), to_number(to))
}
