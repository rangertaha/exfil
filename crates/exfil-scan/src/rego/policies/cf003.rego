# METADATA
# title: SSH or RDP open to the internet
# description: A security group rule that lets any address reach port 22 or 3389 exposes remote administration to the whole internet, where it is scanned and brute-forced constantly.
# custom:
#   id: CF-0003
#   severity: CRITICAL
#   recommended_action: Allow remote administration only from known addresses, a VPN or a bastion.
#   input:
#     selector:
#     - type: cloudformation
package exfil.cloudformation.CF0003

import data.exfil.lib.cfn
import rego.v1

open_cidr(rule) if object.get(rule, "CidrIp", "") in cfn.anywhere

open_cidr(rule) if object.get(rule, "CidrIpv6", "") in cfn.anywhere

reaches_admin(rule) if rule.IpProtocol in cfn.all_protocols

reaches_admin(rule) if cfn.opens_admin(rule.FromPort, rule.ToPort)

open_rule(rule) if {
	open_cidr(rule)
	reaches_admin(rule)
}

deny contains res if {
	some id, r in cfn.by_type("AWS::EC2::SecurityGroup")
	some rule in object.get(cfn.props(r), "SecurityGroupIngress", [])
	open_rule(rule)
	res := result.new(sprintf("Security group %q lets the internet reach SSH or RDP", [id]), r)
}

deny contains res if {
	some id, r in cfn.by_type("AWS::EC2::SecurityGroupIngress")
	open_rule(cfn.props(r))
	res := result.new(sprintf("Security group rule %q lets the internet reach SSH or RDP", [id]), r)
}
