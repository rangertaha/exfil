# METADATA
# title: Database reachable from the internet
# description: A publicly accessible RDS instance gets a public address, so only its security group and password stand between it and the internet.
# custom:
#   id: CF-0005
#   severity: HIGH
#   recommended_action: Set PubliclyAccessible to false and reach the database from inside the VPC.
#   input:
#     selector:
#     - type: cloudformation
package exfil.cloudformation.CF0005

import data.exfil.lib.cfn
import rego.v1

deny contains res if {
	some id, r in cfn.by_type("AWS::RDS::DBInstance")
	cfn.props(r).PubliclyAccessible == true
	res := result.new(sprintf("RDS instance %q is publicly accessible", [id]), r)
}
