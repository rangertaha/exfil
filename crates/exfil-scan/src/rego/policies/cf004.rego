# METADATA
# title: Storage not encrypted at rest
# description: EBS volumes, EFS file systems and RDS databases are unencrypted unless asked, so their data and snapshots can be read by anyone who gets hold of them.
# custom:
#   id: CF-0004
#   severity: HIGH
#   recommended_action: Set Encrypted (EBS, EFS) or StorageEncrypted (RDS) to true.
#   input:
#     selector:
#     - type: cloudformation
package exfil.cloudformation.CF0004

import data.exfil.lib.cfn
import rego.v1

setting := {
	"AWS::EC2::Volume": "Encrypted",
	"AWS::EFS::FileSystem": "Encrypted",
	"AWS::RDS::DBInstance": "StorageEncrypted",
	"AWS::RDS::DBCluster": "StorageEncrypted",
}

# Aurora instances take encryption from their cluster.
exempt("AWS::RDS::DBInstance", p) if startswith(object.get(p, "Engine", ""), "aurora")

deny contains res if {
	some type, attr in setting
	some id, r in cfn.by_type(type)
	p := cfn.props(r)
	object.get(p, attr, false) == false
	not exempt(type, p)
	msg := sprintf("%s %q is not encrypted at rest (%s is not true)", [type, id, attr])
	res := result.new(msg, r)
}
