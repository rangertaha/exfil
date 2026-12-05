# METADATA
# title: Storage not encrypted at rest
# description: EBS volumes, EFS file systems and RDS databases are unencrypted unless asked, so their data and snapshots can be read by anyone who gets hold of them.
# custom:
#   id: TF-0004
#   severity: HIGH
#   recommended_action: Set encrypted (EBS, EFS) or storage_encrypted (RDS) to true.
#   input:
#     selector:
#     - type: terraform
package exfil.terraform.TF0004

import data.exfil.lib.tf
import rego.v1

# Each resource type, and the attribute that turns encryption on.
setting := {
	"aws_ebs_volume": "encrypted",
	"aws_efs_file_system": "encrypted",
	"aws_db_instance": "storage_encrypted",
	"aws_rds_cluster": "storage_encrypted",
}

# Aurora instances take encryption from their cluster; Aurora Serverless v1
# clusters are always encrypted.
exempt("aws_db_instance", r) if startswith(object.get(r, "engine", ""), "aurora")

exempt("aws_rds_cluster", r) if r.engine_mode == "serverless"

deny contains res if {
	some type, attr in setting
	some name, r in input.resource[type]
	not r[attr]
	not exempt(type, r)
	msg := sprintf("%s %q is not encrypted at rest (%s is not true)", [type, name, attr])
	res := result.new(msg, tf.attr(r, attr))
}
