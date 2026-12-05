# METADATA
# title: Database reachable from the internet
# description: A publicly accessible RDS instance gets a public address, so only its security group and password stand between it and the internet.
# custom:
#   id: TF-0005
#   severity: HIGH
#   recommended_action: Set publicly_accessible to false and reach the database from inside the VPC.
#   input:
#     selector:
#     - type: terraform
package exfil.terraform.TF0005

import data.exfil.lib.tf
import rego.v1

deny contains res if {
	some type in ["aws_db_instance", "aws_rds_cluster_instance"]
	some name, db in input.resource[type]
	db.publicly_accessible == true
	msg := sprintf("%s %q is publicly accessible", [type, name])
	res := result.new(msg, tf.attr(db, "publicly_accessible"))
}
