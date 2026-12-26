# Synthetic static-analysis sample. Never apply to AWS.
# The generated candidate changes only the database identifier, forcing replacement.

resource "aws_rds_cluster_instance" "orders" {
  identifier          = "sample-orders-1"
  cluster_identifier  = "sample-orders"
  instance_class      = "db.r6g.large"
  engine              = "aurora-postgresql"
  publicly_accessible = false
}
