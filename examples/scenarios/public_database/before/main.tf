# BlastRadius demo scenario - "database with a public address"
#
# Never applied to a real AWS account; this is analysis input only.
# before/ and after/ differ only in publicly_accessible.

resource "aws_security_group" "database" {
  name = "database-sg"

  ingress {
    description = "PostgreSQL from the application subnet"
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/24"]
  }
}

resource "aws_db_instance" "orders" {
  identifier             = "orders"
  engine                 = "postgres"
  instance_class         = "db.t3.micro"
  allocated_storage      = 20
  username               = "app"
  manage_master_user_password = true
  storage_encrypted      = true
  publicly_accessible    = false
  vpc_security_group_ids = [aws_security_group.database.id]
}
