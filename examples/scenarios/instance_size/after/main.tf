# BlastRadius demo scenario - "larger server"
#
# Never applied to a real AWS account; this is analysis input only.
# before/ and after/ differ only in the instance type.

resource "aws_security_group" "web" {
  name = "web-sg"

  ingress {
    description = "HTTPS from the internal load balancer"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/24"]
  }
}

resource "aws_instance" "web" {
  ami                    = "ami-0c55b159cbfafe1f0"
  instance_type          = "t3.large"
  vpc_security_group_ids = [aws_security_group.web.id]

  tags = {
    Name = "web"
  }
}
