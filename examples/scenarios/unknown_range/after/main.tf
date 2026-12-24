# BlastRadius demo scenario - "address range set elsewhere"
#
# Never applied to a real AWS account; this is analysis input only.
# before/ and after/ differ only in where the allowed ranges come from.

variable "office_ranges" {
  type        = list(string)
  description = "Set outside this repository"
}

resource "aws_security_group" "web" {
  name = "web-sg"

  ingress {
    description = "HTTPS from the internal load balancer"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = var.office_ranges
  }
}

resource "aws_instance" "web" {
  ami                    = "ami-0c55b159cbfafe1f0"
  instance_type          = "t3.micro"
  vpc_security_group_ids = [aws_security_group.web.id]

  tags = {
    Name = "web"
  }
}
