# BlastRadius demo scenario - "role anyone can assume"
#
# Never applied to a real AWS account; this is analysis input only.
# before/ and after/ differ only in who may assume the role.

resource "aws_iam_role" "deploy" {
  name = "deploy-role"

  assume_role_policy = <<POLICY
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": { "Service": "ec2.amazonaws.com" },
      "Action": "sts:AssumeRole"
    }
  ]
}
POLICY
}

resource "aws_iam_role_policy" "deploy" {
  name = "read-customer-exports"
  role = aws_iam_role.deploy.id

  policy = <<POLICY
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "s3:GetObject",
      "Resource": "${aws_s3_bucket.exports.arn}/*"
    }
  ]
}
POLICY
}

resource "aws_s3_bucket" "exports" {
  bucket = "example-customer-exports"

  tags = {
    DataClassification = "sensitive"
  }
}
