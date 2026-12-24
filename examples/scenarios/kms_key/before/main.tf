# BlastRadius demo scenario - "key anyone can decrypt with"
#
# Never applied to a real AWS account; this is analysis input only.
# before/ and after/ differ only in who may decrypt with the key.

resource "aws_iam_role" "billing" {
  name = "billing-role"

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

resource "aws_kms_key" "records" {
  description = "Encrypts customer records"

  policy = <<POLICY
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": { "AWS": "arn:aws:iam::111122223333:root" },
      "Action": "kms:*",
      "Resource": "*"
    },
    {
      "Effect": "Allow",
      "Principal": { "AWS": "${aws_iam_role.billing.arn}" },
      "Action": "kms:Decrypt",
      "Resource": "*"
    }
  ]
}
POLICY
}
