resource "aws_iam_policy" "analytics_least_privilege" {
  name   = "analytics-least-privilege"
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ReadCurated",
      "Effect": "Allow",
      "Action": ["s3:GetObject"],
      "Resource": "arn:aws:s3:::acme-curated-zone/sales/*"
    },
    {
      "Sid": "ListCurated",
      "Effect": "Allow",
      "Action": ["s3:ListBucket"],
      "Resource": "arn:aws:s3:::acme-curated-zone",
      "Condition": { "StringLike": { "s3:prefix": ["sales/*"] } }
    },
    {
      "Sid": "QueryAthena",
      "Effect": "Allow",
      "Action": ["athena:StartQueryExecution", "athena:GetQueryExecution", "athena:GetQueryResults"],
      "Resource": "arn:aws:athena:us-east-1:123456789012:workgroup/analytics"
    }
  ]
}
EOF
}

resource "aws_iam_policy" "ops_break_glass" {
  name   = "ops-break-glass"
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    { "Effect": "Allow", "NotAction": ["iam:*", "organizations:*"], "Resource": "*" },
    { "Effect": "Allow", "Action": "iam:CreatePolicyVersion", "Resource": "*" }
  ]
}
EOF
}
