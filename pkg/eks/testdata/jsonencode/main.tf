resource "aws_iam_role" "worker" {
  name_prefix        = "worker-"
  assume_role_policy = var.trust
}

resource "aws_iam_role_policy" "references" {
  role = aws_iam_role.worker.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "Pass"
        Effect   = "Allow"
        Action   = ["iam:PassRole"]
        Resource = [aws_iam_role.worker.arn, format("arn:aws:iam::%s:role/x", var.account_id)]
      },
      {
        Sid      = "UnknownAction"
        Effect   = "Allow"
        Action   = [var.action]
        Resource = "*"
      },
      var.extra_statement,
    ]
  })
}

resource "aws_iam_role_policy" "heredoc" {
  role   = aws_iam_role.worker.id
  policy = <<EOF
{
  "Statement": [{"Sid": "Heredoc", "Effect": "Allow", "Action": "iam:PassRole", "Resource": "${aws_iam_role.worker.arn}"}]
}
EOF
}

resource "aws_iam_role_policy" "broken_by_interpolation" {
  role   = aws_iam_role.worker.id
  policy = <<EOF
{"Statement": ${var.statements}}
EOF
}

resource "aws_iam_role_policy" "from_file" {
  role   = aws_iam_role.worker.id
  policy = file("${path.module}/policy.txt")
}

resource "aws_iam_role_policy" "from_local" {
  role   = aws_iam_role.worker.id
  policy = local.policy
}
