# The trust policies follow the Terraform documentation of aws_iam_openid_connect_provider.
data "aws_iam_policy_document" "pinned" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [aws_iam_openid_connect_provider.eks.arn]
    }
    condition {
      test     = "StringEquals"
      variable = "${replace(aws_iam_openid_connect_provider.eks.url, "https://", "")}:sub"
      values   = ["system:serviceaccount:agents:pinned"]
    }
  }
}

resource "aws_iam_role" "pinned" {
  name               = "pinned"
  assume_role_policy = data.aws_iam_policy_document.pinned.json
}

resource "aws_iam_role" "any_namespace" {
  name = "any-namespace"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = {
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = "arn:aws:iam::123456789012:oidc-provider/${local.oidc}" }
      Condition = { StringLike = { "${local.oidc}:sub" = "system:serviceaccount:*:*" } }
    }
  })
}

resource "aws_iam_role_policy_attachment" "both" {
  for_each   = toset(["pinned", "any_namespace"])
  role       = each.value
  policy_arn = aws_iam_policy.pass.arn
}

resource "aws_iam_role_policy_attachment" "pinned" {
  role       = aws_iam_role.pinned.name
  policy_arn = aws_iam_policy.pass.arn
}

resource "aws_iam_role_policy_attachment" "any_namespace" {
  role       = "any-namespace"
  policy_arn = aws_iam_policy.pass[0].arn
}

resource "aws_iam_policy" "pass" {
  count  = 1
  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "iam:PassRole", Resource = "*" }] })
}
