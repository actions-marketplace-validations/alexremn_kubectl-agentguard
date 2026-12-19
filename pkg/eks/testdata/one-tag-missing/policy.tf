data "aws_iam_policy_document" "deploy" {
  statement {
    actions   = ["iam:PassRole"]
    resources = ["*"]

    condition {
      test     = "StringEquals"
      variable = "aws:PrincipalTag/eks-cluster-arn"
      values   = ["arn:aws:eks:eu-west-1:123456789012:cluster/prod"]
    }
  }
}

resource "aws_iam_role_policy" "deploy" {
  role   = aws_iam_role.agent.name
  policy = data.aws_iam_policy_document.deploy.json
}
