# The AWS policy variable is kept although the same string has a Terraform interpolation.
data "aws_iam_policy_document" "deploy" {
  statement {
    actions   = ["iam:PassRole"]
    resources = ["arn:aws:iam::${var.account_id}:role/&{aws:PrincipalTag/kubernetes-namespace}/*"]

    condition {
      test     = "StringLike"
      variable = "iam:ResourceTag/cluster"
      values   = ["&{aws:PrincipalTag/eks-cluster-name}"]
    }
  }
}

resource "aws_iam_role_policy" "deploy" {
  role   = aws_iam_role.agent.name
  policy = data.aws_iam_policy_document.deploy.json
}
