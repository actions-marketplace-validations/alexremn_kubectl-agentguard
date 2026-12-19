data "aws_iam_policy_document" "deploy" {
  statement {
    actions   = ["iam:PassRole", "eks:CreatePodIdentityAssociation"]
    resources = ["*"]

    condition {
      test     = "StringEquals"
      variable = "aws:PrincipalTag/eks-cluster-name"
      values   = [var.cluster_name]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:PrincipalTag/kubernetes-namespace"
      values   = ["agents"]
    }
  }
}

resource "aws_iam_role_policy" "deploy" {
  role   = aws_iam_role.agent.name
  policy = "${data.aws_iam_policy_document.deploy.minified_json}"
}
