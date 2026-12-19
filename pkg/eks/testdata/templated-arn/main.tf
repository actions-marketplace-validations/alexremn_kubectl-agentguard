data "aws_caller_identity" "current" {}

resource "aws_iam_role" "agent" {
  name = "agent"
  path = "/team/"
  assume_role_policy = jsonencode({
    Statement = [{
      Effect    = "Allow"
      Action    = ["sts:AssumeRole", "sts:TagSession"]
      Principal = { Service = "pods.eks.amazonaws.com" }
    }]
  })
  inline_policy {
    policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "iam:PassRole", Resource = "*" }] })
  }
}

resource "aws_eks_pod_identity_association" "whole" {
  cluster_name    = "prod"
  namespace       = "agents"
  service_account = "whole"
  role_arn        = "${local.arn_prefix}:role/agent"
}

resource "aws_eks_pod_identity_association" "with_path" {
  cluster_name    = "prod"
  namespace       = "agents"
  service_account = "with-path"
  role_arn        = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:role/team/agent"
}

resource "aws_eks_pod_identity_association" "unknown_name" {
  cluster_name    = "prod"
  namespace       = "agents"
  service_account = "unknown-name"
  role_arn        = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:role/${var.role}"
}
