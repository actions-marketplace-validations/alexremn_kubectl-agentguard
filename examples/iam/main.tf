# IAM roles for the agents of ../vulnerable-agent.yaml. kubectl-agentguard reads this file, it never runs Terraform.

# AG007: the policy passes every IAM role and creates Pod Identity associations, and neither it nor the trust policy says
# for which cluster and namespace.
resource "aws_iam_role" "ag007_pod_identity" {
  name               = "ag007-pod-identity-agent"
  assume_role_policy = data.aws_iam_policy_document.any_pod_identity.json
}

data "aws_iam_policy_document" "any_pod_identity" {
  statement {
    actions = ["sts:AssumeRole", "sts:TagSession"]
    principals {
      type        = "Service"
      identifiers = ["pods.eks.amazonaws.com"]
    }
  }
}

resource "aws_iam_role_policy" "ag007_pod_identity" {
  name   = "provision"
  role   = aws_iam_role.ag007_pod_identity.name
  policy = data.aws_iam_policy_document.provision.json
}

resource "aws_eks_pod_identity_association" "ag007_pod_identity" {
  cluster_name    = "production"
  namespace       = "agents"
  service_account = "ag007-pod-identity-agent"
  role_arn        = aws_iam_role.ag007_pod_identity.arn
}

# Not reported: the same policy, but the trust policy accepts sessions of one namespace of one cluster only.
resource "aws_iam_role" "pinned" {
  name               = "pinned-agent"
  assume_role_policy = data.aws_iam_policy_document.pinned_pod_identity.json
}

data "aws_iam_policy_document" "pinned_pod_identity" {
  statement {
    actions = ["sts:AssumeRole", "sts:TagSession"]
    principals {
      type        = "Service"
      identifiers = ["pods.eks.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:RequestTag/eks-cluster-name"
      values   = ["production"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:RequestTag/kubernetes-namespace"
      values   = ["agents"]
    }
  }
}

resource "aws_iam_role_policy" "pinned" {
  name   = "provision"
  role   = aws_iam_role.pinned.name
  policy = data.aws_iam_policy_document.provision.json
}

# The policy of both roles.
data "aws_iam_policy_document" "provision" {
  statement {
    sid       = "ProvisionAgents"
    actions   = ["iam:PassRole", "eks:CreatePodIdentityAssociation"]
    resources = ["*"]
  }
}
