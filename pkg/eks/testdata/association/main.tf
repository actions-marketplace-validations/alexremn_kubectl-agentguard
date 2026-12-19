resource "aws_iam_role" "agent" {
  name               = "agent"
  assume_role_policy = "{\"Statement\": []}"
}

resource "aws_eks_pod_identity_association" "by_reference" {
  cluster_name    = aws_eks_cluster.main.name
  namespace       = "agents"
  service_account = "ai-agent"
  role_arn        = aws_iam_role.agent.arn
}

resource "aws_eks_pod_identity_association" "by_arn" {
  cluster_name    = "prod"
  namespace       = "ops"
  service_account = "deployer"
  role_arn        = "arn:aws:iam::123456789012:role/team/agent"
}

resource "aws_eks_pod_identity_association" "unknown_namespace" {
  cluster_name    = "prod"
  namespace       = var.namespace
  service_account = "agent"
  role_arn        = aws_iam_role.agent.arn
}

resource "aws_eks_pod_identity_association" "unknown_role" {
  cluster_name    = "prod"
  namespace       = "agents"
  service_account = "agent"
  role_arn        = var.role_arn
}
