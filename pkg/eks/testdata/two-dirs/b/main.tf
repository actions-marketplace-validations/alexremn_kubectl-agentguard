resource "aws_iam_role" "agent" {
  name               = "agent-b"
  assume_role_policy = "{\"Statement\": []}"
}

resource "aws_iam_role_policy" "agent" {
  role   = aws_iam_role.agent.id
  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "*" }] })
}
