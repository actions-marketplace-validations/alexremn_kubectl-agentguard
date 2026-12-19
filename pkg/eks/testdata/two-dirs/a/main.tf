resource "aws_iam_role" "agent" {
  name               = "agent-a"
  assume_role_policy = "{\"Statement\": []}"
}

resource "aws_iam_role_policy" "agent" {
  role   = aws_iam_role.agent.id
  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "iam:PassRole", Resource = "*" }] })
}
