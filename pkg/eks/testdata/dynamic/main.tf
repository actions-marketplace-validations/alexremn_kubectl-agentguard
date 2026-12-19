data "aws_iam_policy_document" "mixed" {
  source_policy_documents = [var.base]

  statement {
    sid       = "Literal"
    actions   = ["iam:PassRole"]
    resources = ["*"]
  }

  # Only conditionally a Deny: it must not cancel the statement above.
  statement {
    effect    = "Deny"
    actions   = ["iam:PassRole"]
    resources = ["*"]

    dynamic "condition" {
      for_each = var.conditions
      content {
        test     = condition.value.test
        variable = condition.value.variable
        values   = condition.value.values
      }
    }
  }

  dynamic "statement" {
    for_each = var.statements
    content {
      actions   = statement.value
      resources = ["*"]
    }
  }
}

module "consumer" {
  source = "./consumer"
  policy = data.aws_iam_policy_document.mixed.json
}
