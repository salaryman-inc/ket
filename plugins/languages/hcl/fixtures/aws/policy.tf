resource "aws_iam_role_policy" "sign" {
  role = aws_iam_role.signer.id
  policy = jsonencode({
    Statement = [{
      Effect   = "Allow"
      Action   = ["kms:Verify", "kms:Sign"]
      Resource = aws_kms_key.signing.arn
    }]
  })
}
