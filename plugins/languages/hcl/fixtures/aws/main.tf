provider "aws" {}

resource "aws_iam_role" "signer" {}
resource "aws_kms_key" "signing" {}

resource "aws_ecs_task_definition" "api" {
  task_role_arn = aws_iam_role.signer.arn
}
