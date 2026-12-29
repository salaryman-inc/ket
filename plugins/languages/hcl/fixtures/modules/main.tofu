resource "aws_security_group" "app" {}
data "aws_vpc" "selected" {}
locals {
  group = aws_security_group.app.id
}
module "one" {
  source = "./child"
  group  = local.group
}
module "two" {
  source = "./child"
  group  = aws_security_group.app.id
}
module "remote" {
  source = "git::https://example.invalid/unavailable"
}
resource "aws_security_group_rule" "web" {
  security_group_id = module.one.selected
  for_each = var.rules
  dynamic "example" {
    for_each = each.value
    content {
      enabled = var.enabled ? true : false
    }
  }
}
