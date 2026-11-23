resource "glide_access_provider" "prod_jump" {
  type = "aws-iam-jump"
  with = {
    roleArn      = "arn:aws:iam::111111111111:role/GlideIAMJumpProvider"
    jumpRoleArn  = "arn:aws:iam::111111111111:role/GlideJumpRole"
    principalArn = "arn:aws:iam::222222222222:role/runner"
  }
}

resource "glide_access_rule" "prod_jump" {
  name                 = "Prod jump"
  description          = "Assume the jump role in production"
  max_duration_seconds = 3600
  requester_groups     = ["00000000-0000-0000-0000-000000000001"]

  target_provider_id = glide_access_provider.prod_jump.id
  target = {
    targetRoleArn = { values = ["arn:aws:iam::111111111111:role/prod-admin"] }
  }
}
