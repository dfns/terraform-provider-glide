resource "glide_access_rule" "prod_admin" {
  name                 = "Prod admin"
  description          = "Administrator access to the production accounts"
  max_duration_seconds = 3600
  requester_groups     = ["00000000-0000-0000-0000-000000000001"]

  approver_groups = ["00000000-0000-0000-0000-000000000002"]

  target_provider_id = "aws-sso-v2"
  target = {
    accountId = {
      values = ["111111111111", "222222222222"]
      # Also offers every account under these organizational units when access is requested.
      groupings = { organizationalUnit = ["ou-abcd-11111111"] }
    }
    permissionSetArn = {
      values = ["arn:aws:sso:::permissionSet/ssoins-0000000000000000/ps-0000000000000000"]
    }
  }
}
