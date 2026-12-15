# ABOUTME: The Shared iPad release job's Jamf Pro API client secret. Terraform creates the secret only; a person
# ABOUTME: writes its value with the CLI, so the value never enters state.

# JSON keys client_id and client_secret for the job's own Jamf Pro API client (read mobile devices and the hold
# group, update the release extension attribute). There is no aws_secretsmanager_secret_version on purpose: the
# value is written by a person (README, Setup, AWS and Terraform step 5) and never passes through Terraform.
resource "aws_secretsmanager_secret" "release_jamf" {
  #checkov:skip=CKV2_AWS_57:Jamf API client secrets are rotated in Jamf by a person and written back with the CLI; there is no rotation Lambda for Jamf.
  #checkov:skip=CKV_AWS_149:The AWS-managed key: only this account's roles read it.
  name                    = "${local.release_name}-jamf-client"
  description             = "Jamf Pro API client for the Shared iPad app release job (reads held Shared iPads, sets the release extension attribute) as JSON client_id, client_secret. Read only by role ${local.release_name}. Value written by a person with the CLI."
  recovery_window_in_days = 7

  lifecycle {
    prevent_destroy = true
  }
}
