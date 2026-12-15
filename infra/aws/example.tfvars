# ABOUTME: Example values for the Shared iPad release job. Copy to your own .tfvars, replace every REPLACE value,
# ABOUTME: and change the switches in the order the README's Rollout section gives. Nothing here is a secret.

aws_region = "REPLACE-with-your-region"      # for example "us-east-1"
jamf_url   = "https://REPLACE.jamfcloud.com" # no path, no trailing slash

# Jamf id of the smart mobile device group of held Shared iPads (README, Setup, Jamf).
hold_group_id = "REPLACE-with-group-id"

# Jamf id and name of the mobile device extension attribute the job sets to Released.
release_ea_id   = "REPLACE-with-extension-attribute-id"
release_ea_name = "Shared iPad App Release"

alert_sender         = "alerts@example.org"
alert_recipient      = "ipad-alerts@example.org"
ses_events_recipient = "mail-admins@example.org"
ses_identity         = "example.org"

# Optional settings, shown with their defaults.
# permissions_boundary_arn = null
# extra_tags               = {}
# repo_url                 = "https://github.com/example/shared-ipad-app-hold"
# asset_tag_label          = "Asset Tag"
# alert_time_zone          = "America/Los_Angeles"

release_after_minutes = 10
# A cart of 30 needs three runs of 10: its last batch is sent up to about 25 minutes after enrolling
# (10 to due, up to 5 to the next run, two more runs), and Jamf can take a few minutes to apply a
# write. 40 leaves room for one more pass; a real stall still alarms.
overdue_after_minutes = 40
# A cart of about 30 goes out in three runs of 10, oldest first. A write Jamf refuses does not
# count toward the 10, so an iPad Jamf refuses can't hold a slot a new cart needs.
max_releases_per_run = 10

# Rollout switches. Start with all three off (previews only), then follow the README.
schedules_enabled               = false
writes_enabled                  = false
release_not_run_actions_enabled = false
