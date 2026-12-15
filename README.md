# Shared iPad app hold

Holds Jamf Pro auto-install apps back from Shared iPads until setup finishes, then releases them. It runs as a scheduled AWS Lambda job. Terraform in `infra/aws` creates the function, its schedule, its secret, its state table and its alerts.

## Problem

On a Shared iPad set to Temporary Session Only, iPadOS cancels managed app installs that are still running when the iPad finishes Setup Assistant and switches to the login window. The iPad logs it from installcoordinationd as "Canceling orphaned data promise". Nobody has to sign in for it to happen.

Jamf Pro sends Install App commands for auto-install apps as soon as an iPad enrolls, so on a cart of new or erased iPads many installs are still running at that switch, and those apps never arrive. Sending the install command again doesn't fix it. Removing the iPad from the app's scope and adding it back does.

It happens with Await Configuration turned on in the PreStage. Storage isn't the cause: with no quota the guest volume took about 99.5 GB, and a 2048 MB guest quota fixed the space but installs were still cancelled.

## Status with Apple and Jamf (2026-12-15)

Neither Apple nor Jamf has shipped a fix.

- Apple: AppleCare for Enterprise case 30000017834793. Apple's guidance is that the MDM should hold the DeviceConfigured command until apps finish installing, using declarative device management to watch app status. Until then Apple says to use a mitigation and keep Await Configuration on. Apple reproduced the cancels with Await Configuration off; the ones I saw happened with it on.
- Apple also says Jamf raised this in 2023, got the same guidance, and made a change at the time to reduce it.
- Jamf: product issue PI112886. Jamf calls it an OS issue and has it open with Apple under reference 20000084415244. Jamf's only workaround is installing apps after DeviceConfigured.

## Why a hold

Until the MDM holds DeviceConfigured, the workaround is to keep apps off the iPad until setup is done and send them after. Jamf Pro has no setting for that, so this job does it with a smart group exclusion and an extension attribute.

## How the hold works

1. A mobile device extension attribute (default name `Shared iPad App Release`) marks whether an iPad's apps have been released. A new or erased iPad has no value, because Jamf clears the value on re-enrollment.
2. A smart mobile device group (the hold group) contains the Shared iPads whose value is not `Released`.
3. Every auto-install app excludes the hold group, so Jamf sends a held iPad no app installs.
4. Every 5 minutes the Lambda reads the hold group. For each held iPad whose setup has finished, it sets the extension attribute to `Released`. The iPad leaves the hold group, the app exclusion no longer applies, and Jamf sends the apps after setup, when iPadOS no longer cancels them.

### Release conditions

The job releases an iPad only when all of these are true:

- It saw the iPad's enrollment happen: the enrollment time Jamf reports is newer than the job's last good run (less 5 minutes), or one it accepted earlier while the iPad stayed held. Jamf clears the value of an erased iPad and puts it back in the hold group before the new enrollment finishes, while it still reports the earlier enrollment time, so an old time alone is not trusted.
- The enrollment is at least `release_after_minutes` old (default 10).
- The iPad's management history (Classic API `mobiledevicehistory`, subset `ManagementCommands`) shows a completed `DeviceConfigured` command dated at or after that enrollment and at least 5 minutes before the run, with at least 10 completed commands between the enrollment and the `DeviceConfigured`. `DeviceConfigured` is the command that ends Setup Assistant. In the measurements behind this code it was dated within about a second of the iPad handling it, and iPadOS cancelled the installs sent during setup 47 to 75 seconds after it.
- Jamf does not report the iPad as awaiting configuration (`general.awaitingConfiguration`).
- Nothing read since shows a setup starting again. A new setup empties the management history; a later read that counts fewer commands, or loses the `DeviceConfigured`, voids the acceptance and the iPad waits for a new enrollment.

A run sends at most `max_releases_per_run` writes that Jamf takes (default and maximum 10). Writes Jamf refuses don't count toward that limit, and a run stops after twice the limit in refusals. iPads never sent go first, oldest enrollment first; iPads already sent once (Jamf refused the write, or took it and has not applied it) go after them. Jamf often applies the write minutes after it stops answering, so the job waits 5 seconds for a reply, counts no reply as sent, and confirms the release by the iPad leaving the hold group. An iPad still held on a later run gets the write again.

The job keeps its state in a DynamoDB table: send counts per iPad, the enrollment times it has accepted, the emails it has sent and the iPads it is following after release. Jamf remains the record of whether an iPad is released. A run that can't read the send counts or the accepted enrollments releases nothing.

### After the release

The job follows each released iPad until Jamf shows every app it sent an Install App command for (since the enrollment) installed with a version. Installed means the app's `managementStatus` is `Managed`. At 60 minutes after release, an iPad with a failed or pending install command gets an email. An iPad whose commands all completed but whose inventory still lists fewer apps is emailed only when an app list taken at least 60 minutes after its last install still shows it short. Jamf takes one Installed App List a few minutes after the installs and the next full inventory about a day later, so an iPad with no such list is followed, without an email, for up to 26 hours and then dropped.

## Requirements

- Jamf Pro with Shared iPads enrolled through a PreStage, and admin rights to create an extension attribute, a smart group, an API role and an API client.
- An AWS account where you can create Lambda, EventBridge Scheduler, IAM roles, Secrets Manager, DynamoDB, KMS, SNS, SQS, CloudWatch and SES resources.
- An SES identity (a domain or the sender address) verified in the region you deploy to. If the account's SES is still in the sandbox, the recipient addresses must be verified too.
- Terraform 1.10 or later (CI uses 1.16.5).
- [uv](https://docs.astral.sh/uv/) for the Python tests (Python 3.12 or later; the Lambda runs Python 3.13).
- The AWS CLI, for writing the secret and for previews.
- [jq](https://jqlang.org/), which builds the secret's JSON in the setup command.

### Jamf API client

The job makes these calls:

| Call | Used for |
|---|---|
| `POST /api/oauth/token` | Client credentials token before each call |
| `GET /api/v1/mobile-device-extension-attributes` | Checks the extension attribute's name and id before any write |
| `GET /api/v2/mobile-devices/detail` | Reads the hold group, reads back each write, checks sent iPads, reads installed apps |
| `GET /JSSResource/mobiledevicehistory/id/{id}/subset/ManagementCommands` | Reads setup progress and Install App commands |
| `PATCH /api/v2/mobile-devices/{id}` | Sets the extension attribute to `Released` |

Create an API role with exactly these privileges:

- Read Mobile Devices
- Update Mobile Devices
- Read Mobile Device Extension Attributes

Do not grant Update Mobile Device Extension Attributes: it edits the attribute's definition, which the job never needs. Create an API client with that role and the default token lifetime. A 403 from Jamf in the job's log means a privilege is missing or the client is disabled.

## Setup

### 1. Jamf

1. Create a mobile device extension attribute named `Shared iPad App Release` (or your own name, set in `release_ea_name`) with the String data type and an input type the API can set, such as Text Field. Note its Jamf id.
2. Create a smart mobile device group, the hold group, with criteria such as:
   - PreStage enrollment is your Shared iPad PreStage
   - Last Enrollment is after the date you turn the hold on, so iPads already in use, which already have their apps, are not put in the hold
   - `Shared iPad App Release` is not `Released`

   Note its Jamf id. Check its members by API or in the console before going on.
3. In each auto-install app for these iPads, add the hold group as an exclusion.
4. Create the API role and client above. Leave the client disabled until the secret step.

### 2. AWS and Terraform

1. Copy `infra/aws/example.tfvars` to your own file (for example `infra/aws/prod.tfvars`) and replace every `REPLACE` value and example address. Leave the three switches off.
2. Optional: uncomment the example S3 backend in `infra/aws/versions.tf` and fill in your own bucket, or keep local state.
3. Deploy:

   ```
   cd infra/aws
   terraform init
   terraform plan -var-file=prod.tfvars -out=tfplan
   terraform apply tfplan
   ```

   Run these from a CI pipeline with its own deploy role if you have one. This repo's CI only tests and validates; it never plans or applies.
4. The apply subscribes `ses_events_recipient` to the SES delivery events topic, and SNS emails it a confirmation. Confirm it with authenticated unsubscribe, so a mail filter that follows links can't unsubscribe it. The token is in the confirmation link, after `Token=` and before the next `&`:

   ```
   read -r "t?Paste the Token value from the SNS confirmation link: "; aws sns confirm-subscription --region <region> --topic-arn "arn:aws:sns:<region>:<account-id>:jamf-automations-ses-events" --token "$t" --authenticate-on-unsubscribe true --query SubscriptionArn --output text; unset t
   ```

5. Write the Jamf client into the secret Terraform created. The prompts are hidden and the command prints only the new version id:

   ```
   read -r "i?Paste the Jamf Pro API client ID: "; read -rs "s?Paste the Jamf Pro API client secret: "; echo; I="$i" S="$s" jq -n '{client_id: env.I, client_secret: env.S}' | aws secretsmanager put-secret-value --region <region> --secret-id jamf-automations-shared-ipad-release-jamf-client --secret-string file:///dev/stdin --query VersionId --output text; unset i s
   ```

   These two commands use zsh `read` syntax. Enable the Jamf client after the secret is written. To rotate, generate a new secret on the client in Jamf and run the command again.

### 3. Rollout

Each step is a change to your tfvars file and a new plan and apply.

1. Preview. With `writes_enabled = false`, invoke one run and read its log:

   ```
   aws lambda invoke --region <region> --function-name jamf-automations-shared-ipad-release --cli-binary-format raw-in-base64-out --payload '{}' --cli-read-timeout 200 --query '[StatusCode,FunctionError]' --output text /dev/null
   aws logs tail /aws/lambda/jamf-automations-shared-ipad-release --region <region> --since 10m
   ```

   The status code is 200 even when the run fails; a run passed only when `FunctionError` prints `None`. The log has one JSON line per iPad the run would release (`would_release`) or holds back (`release_deferred` with a reason), and a metrics line. Compare it with the hold group's members.
2. Canary. Set `writes_enabled = true` and `max_releases_per_run = 1`, schedule still off. Make sure no other hold group member is due. Enroll one test iPad, wait for setup to finish and `release_after_minutes` to pass, invoke one run, and check that the iPad reads `Released`, leaves the hold group and gets every app. Repeat with `max_releases_per_run = 3` and three iPads due in the same run.
3. Schedule. Set `schedules_enabled = true` and `max_releases_per_run = 10`. Wait for the first `LiveRunCompleted` data point in the `jamf-automations` namespace (dimension `Job=shared-ipad-release`).
4. Not-run alarm. Set `release_not_run_actions_enabled = true`. Turning it on before a live run has reported sends a false "has not run" email.

## Configuration

Required variables:

| Variable | What it is |
|---|---|
| `aws_region` | Region for every resource |
| `jamf_url` | Jamf Pro base URL, no path or trailing slash |
| `hold_group_id` | Jamf id of the hold group |
| `release_ea_id` | Jamf id of the release extension attribute; the job stops if the attribute named `release_ea_name` has another id |
| `alert_sender` | From address of the alert emails, inside the verified SES identity |
| `alert_recipient` | The one address alerts go to |
| `ses_events_recipient` | Address for SES bounce, complaint and reject notices; must differ from `alert_recipient` |
| `ses_identity` | The verified SES identity (domain or address) |

Optional variables:

| Variable | Default | What it is |
|---|---|---|
| `release_ea_name` | `Shared iPad App Release` | Name of the release extension attribute, also used in alert emails; 1 to 100 letters, digits, spaces or `#._()-` |
| `release_after_minutes` | `10` | Least time from enrollment to release |
| `overdue_after_minutes` | `30` (example uses `40`) | A held iPad this long after enrollment is overdue and alarms; must exceed `release_after_minutes` |
| `max_releases_per_run` | `10` | Release writes Jamf takes per run, 1 to 10; refused writes don't count |
| `schedules_enabled` | `false` | Runs the job every 5 minutes |
| `writes_enabled` | `false` | Off means every run is a preview |
| `release_not_run_actions_enabled` | `false` | Emails the "has not run" alarm |
| `asset_tag_label` | `Asset Tag` | Label for the Jamf asset tag in alert emails |
| `alert_time_zone` | `America/Los_Angeles` | Time zone for email times (each is also given in UTC) and the schedule |
| `repo_url` | `https://github.com/example/shared-ipad-app-hold` | Code link in the email footer |
| `permissions_boundary_arn` | `null` | IAM permissions boundary for every role, if your account requires one |
| `extra_tags` | `{}` | Tags added to every resource |
| `log_retention_days`, `alerting_log_retention_days` | `90` | Log retention |

The release job reads the Jamf inventory field `general.assetTag` and puts it in alert emails under `asset_tag_label`. Set the label to whatever your organization calls that field.

## Alerts

CloudWatch alarms publish to the SNS topic `jamf-automations-alerts`. The forwarder function `jamf-automations-alarm-forwarder` turns each alarm into a plain email sent through SES to `alert_recipient`, never by an SNS email subscription. Each email opens with What happened, What it means and What to do, then labeled fields and a For reference block. The forwarder's own failures go to a separate topic and the health notifier function. Bounces, complaints and rejects from the SES configuration set go to `ses_events_recipient`.

| Alarm (after `jamf-automations-`) | Fires when |
|---|---|
| `shared-ipad-release-errors` | A run failed (Lambda error) |
| `shared-ipad-release-throttles` | A run was refused because the previous run still held the one reserved slot |
| `shared-ipad-release-duration` | A run used more than 80 percent of its 180 second timeout |
| `shared-ipad-release-failed` | Jamf refused a release write, the write never reached Jamf, or the read-back was wrong |
| `shared-ipad-release-overdue` | A held iPad the job is not waiting on is still held `overdue_after_minutes` after enrollment |
| `shared-ipad-release-needs-person` | An iPad has a status the job can't finish on its own |
| `shared-ipad-release-not-run` | No live run completed in 15 minutes |
| `shared-ipad-release-schedule-dlq-depth` | EventBridge Scheduler could not start a run |
| `forwarder-errors`, `forwarder-throttles`, `forwarder-dlq-depth` | An alarm email may not have been sent |

The overdue and needs-person emails list each iPad (asset tag, serial, Jamf id, times, status, Jamf link), read from the release job's log lines. Besides the alarms, the job publishes one message per iPad that needs a person, once per status per enrollment. Examples: held with no finished setup, released during setup, management history Jamf would not return, missing apps after release, and writes Jamf refused or never applied after 3 sends. A status gets at most 3 single emails in 60 minutes; past that, its iPads go out together in one list email at most every 30 minutes.

Print every alarm email and the per-iPad emails from sample data, without sending anything:

```
uv run python -m jamf_automations.alerting.forwarder
```

## Stopping and rollback

- Stop releases: set `writes_enabled = false` (runs keep reading and alarming) or `schedules_enabled = false` (no runs), with `release_not_run_actions_enabled = false` in the same apply.
- While the job is stopped, every Shared iPad enrolled in that time stays held with no apps and no email. For a stop longer than a few minutes, also narrow the hold group's criteria, which lets Jamf send those iPads their apps.
- Emergency stop: set the function's reserved concurrency to 0, which refuses every run at once. The next apply sets it back to 1, so turn the switches off in your tfvars right after.

  ```
  aws lambda put-function-concurrency --region <region> --function-name jamf-automations-shared-ipad-release --reserved-concurrent-executions 0
  ```

- Never clear the extension attribute by hand on an iPad in use. Clearing it puts the iPad back in the hold group, Jamf removes the held apps, and the job does not release that enrollment again. To redo an iPad, erase it and enroll it again.
- The KMS key, the history table and the secret carry `prevent_destroy`. Removing them means taking those lines out first; a deleted KMS key waits 30 days and makes the table unreadable.

## Limits

- At most 10 release writes per run, so a cart of 30 is sent over three runs (about 15 minutes after its last iPad is ready). Three carts ready together take about 45 minutes, and their last iPads can trip the overdue alarm with the status "not sent yet".
- How fast Jamf applies ten writes at once has not been measured. Single writes took up to about 4 minutes.
- The hold group is read in pages of 100, up to 1,000 iPads.
- Jamf keeps about 7 days of management history. An iPad still held a week after enrolling loses its setup's entries and needs a person.
- The `DeviceConfigured` timing was measured on iPadOS 18 and 27. `awaitingConfiguration` is reported only for recent enrollments on iPadOS 26 and 27.
- An asset tag is shown in emails only when it is 1 to 20 digits, and a serial only when it is 8 to 14 capital letters and digits; anything else shows as `unknown`, so free text from a Jamf field never reaches a log or an email.
- An app Jamf never sends an Install App command for is not checked.
- The function holds one connection to Jamf at a time and does not wait and retry on a 429 or 5xx answer; the next scheduled run is the retry.

## Development

```
uv sync
uv run pytest
uv run ruff check
uv run ruff format --check
terraform fmt -check -recursive infra
terraform -chdir=infra/aws init -backend=false -input=false && terraform -chdir=infra/aws validate
```

Tests never reach Jamf or AWS: `tests/conftest.py` makes network opens and real boto3 clients raise. The Lambda package has no dependencies beyond the Python runtime and boto3.

## Layout

| Path | Contents |
|---|---|
| `src/jamf_automations/jamf.py` | Jamf Pro API client: verified TLS, no redirects, client credentials token |
| `src/jamf_automations/aws_calls.py` | Timing and logging around each AWS call |
| `src/jamf_automations/shared_ipad_release/` | The release job: `handler.py` (Lambda entry, settings, metrics), `release.py` (release decisions), `history.py` (DynamoDB state), `notify.py` (per-iPad messages), `app_check.py` (follows apps after release) |
| `src/jamf_automations/alerting/forwarder.py` | Alarm forwarder and health notifier: SNS to SES email |
| `tests/` | Unit tests, including simulated multi-run timelines |
| `infra/aws/` | Terraform: function, schedule, roles, secret, KMS key, history table, alarms, alert path; `example.tfvars` |
| `.github/workflows/ci.yml` | Tests, lint, format and Terraform validate on pull requests and pushes to main |
| `.github/dependabot.yml` | Weekly updates for Actions pins and uv dependencies |

## License

MIT. See `LICENSE`.
