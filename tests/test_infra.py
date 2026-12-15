# ABOUTME: Keeps infra/aws in step with the release code: environment, handler, names, boundary,
# ABOUTME: safe defaults, schedule, table and key, the example values, deps and pinned CI actions.
import re
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
INFRA = ROOT / "infra" / "aws"
PACKAGE = ROOT / "src" / "jamf_automations" / "shared_ipad_release"
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"

# The release job's environment, as the design gives it.
RELEASE_ENV = {
    "JAMF_URL",
    "JAMF_SECRET_ARN",
    "HOLD_GROUP_ID",
    "EA_NAME",
    "EA_ID",
    "RELEASE_AFTER_MINUTES",
    "WRITES_ENABLED",
    "MAX_RELEASES_PER_RUN",
    "OVERDUE_AFTER_MINUTES",
    "HISTORY_TABLE",
    "ALERT_TOPIC_ARN",
}


def read(name: str) -> str:
    return (INFRA / name).read_text()


def block(text: str, header: str) -> str:
    """The body of the top-level block that starts with header, up to its closing brace."""
    start = text.index(header)
    end = text.index("\n}\n", start)
    return text[start:end]


def release_function() -> str:
    return block(read("release.tf"), 'resource "aws_lambda_function" "release"')


def package_source() -> str:
    return "\n".join(p.read_text() for p in sorted(PACKAGE.glob("*.py")))


def variable_default(name: str) -> str:
    body = block(read("variables.tf"), f'variable "{name}"')
    found = re.search(r"^\s*default\s*=\s*(.+)$", body, re.M)
    assert found, name
    return found.group(1).strip()


def tfvars() -> dict[str, str]:
    values = {}
    for line in read("example.tfvars").splitlines():
        found = re.match(r"^([a-z_]+)\s*=\s*(.+?)(?:\s+#.*)?$", line)
        if found:
            values[found.group(1)] = found.group(2).strip()
    return values


def test_release_environment_is_exactly_the_design_set():
    env = release_function().split("variables = {", 1)[1].split("}", 1)[0]
    keys = set(re.findall(r"^\s*([A-Z_]+)\s*=", env, re.M))
    assert keys == RELEASE_ENV


def test_every_environment_name_the_code_reads_is_set_and_every_one_set_is_read():
    source = package_source()
    read_names = set(re.findall(r"""(?:environ|env)(?:\.get\(|\[)\s*["']([A-Z_]+)["']""", source))
    read_names |= set(re.findall(r"""\b(?:need|positive)\(\s*["']([A-Z_]+)["']""", source))
    assert {"JAMF_URL", "HOLD_GROUP_ID", "WRITES_ENABLED"} <= read_names, read_names
    read_names |= set(re.findall(r"""getenv\(\s*["']([A-Z_]+)["']""", source))
    assert read_names <= RELEASE_ENV, read_names - RELEASE_ENV
    for name in RELEASE_ENV:
        assert f'"{name}"' in source or f"'{name}'" in source, name


def test_handler_setting_names_a_function_in_the_package():
    handler = re.search(r'handler\s*=\s*"([a-z_.]+)"', release_function())
    assert handler
    *module, function = handler.group(1).split(".")
    path = ROOT / "src" / Path(*module).with_suffix(".py")
    assert path.is_file(), path
    assert re.search(rf"^def {function}\(", path.read_text(), re.M), function


def test_the_package_needs_nothing_beyond_the_lambda_runtime():
    # The zip holds src/ only (main.tf archive_file); boto3 ships with the Python runtime.
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    for dependency in project.get("dependencies", []):
        assert re.match(r"^(boto3|botocore)\b", dependency), dependency


def test_the_release_function_has_memory_for_its_peak_and_cpu_for_its_calls():
    # Runs at 128 MB came close to the memory limit, so 512 MB leaves headroom over observed
    # peaks; CPU is in proportion to memory (AWS Lambda quotas).
    memory = int(re.search(r"memory_size\s*=\s*(\d+)", release_function()).group(1))
    assert memory >= 512


def test_release_runs_never_overlap_or_retry_and_fit_the_interval():
    fn = release_function()
    assert "reserved_concurrent_executions = 1" in fn
    timeout = int(re.search(r"^\s*timeout\s*=\s*(\d+)", fn, re.M).group(1))
    assert timeout < 300  # the 5-minute schedule
    runtime = re.search(r'runtime\s*=\s*"([a-z0-9.]+)"', fn).group(1)
    assert runtime in {"python3.13", "python3.14"}  # AWS standard support
    invoke = block(
        read("release.tf"), 'resource "aws_lambda_function_event_invoke_config" "release"'
    )
    assert "maximum_retry_attempts       = 0" in invoke
    age = int(re.search(r"maximum_event_age_in_seconds = (\d+)", invoke).group(1))
    assert age < 300


@pytest.mark.parametrize(
    ("file", "name"),
    [("release.tf", "release"), ("alerting.tf", "forwarder"), ("alerting.tf", "health_notifier")],
)
def test_every_lambda_description_fits_the_256_character_limit(file, name):
    # Lambda refuses a longer Description at apply (botocore model: max 256); plan doesn't check.
    body = block(read(file), f'resource "aws_lambda_function" "{name}"')
    description = re.search(r'^\s*description\s*=\s*"(.*)"$', body, re.M).group(1)
    filled = (
        description.replace("${var.release_ea_name}", "Shared iPad App Release")
        .replace("${var.release_after_minutes}", "10")
        .replace("${local.app}", "jamf-automations")
        .replace("${aws_sns_topic.alerts.name}", "jamf-automations-alerts")
        .replace(
            "${local.alert_recipient}",
            "a-sixty-four-character-mailbox-name-for-the-ipad-alerts@example.org",
        )
    )
    assert "${" not in filled
    assert len(filled) <= 256, len(filled)


def test_schedule_is_every_five_minutes_in_the_alert_time_zone_and_follows_the_switch():
    schedule = block(read("release.tf"), 'resource "aws_scheduler_schedule" "release"')
    assert 'schedule_expression          = "rate(5 minutes)"' in schedule
    assert "schedule_expression_timezone = var.alert_time_zone" in schedule
    assert 'state       = var.schedules_enabled ? "ENABLED" : "DISABLED"' in schedule
    assert "arn      = aws_lambda_function.release.arn" in schedule


def test_defaults_keep_writes_and_schedules_off():
    assert variable_default("schedules_enabled") == "false"
    assert variable_default("writes_enabled") == "false"
    assert 'WRITES_ENABLED        = var.writes_enabled ? "true" : "false"' in release_function()


def test_the_example_values_start_with_every_switch_off_and_10_per_run():
    # README Rollout: a copy of the example deploys previews only; the switches go on in order.
    example = tfvars()
    assert example["schedules_enabled"] == "false"
    assert example["writes_enabled"] == "false"
    assert example["release_not_run_actions_enabled"] == "false"
    assert example["max_releases_per_run"] == "10"


def test_the_example_sets_every_variable_that_has_no_default():
    # A copy of the example, with its placeholders filled in, is a complete set of inputs.
    required = set()
    for path in INFRA.glob("*.tf"):
        for name, body in re.findall(
            r'^variable "([a-z_]+)" \{(.*?)^\}', path.read_text(), re.S | re.M
        ):
            if not re.search(r"^\s*default\s*=", body, re.M):
                required.add(name)
    assert required == {
        "aws_region",
        "jamf_url",
        "hold_group_id",
        "release_ea_id",
        "alert_sender",
        "alert_recipient",
        "ses_events_recipient",
        "ses_identity",
    }
    assert required <= set(tfvars())


def test_release_limit_default_and_its_upper_bound():
    assert variable_default("max_releases_per_run") == "10"
    # The code's unanswered limit (release.py MAX_UNANSWERED_SENDS) is the highest per-run limit.
    assert "var.max_releases_per_run <= 10" in read("variables.tf")


def test_the_example_jamf_ids_are_placeholders_the_validation_refuses():
    # A copy that keeps a placeholder fails at plan instead of reading or writing the wrong object.
    example = tfvars()
    for name in ("hold_group_id", "release_ea_id"):
        assert example[name].startswith('"REPLACE'), name
        assert not re.fullmatch(r"[1-9][0-9]*", example[name].strip('"')), name
        assert f"var.{name}))" in read("variables.tf")


def test_release_role_reaches_only_its_secret_log_history_table_app_key_and_alerts_topic():
    policy = block(read("release.tf"), 'data "aws_iam_policy_document" "release"')
    actions = re.findall(r'"([a-z]+:[A-Za-z]+\*?)"', policy)
    assert sorted(actions) == [
        "dynamodb:BatchGetItem",
        "dynamodb:PutItem",
        "kms:Decrypt",
        "kms:DescribeKey",
        "kms:Encrypt",
        "kms:GenerateDataKey*",
        "kms:ReEncrypt*",
        "kms:ViaService",
        "logs:CreateLogStream",
        "logs:PutLogEvents",
        "secretsmanager:GetSecretValue",
        "sns:Publish",
    ]
    assert "resources = [aws_secretsmanager_secret.release_jamf.arn]" in policy
    # Publish reaches only this app's alerts topic, never "*".
    publish = policy.split('"sns:Publish"', 1)[1].split("}", 1)[0]
    assert "resources = [aws_sns_topic.alerts.arn]" in publish
    assert 'resources = ["${aws_cloudwatch_log_group.release.arn}:*"]' in policy
    assert "resources = [aws_dynamodb_table.history.arn]" in policy
    key = policy.split('sid       = "AppKeyThroughDynamoDB"', 1)[1]
    assert "resources = [aws_kms_key.app.arn]" in key
    assert 'values   = ["dynamodb.*.amazonaws.com"]' in key
    assert '"*"' not in policy


def test_history_table_is_on_the_app_key_with_ttl_recovery_and_protection():
    tf = read("history.tf")
    assert re.findall(r'source\s+=\s+"([^"]+)"', tf) == []
    table = block(tf, 'resource "aws_dynamodb_table" "history"')
    assert 'name         = "${local.release_name}-history"' in table
    assert 'billing_mode = "PAY_PER_REQUEST"' in table
    assert 'hash_key     = "device_id"' in table
    assert re.search(r'attribute \{\s*name = "device_id"\s*type = "S"\s*\}', table)
    assert re.search(r'ttl \{\s*attribute_name = "expires"\s*enabled\s*= true\s*\}', table)
    assert re.search(
        r"server_side_encryption \{\s*enabled\s*= true\s*kms_key_arn = aws_kms_key.app.arn", table
    )
    assert re.search(r"point_in_time_recovery \{\s*enabled = true\s*\}", table)
    assert "deletion_protection_enabled = true" in table
    assert "prevent_destroy = true" in table
    assert "HISTORY_TABLE         = aws_dynamodb_table.history.name" in release_function()


def test_scheduler_role_invokes_only_the_release_function():
    policy = block(read("release.tf"), 'data "aws_iam_policy_document" "scheduler"')
    invoke = policy.split('sid       = "InvokeRelease"', 1)[1].split("}", 1)[0]
    assert 'actions   = ["lambda:InvokeFunction"]' in invoke
    assert "resources = [aws_lambda_function.release.arn]" in invoke
    assert policy.count("lambda:") == 1


def test_secret_is_named_for_the_app_and_kept_from_destroy():
    secret = block(read("state.tf"), 'resource "aws_secretsmanager_secret" "release_jamf"')
    assert 'name                    = "${local.release_name}-jamf-client"' in secret
    assert "prevent_destroy = true" in secret


def test_every_resource_name_starts_with_the_repo_name():
    main = read("main.tf")
    assert 'app = "jamf-automations"' in main
    assert 'release_name           = "${local.app}-shared-ipad-release"' in main
    for path in INFRA.glob("*.tf"):
        for value in re.findall(
            r'^\s*(?:name|function_name|alarm_name|configuration_set_name)\s*=\s*"([^"]+)"',
            path.read_text(),
            re.M,
        ):
            if value.startswith("${") or "/" in value:
                assert value.startswith(
                    (
                        "${local.app}-",
                        "${local.release_name}",
                        "/aws/lambda/${local.app}-",
                        "alias/${local.app}-",
                    )
                ), (path.name, value)


def test_no_secret_value_or_parameter_resource_in_terraform():
    for path in INFRA.glob("*.tf"):
        found = re.findall(
            r'^\s*(?:resource|data)\s+"(aws_secretsmanager_secret_version|aws_ssm_parameter)"',
            path.read_text(),
            re.M,
        )
        assert found == [], path.name


def test_every_role_carries_the_optional_permissions_boundary():
    roles = 0
    for path in INFRA.glob("*.tf"):
        for body in re.findall(
            r'resource "aws_iam_role" "[a-z_]+" \{(.*?)\n\}', path.read_text(), re.S
        ):
            roles += 1
            assert "permissions_boundary = var.permissions_boundary_arn" in body, path.name
    assert roles == 4
    var = block(read("variables.tf"), 'variable "permissions_boundary_arn"')
    assert "default     = null" in var


def test_no_public_url_log_export_or_resource_policy_is_in_the_terraform():
    # The job needs none of these; each would widen who can reach the function, its logs or
    # its table.
    denied = (
        "aws_lambda_function_url",
        "aws_cloudwatch_log_subscription_filter",
        "aws_cloudwatch_log_destination",
        "aws_cloudwatch_log_resource_policy",
        "aws_cloudwatch_log_data_protection_policy",
        "aws_dynamodb_resource_policy",
        "aws_dynamodb_kinesis_streaming_destination",
    )
    for path in INFRA.glob("*.tf"):
        text = path.read_text()
        kinds = set(re.findall(r'^resource\s+"([a-z0-9_]+)"', text, re.M))
        assert kinds.isdisjoint(denied), (path.name, kinds & set(denied))
        for body in re.findall(
            r'resource "aws_lambda_permission" "[a-z_]+" \{(.*?)\n\}', text, re.S
        ):
            assert "source_arn" in body and '.amazonaws.com"' in body, path.name
        for body in re.findall(
            r'resource "aws_cloudwatch_log_group" "[a-z_]+" \{(.*?)\n\}', text, re.S
        ):
            assert "retention_in_days" in body, path.name


def test_backend_is_only_a_commented_example_and_the_region_is_a_variable():
    versions = read("versions.tf")
    assert not re.search(r'^\s*backend\s+"', versions, re.M)
    assert re.search(r'^\s*#\s*backend "s3" \{', versions, re.M)
    assert re.search(r"^\s*#\s*use_lockfile = true", versions, re.M)
    assert re.search(r'provider "aws" \{\s*region = var.aws_region', versions)
    for path in INFRA.glob("*.tf"):
        # No account number or region is fixed anywhere in the root.
        text = "\n".join(x for x in path.read_text().splitlines() if not x.lstrip().startswith("#"))
        assert not re.search(r"\b[0-9]{12}\b", text), path.name
        assert not re.search(r'"(us|eu|ap|ca|sa|me|af)-[a-z]+-[0-9]"', text), path.name


def test_tags_are_the_two_fixed_keys_plus_the_callers_extra_tags():
    tags = read("main.tf").split("tags = merge(", 1)[1].split("\n  )", 1)[0]
    keys = set(re.findall(r'"([a-z-]+)"\s*=', tags))
    assert keys == {"application", "managed-by"}
    assert re.search(r'"application"\s*=\s*local\.app\n', tags)
    assert "var.extra_tags," in tags


def test_key_tf_rotates_the_key_and_grants_only_the_account():
    tf = read("key.tf")
    key = block(tf, 'resource "aws_kms_key" "app"')
    assert "enable_key_rotation     = true" in key
    assert "prevent_destroy = true" in key
    assert 'key_name = "${local.app}-prod"' in tf
    assert 'name          = "alias/${local.app}-prod"' in tf
    # Only the history table and the release role use the key, both through IAM, so the key
    # policy holds the account statement and nothing for any AWS service principal.
    statements = tf.split("key_statements = [", 1)[1].split("\n  ]\n", 1)[0]
    assert re.findall(r'Sid\s*=\s*"([^"]+)"', statements) == ["AccountAdministersThroughIam"]
    assert "Service" not in statements


def test_every_workflow_action_is_pinned_by_commit():
    uses = re.findall(r"^\s*-?\s*uses:\s*(\S+)", WORKFLOW.read_text(), re.M)
    assert uses
    for action in uses:
        assert re.fullmatch(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}", action), action


def test_ci_runs_the_tests_lint_format_and_terraform_checks_with_no_cloud_credentials():
    wf = WORKFLOW.read_text()
    for step in (
        "uv run pytest",
        "uv run ruff check",
        "uv run ruff format --check",
        "terraform fmt -check -recursive",
        "terraform init -backend=false -input=false",
        "terraform validate",
    ):
        assert step in wf, step
    assert "id-token: write" not in wf and "aws-actions/" not in wf
    assert "terraform apply" not in wf
    assert re.search(r"^permissions:\n  contents: read$", wf, re.M)


def test_overdue_time_is_a_variable_passed_to_the_function_and_set_for_prod():
    assert "OVERDUE_AFTER_MINUTES = tostring(var.overdue_after_minutes)" in release_function()
    assert 'variable "overdue_after_minutes"' in read("variables.tf")
    # A cart's last batch is sent up to about 25 min after enrolling; 40 leaves one more pass.
    assert tfvars()["overdue_after_minutes"] == "40"


def test_overdue_alarm_watches_the_overdue_count_and_mails_the_alerts_topic():
    alarm = block(read("alarms.tf"), 'resource "aws_cloudwatch_metric_alarm" "release_overdue"')
    assert '"${local.app}-shared-ipad-release-overdue"' in alarm
    assert 'metric_name         = "Overdue"' in alarm
    assert "threshold           = 0" in alarm
    assert 'comparison_operator = "GreaterThanThreshold"' in alarm
    assert 'treat_missing_data  = "ignore"' in alarm
    assert "alarm_actions = [aws_sns_topic.alerts.arn]" in alarm


def test_overdue_alarm_sends_no_recovered_mail():
    # A cleared overdue needs no action: alert only on what a person must act on, so no
    # RECOVERED mail for it.
    alarm = block(read("alarms.tf"), 'resource "aws_cloudwatch_metric_alarm" "release_overdue"')
    assert "ok_actions" not in alarm


@pytest.mark.parametrize("name", ["release_failed", "release_overdue", "release_needs_person"])
def test_job_count_alarms_keep_their_state_when_a_run_reports_no_count(name):
    # A crashed run omits the counts it never measured; "ignore": "The current alarm state is
    # maintained" (docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/
    # alarms-and-missing-data.html), so no false RECOVERED mail.
    alarm = block(read("alarms.tf"), f'resource "aws_cloudwatch_metric_alarm" "{name}"')
    assert 'treat_missing_data  = "ignore"' in alarm


def test_overdue_must_exceed_the_release_time_at_plan():
    var = block(read("variables.tf"), 'variable "overdue_after_minutes"')
    assert "var.overdue_after_minutes > var.release_after_minutes" in var


def test_the_release_function_timeout_is_the_one_the_run_deadline_was_set_for():
    from jamf_automations.shared_ipad_release.release import RUN_DEADLINE_SECONDS

    assert re.search(r"^\s*timeout\s*=\s*180\s*$", release_function(), re.M)
    assert RUN_DEADLINE_SECONDS <= 180 - 10


def test_the_release_function_waits_for_its_role_policy_like_its_peers():
    # Its code reads and writes the history table on every run; the grant is in this policy.
    deps = re.search(r"depends_on\s*=\s*\[([^\]]*)\]", release_function()).group(1)
    assert "aws_iam_role_policy.release" in deps


def test_needs_person_alarm_watches_its_count_and_mails_once_with_no_recovered_mail():
    alarm = block(
        read("alarms.tf"), 'resource "aws_cloudwatch_metric_alarm" "release_needs_person"'
    )
    assert '"${local.app}-shared-ipad-release-needs-person"' in alarm
    assert 'metric_name         = "NeedsPerson"' in alarm
    assert "namespace           = local.release_metrics_namespace" in alarm
    assert "dimensions          = local.release_metrics_dimensions" in alarm
    assert "threshold           = 0" in alarm
    assert 'comparison_operator = "GreaterThanThreshold"' in alarm
    assert 'treat_missing_data  = "ignore"' in alarm
    assert "alarm_actions = [aws_sns_topic.alerts.arn]" in alarm
    assert "ok_actions" not in alarm


def test_only_the_variable_default_spells_out_the_release_extension_attribute_name():
    # Every other text that names the attribute takes it from var.release_ea_name, so a
    # deployment with its own name never shows the default in a description or an email.
    hits = [
        (path.name, line.strip())
        for path in sorted(INFRA.glob("*.tf"))
        for line in path.read_text().splitlines()
        if "Shared iPad App Release" in line
    ]
    assert hits == [("variables.tf", 'default     = "Shared iPad App Release"')]
    failed = block(read("alarms.tf"), 'resource "aws_cloudwatch_metric_alarm" "release_failed"')
    assert "the ${var.release_ea_name} extension attribute" in failed
