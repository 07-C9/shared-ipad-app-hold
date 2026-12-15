# ABOUTME: Keeps infra/aws alarms and the alert path in step with the forwarder: every alarm has
# ABOUTME: wording, health alarms go to the health topic, SES grants are pinned, no wildcards.
import re
from pathlib import Path

from jamf_automations.alerting.forwarder import ALARMS, HEALTH

INFRA = Path(__file__).resolve().parent.parent / "infra" / "aws"
ALARMS_TF = (INFRA / "alarms.tf").read_text()
ALERTING_TF = (INFRA / "alerting.tf").read_text()


def _blocks(text: str, kind: str) -> dict[str, str]:
    """Return {resource name: body} for every `resource "<kind>" "<name>"` block."""
    out: dict[str, str] = {}
    for m in re.finditer(rf'^resource "{kind}" "([a-z_]+)" \{{\n(.*?)^\}}', text, re.S | re.M):
        out[m.group(1)] = m.group(2)
    return out


ALARM_BLOCKS = _blocks(ALARMS_TF, "aws_cloudwatch_metric_alarm")


def _alarm_keys() -> dict[str, str]:
    keys = {}
    for name, body in ALARM_BLOCKS.items():
        m = re.search(r'alarm_name\s*=\s*"\$\{local\.app\}-([a-z0-9-]+)"', body)
        assert m, f"alarm {name} has no '${{local.app}}-<key>' name"
        keys[m.group(1)] = body
    return keys


def test_alarms_tf_has_alarms():
    assert len(ALARM_BLOCKS) >= 9


def test_every_alarm_has_forwarder_wording_and_every_wording_has_an_alarm():
    assert set(_alarm_keys()) == set(ALARMS)


def test_health_alarms_go_to_the_health_topic_and_the_rest_to_the_alerts_topic():
    for key, body in _alarm_keys().items():
        topic = "forwarder_health" if key in HEALTH else "alerts"
        assert re.search(rf"alarm_actions\s*=\s*\[aws_sns_topic\.{topic}\.arn\]", body), key


def test_not_run_alarm_actions_follow_the_variable_and_missing_data_breaches():
    body = _alarm_keys()["shared-ipad-release-not-run"]
    assert re.search(r"actions_enabled\s*=\s*var\.release_not_run_actions_enabled", body)
    assert re.search(r'treat_missing_data\s*=\s*"breaching"', body)
    assert re.search(r'metric_name\s*=\s*"LiveRunCompleted"', body)


def test_not_run_actions_default_to_off():
    text = (INFRA / "alerting_variables.tf").read_text()
    block = re.search(r'variable "release_not_run_actions_enabled" \{(.*?)^\}', text, re.S | re.M)
    assert block and re.search(r"default\s*=\s*false", block.group(1))


def test_job_metric_alarms_use_the_job_namespace_and_dimension():
    assert re.search(r'release_metrics_namespace\s*=\s*"jamf-automations"', ALARMS_TF)
    assert re.search(r'Job\s*=\s*"shared-ipad-release"', ALARMS_TF)


def test_ses_send_is_pinned_to_the_alerts_sender_recipient_identity_and_own_set():
    assert "alert_sender    = var.alert_sender" in ALERTING_TF
    assert "alert_recipient = var.alert_recipient" in ALERTING_TF
    doc = re.search(
        r'data "aws_iam_policy_document" "send_alerts" \{(.*?)^\}', ALERTING_TF, re.S | re.M
    )
    assert doc
    body = doc.group(1)
    assert re.search(r'actions\s*=\s*\["ses:SendEmail"\]', body)
    assert "resources = [local.ses_identity_arn, aws_sesv2_configuration_set.alerts.arn]" in body
    assert '"ses:FromAddress"' in body and "values   = [local.alert_sender]" in body
    assert '"ses:Recipients"' in body and "values   = [local.alert_recipient]" in body
    assert re.search(r'ses_identity_arn\s*=\s*".*:identity/\$\{var\.ses_identity\}"', ALERTING_TF)
    variables = (INFRA / "alerting_variables.tf").read_text()
    for name in ("alert_sender", "alert_recipient", "ses_events_recipient", "ses_identity"):
        body = re.search(rf'variable "{name}" \{{(.*?)^\}}', variables, re.S | re.M)
        assert body and "validation {" in body.group(1), name
        assert not re.search(r"^\s*default\s*=", body.group(1), re.M), name


def test_no_wildcard_resource_in_the_alert_path():
    for text in (ALERTING_TF, ALARMS_TF):
        assert not re.search(r'resources?\s*=\s*\[?\s*"\*"', text)
        assert '"Resource" = "*"' not in text and 'Resource  = "*"' not in text


def test_configuration_set_is_the_apps_own_and_carries_bounces_and_complaints():
    assert 'configuration_set_name = "${local.app}-prod"' in ALERTING_TF
    assert 'matching_event_types = ["BOUNCE", "COMPLAINT", "REJECT"]' in ALERTING_TF
    assert 'suppressed_reasons = ["BOUNCE", "COMPLAINT"]' in ALERTING_TF


def test_alerts_never_go_by_sns_email_to_the_alerts_group():
    subs = _blocks(ALERTING_TF, "aws_sns_topic_subscription")
    email = {n: b for n, b in subs.items() if 'protocol  = "email"' in b}
    assert set(email) == {"ses_events_to_recipient"}
    assert "local.ses_events_recipient" in email["ses_events_to_recipient"]
    assert re.search(r"ses_events_recipient\s*=\s*var\.ses_events_recipient\n", ALERTING_TF)
    # The delivery notices go to a different mailbox from the alerts, enforced at plan.
    variables = (INFRA / "alerting_variables.tf").read_text()
    events = re.search(r'variable "ses_events_recipient" \{(.*?)^\}', variables, re.S | re.M)
    assert events
    assert "lower(var.ses_events_recipient) != lower(var.alert_recipient)" in events.group(1)


def test_both_alert_functions_run_the_forwarder_handler_and_roles_carry_the_boundary():
    assert 'forwarder_handler = "jamf_automations.alerting.forwarder.lambda_handler"' in ALERTING_TF
    fns = _blocks(ALERTING_TF, "aws_lambda_function")
    assert set(fns) == {"forwarder", "health_notifier"}
    for body in fns.values():
        assert "handler          = local.forwarder_handler" in body
    roles = _blocks(ALERTING_TF, "aws_iam_role")
    assert set(roles) == {"forwarder", "health_notifier"}
    for body in roles.values():
        assert "permissions_boundary = var.permissions_boundary_arn" in body
        assert 'name                 = "${local.app}-' in body


def test_forwarder_has_a_dead_letter_queue():
    fwd = _blocks(ALERTING_TF, "aws_lambda_function")["forwarder"]
    assert "target_arn = aws_sqs_queue.forwarder_dlq.arn" in fwd


def test_job_metric_alarms_watch_metrics_the_release_handler_prints():
    from jamf_automations.shared_ipad_release.handler import METRIC_NAMES, NAMESPACE

    assert NAMESPACE == "jamf-automations"
    used = set()
    for body in _alarm_keys().values():
        if "local.release_metrics_namespace" in body:
            m = re.search(r'metric_name\s*=\s*"([A-Za-z]+)"', body)
            assert m
            used.add(m.group(1))
    assert used == {"Failed", "Overdue", "NeedsPerson", "LiveRunCompleted"}
    assert used <= set(METRIC_NAMES)


def _policy_doc(name: str) -> str:
    m = re.search(
        rf'^data "aws_iam_policy_document" "{name}" \{{\n(.*?)^\}}', ALERTING_TF, re.S | re.M
    )
    assert m, name
    return m.group(1)


def test_forwarder_may_filter_only_the_release_log_group_and_the_notifier_may_not():
    fwd = _policy_doc("forwarder")
    stmt = re.search(r'sid\s*=\s*"ReadReleaseLog"(.*?)\n  \}', fwd, re.S)
    assert stmt, "forwarder policy has no ReadReleaseLog statement"
    assert re.search(r'actions\s*=\s*\["logs:FilterLogEvents"\]', stmt.group(1))
    resources = re.search(r"resources\s*=\s*\[(.*?)\]", stmt.group(1), re.S)
    assert resources
    assert [r.strip() for r in resources.group(1).split(",") if r.strip()] == [
        "aws_cloudwatch_log_group.release.arn",
        '"${aws_cloudwatch_log_group.release.arn}:*"',
    ]
    assert ALERTING_TF.count("logs:FilterLogEvents") == 1
    assert "FilterLogEvents" not in _policy_doc("health_notifier")


def test_forwarder_gets_the_release_log_group_and_overdue_minutes_and_the_notifier_does_not():
    fns = _blocks(ALERTING_TF, "aws_lambda_function")
    fwd, notifier = fns["forwarder"], fns["health_notifier"]
    assert re.search(r"RELEASE_LOG_GROUP\s*=\s*aws_cloudwatch_log_group\.release\.name", fwd)
    assert re.search(r"OVERDUE_AFTER_MINUTES\s*=\s*tostring\(var\.overdue_after_minutes\)", fwd)
    assert "RELEASE_LOG_GROUP" not in notifier


def test_the_forwarder_gets_every_setting_it_reads_and_the_notifier_what_its_footer_needs():
    source = (
        INFRA.parent.parent / "src" / "jamf_automations" / "alerting" / "forwarder.py"
    ).read_text()
    settings = set(re.findall(r'_setting\(\s*"([A-Z_]+)"', source))
    # AWS_REGION is a reserved variable the Lambda runtime sets itself, so Terraform can't set it.
    assert settings == {
        "JAMF_URL",
        "REPO_URL",
        "ASSET_TAG_LABEL",
        "ALERT_TIME_ZONE",
        "EA_NAME",
        "AWS_REGION",
    }
    fns = _blocks(ALERTING_TF, "aws_lambda_function")
    fwd, notifier = fns["forwarder"], fns["health_notifier"]
    assert "AWS_REGION" not in fwd and "AWS_REGION" not in notifier
    assert re.search(r"JAMF_URL\s*=\s*var\.jamf_url\n", fwd)
    assert re.search(r"REPO_URL\s*=\s*var\.repo_url\n", fwd)
    assert re.search(r"ASSET_TAG_LABEL\s*=\s*var\.asset_tag_label\n", fwd)
    assert re.search(r"EA_NAME\s*=\s*var\.release_ea_name\n", fwd)
    assert re.search(r"ALERT_TIME_ZONE\s*=\s*var\.alert_time_zone\n", fwd)
    assert re.search(r"REPO_URL\s*=\s*var\.repo_url\n", notifier)
    assert re.search(r"ALERT_TIME_ZONE\s*=\s*var\.alert_time_zone\n", notifier)
