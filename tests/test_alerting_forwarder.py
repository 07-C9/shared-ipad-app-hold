# ABOUTME: Tests for the alarm forwarder: plain-sentence subjects per alarm and state, the three
# ABOUTME: opening lines, labeled fields, the overdue iPad list read from the release log, preview.
import json
import re

import pytest
from botocore.exceptions import ClientError, EndpointConnectionError

from jamf_automations.alerting import forwarder
from jamf_automations.alerting.forwarder import ALARMS, HEALTH, compose, forward

ENV = {
    "PROJECT": "jamf-automations",
    "ALERT_SENDER": "alerts@example.org",
    "ALERT_RECIPIENT": "alerts@example.org",
    "CONFIGURATION_SET": "jamf-automations-prod",
    "LOG_GROUP": "/aws/lambda/jamf-automations-shared-ipad-release",
    "RELEASE_LOG_GROUP": "/aws/lambda/jamf-automations-shared-ipad-release",
    "OVERDUE_AFTER_MINUTES": "30",
}
OVERDUE = "jamf-automations-shared-ipad-release-overdue"
# 2026-11-18 21:58:00 UTC in epoch milliseconds.
ALARM_MS = 1795039080000


def test_lambda_handler_reaches_aws_only_through_boto3_client():
    # tests/conftest.py makes real boto3 clients raise; tests/test_jamf.py proves that guard.
    with pytest.raises(RuntimeError, match="real AWS client blocked"):
        forwarder.lambda_handler(event(alarm()), None)


def alarm(name="jamf-automations-shared-ipad-release-failed", new="ALARM", old="OK"):
    return json.dumps(
        {
            "AlarmName": name,
            "NewStateValue": new,
            "OldStateValue": old,
            "AlarmDescription": "A release write failed",
            "NewStateReason": "Threshold Crossed: 1 datapoint [1.0] was greater than 0.0",
            "StateChangeTime": "2026-11-18T21:58:00.000+0000",
            "AlarmArn": "arn:aws:cloudwatch:us-east-1:111122223333:alarm:" + name,
        }
    )


RUN = "2026-11-18T21:55:00Z"


def overdue_line(dev_id, minutes, *, serial="TESTSERIAL01", asset_tag="10000000000001", **extra):
    rec = {
        "run": RUN,
        "job": "shared-ipad-release",
        "event": "overdue",
        "device_id": dev_id,
        "minutes_since_enrolled": minutes,
        "enrolled": "2026-11-18T21:20:00Z",
        "serial": serial,
        "asset_tag": asset_tag,
        **extra,
    }
    return json.dumps(rec) + "\n"


class FakeLogs:
    """Stands in for a CloudWatch Logs client: serves pages of events, records every call."""

    def __init__(self, pages=None, error=None):
        self.pages = pages if pages is not None else [[]]
        self.error = error
        self.calls = []

    def filter_log_events(self, **kw):
        self.calls.append(kw)
        if self.error:
            raise self.error
        index = int(kw.get("nextToken", "0"))
        page = {
            "events": [
                {"timestamp": ALARM_MS - 60000 * (len(self.pages[index]) - i), "message": m}
                for i, m in enumerate(self.pages[index])
            ]
        }
        if index + 1 < len(self.pages):
            page["nextToken"] = str(index + 1)
        return page


def status_line(dev_id, status, sends=0, first=None, last=None, run=RUN):
    rec = {
        "run": run,
        "job": "shared-ipad-release",
        "event": "overdue_status",
        "device_id": dev_id,
        "status": status,
        "sends": sends,
        "first_sent": first,
        "last_sent": last,
    }
    return json.dumps(rec) + "\n"


# Why a list email came in place of an email for each iPad, as every list email says it.
LIST_REASON = (
    "When a status would take more than 3 emails within an hour, the job sends its iPads in lists"
    " instead, and holds later ones up to 30 minutes so they go together. Another email comes"
    " for one of them only if its status changes or it enrolls again."
)
# The same for the one status the job never holds for a list.
LIST_REASON_NOT_HELD = (
    "When a status would take more than 3 emails within an hour, the job sends its iPads in lists"
    " instead. Another email comes for one of them only if its status changes or it enrolls"
    " again."
)


def needs_line(dev_id, status, minutes=41, *, sends=0, first=None, last=None, run=RUN, **over):
    rec = {
        "run": run,
        "job": "shared-ipad-release",
        "event": "needs_person",
        "device_id": dev_id,
        "status": status,
        "enrolled": "2026-11-18T21:20:00Z",
        "minutes_since_enrolled": minutes,
        "serial": "TESTSERIAL01",
        "asset_tag": "10000000000001",
        "sends": sends,
        "first_sent": first,
        "last_sent": last,
        **over,
    }
    return json.dumps(rec) + "\n"


def listed_line(count, run=RUN):
    rec = {"run": run, "job": "shared-ipad-release", "event": "needs_person_listed", "count": count}
    return json.dumps(rec) + "\n"


def two_ipads():
    return FakeLogs(
        [
            [
                overdue_line("5512", 33),
                status_line("5512", "not_sent"),
                overdue_line("5523", 31, serial="TESTSERIAL02", asset_tag="10000000000002"),
                overdue_line("5512", 38),
                status_line(
                    "5512", "sent_not_applied", 3, "2026-11-18T21:40:00Z", "2026-11-18T21:50:00Z"
                ),
                status_line("5523", "not_sent"),
                needs_line(
                    "5512",
                    "sent_not_applied",
                    38,
                    sends=3,
                    first="2026-11-18T21:40:00Z",
                    last="2026-11-18T21:50:00Z",
                ),
                listed_line(1),
            ]
        ]
    )


# Subjects


@pytest.mark.parametrize("key", sorted(set(ALARMS) - forwarder.LIST_KEYS))
def test_every_alarm_subject_is_its_plain_sentence(key):
    subject, _ = compose(alarm(name=f"jamf-automations-{key}"), ENV)
    tag = " (HEALTH)" if key in HEALTH else ""
    assert subject == f"[jamf-automations] {ALARMS[key].subject}{tag}"


@pytest.mark.parametrize("key", sorted(ALARMS))
def test_every_recovery_subject_is_its_own_sentence_ending_recovered(key):
    subject, body = compose(alarm(name=f"jamf-automations-{key}", new="OK", old="ALARM"), ENV)
    assert subject == f"[jamf-automations] {ALARMS[key].recovered} (RECOVERED)"
    assert body.splitlines()[0] == f"What happened: {ALARMS[key].recovered}."
    assert body.splitlines()[2] == "What to do: Nothing; it cleared itself."


def test_failed_subject_and_recovery_read_as_sentences():
    assert compose(alarm(), ENV)[0] == (
        "[jamf-automations] Jamf refused the release write on one or more held Shared iPads"
    )
    assert compose(alarm(new="OK", old="ALARM"), ENV)[0] == (
        "[jamf-automations] Shared iPad release writes are working again (RECOVERED)"
    )


def test_overdue_subject_counts_the_ipads_read_from_the_log():
    subject, _ = compose(alarm(name=OVERDUE), ENV, logs=two_ipads())
    assert subject == (
        "[jamf-automations] 2 Shared iPads are still held past 30 minutes and have no apps"
    )


def test_overdue_subject_for_one_ipad_is_singular():
    logs = FakeLogs([[overdue_line("5512", 31)]])
    subject, _ = compose(alarm(name=OVERDUE), ENV, logs=logs)
    assert subject == (
        "[jamf-automations] 1 Shared iPad is still held past 30 minutes and has no apps"
    )


def test_overdue_recovery_subject():
    subject, _ = compose(alarm(name=OVERDUE, new="OK", old="ALARM"), ENV, logs=two_ipads())
    assert subject == (
        "[jamf-automations] Held Shared iPads are getting their apps again (RECOVERED)"
    )


def test_overdue_subject_without_a_count_when_the_log_cannot_be_read():
    err = ClientError({"Error": {"Code": "AccessDeniedException"}}, "FilterLogEvents")
    subject, _ = compose(alarm(name=OVERDUE), ENV, logs=FakeLogs(error=err))
    assert subject == (
        "[jamf-automations] Shared iPads are still held past 30 minutes and have no apps"
    )


def test_overdue_subject_without_the_minutes_setting_says_past_their_overdue_time():
    env = {k: v for k, v in ENV.items() if k != "OVERDUE_AFTER_MINUTES"}
    subject, _ = compose(alarm(name=OVERDUE), env, logs=two_ipads())
    assert subject == (
        "[jamf-automations] 2 Shared iPads are still held past their overdue time and have no apps"
    )


def test_insufficient_data_subject_names_what_cannot_be_checked():
    subject, body = compose(alarm(new="INSUFFICIENT_DATA", old="ALARM"), ENV)
    assert subject == (
        "[jamf-automations] Shared iPad release write failures can't be checked: "
        "the alarm has no data"
    )
    assert body.startswith("What happened: The alarm that watches Shared iPad release write ")


@pytest.mark.parametrize("key", sorted(ALARMS))
@pytest.mark.parametrize("state", ["ALARM", "OK", "INSUFFICIENT_DATA"])
def test_no_subject_or_body_carries_state_words_reason_text_or_needs_attention(key, state):
    old = "OK" if state == "ALARM" else "ALARM"
    subject, body = compose(alarm(name=f"jamf-automations-{key}", new=state, old=old), ENV)
    assert not re.search(r"\b(ALARM|OK|INSUFFICIENT_DATA)\b", subject)
    for text in (subject, body):
        assert "NEEDS ATTENTION" not in text
        assert "->" not in text
        assert "Threshold Crossed" not in text
        assert "A release write failed" not in text  # the alarm's description
        assert not any(ch in text for ch in (chr(0x2013), chr(0x2014)))
    assert len(subject) <= 200


@pytest.mark.parametrize("key", sorted(HEALTH))
def test_forwarder_own_alarms_are_tagged_health(key):
    subject, _ = compose(alarm(name=f"jamf-automations-{key}"), ENV)
    assert subject.endswith("(HEALTH)")


def test_health_alarms_all_have_entries():
    assert set(ALARMS) >= HEALTH


def test_unknown_alarm_still_explains_itself_and_names_the_alarm_in_the_body():
    subject, body = compose(alarm(name="jamf-automations-something-new"), ENV)
    assert subject == "[jamf-automations] An alarm with no plain-language wording went off"
    assert body.startswith(
        "What happened: The alarm jamf-automations-something-new went off, and the forwarder "
        "has no wording for it."
    )
    assert "Alarm: jamf-automations-something-new" in body


def test_unknown_alarm_recovery():
    subject, _ = compose(alarm(name="jamf-automations-something-new", new="OK"), ENV)
    assert (
        subject == "[jamf-automations] An alarm with no plain-language wording cleared (RECOVERED)"
    )


@pytest.mark.parametrize("raw", ["Subscription confirmed s3cr3t", "[1, 2]", "", "null"])
def test_a_message_that_is_not_an_alarm_is_reported_without_its_text(raw):
    subject, body = compose(raw, ENV)
    assert subject == "[jamf-automations] The alert topic received a message that is not an alarm"
    assert "s3cr3t" not in body


def test_subject_is_cut_at_200_characters(monkeypatch):
    key = "shared-ipad-release-failed"
    long = ALARMS[key]._replace(subject="x" * 300)
    monkeypatch.setitem(ALARMS, key, long)
    subject, _ = compose(alarm(), ENV)
    assert len(subject) == 200


# Body


@pytest.mark.parametrize("key", sorted(ALARMS))
def test_every_alarm_opens_with_three_plain_lines(key):
    _, body = compose(alarm(name=f"jamf-automations-{key}"), ENV, logs=two_ipads())
    lines = body.splitlines()
    assert lines[0].startswith("What happened: ") and len(lines[0]) > 30
    assert lines[1].startswith("What it means: ") and len(lines[1]) > 30
    assert lines[2].startswith("What to do: ") and len(lines[2]) > 20


@pytest.mark.parametrize("key", sorted(ALARMS))
def test_no_alarm_text_has_an_em_or_en_dash(key):
    assert not any(ch in text for text in ALARMS[key] for ch in (chr(0x2013), chr(0x2014)))


def test_every_body_line_with_a_value_is_labeled():
    _, body = compose(alarm(), ENV)
    for line in body.splitlines()[:-1]:  # the last line is the footer sentence
        if line and line != "For reference":
            assert re.match(r"^[A-Z][A-Za-z ]+: ", line), line


def test_fields_then_a_short_for_reference_block_with_times_in_pacific():
    _, body = compose(alarm(), ENV)
    lines = body.splitlines()
    assert lines[3:5] == ["", "When: 2026-11-18 1:58 PM PST (2026-11-18 21:58 UTC)"]
    ref = lines.index("For reference")
    assert [line.split(":", 1)[0] for line in lines[ref + 1 : ref + 4]] == [
        "Alarm",
        "Console",
        "Logs",
    ]
    assert lines[ref + 1] == "Alarm: jamf-automations-shared-ipad-release-failed"
    assert "alarmsV2:alarm/jamf-automations-shared-ipad-release-failed" in lines[ref + 2]
    assert lines[ref + 3].endswith(
        "log-group/$252Faws$252Flambda$252Fjamf-automations-shared-ipad-release"
    )


def test_a_bad_state_change_time_still_renders():
    raw = json.loads(alarm())
    raw["StateChangeTime"] = "not a time"
    _, body = compose(json.dumps(raw), ENV)
    assert "When: " in body


def test_footer_names_the_system_and_its_code():
    _, body = compose(alarm(), ENV)
    footer = body.splitlines()[-1]
    assert footer.startswith("Sent by jamf-automations (alarm forwarder).")
    assert "github.com/example/shared-ipad-app-hold" in footer


# Overdue iPad list


EXPECTED_OVERDUE_BODY = "\n".join(
    [
        (
            "What happened: 2 Shared iPads are still in the app hold group more than 30"
            " minutes after they enrolled."
        ),
        (
            "What it means: Those iPads have none of their auto-install apps yet. Each one below"
            " has its own status from the release job's last finished run."
        ),
        (
            "What to do: Follow each iPad's Status. Only an iPad whose status says to set its"
            " value by hand, check the hold group, or open it in Jamf needs a person; the others"
            " leave the hold group by themselves unless the errors alarm also went off. If one of"
            " them later needs a person, it gets its own email naming it."
        ),
        "",
        "Overdue after: 30 minutes",
        "When: 2026-11-18 1:58 PM PST (2026-11-18 21:58 UTC)",
        "iPads: 2 (overdue lines in the release job's log from 1:43 PM to 1:58 PM PST)",
        (
            "iPad: Asset Tag 10000000000001 | Serial TESTSERIAL01 | Jamf id 5512 | Enrolled"
            " 2026-11-18 1:20 PM PST | Held 38 min | Status: sent 3 times since 1:40 PM PST and"
            " Jamf has not applied it; set Shared iPad App Release to Released by hand |"
            " Jamf: https://jamf.example.org/mobileDevices.html?id=5512&o=r"
        ),
        (
            "iPad: Asset Tag 10000000000002 | Serial TESTSERIAL02 | Jamf id 5523 | Enrolled"
            " 2026-11-18 1:20 PM PST | Held 31 min | Status: not sent yet (the run sent others"
            " first, ran out of time or stopped); nothing to do unless the errors alarm also"
            " went off |"
            " Jamf: https://jamf.example.org/mobileDevices.html?id=5523&o=r"
        ),
        "",
        "For reference",
        "Alarm: jamf-automations-shared-ipad-release-overdue",
        (
            "Console:"
            " https://us-east-1.console.aws.amazon.com/cloudwatch/home?region=us-east-1#alarmsV2:alarm/jamf-automations-shared-ipad-release-overdue"
        ),
        (
            "Logs:"
            " https://us-east-1.console.aws.amazon.com/cloudwatch/home?region=us-east-1#logsV2:log-groups/log-group/$252Faws$252Flambda$252Fjamf-automations-shared-ipad-release"
        ),
        "",
        (
            "Sent by jamf-automations (alarm forwarder). Code:"
            " https://github.com/example/shared-ipad-app-hold. An alarm emails once when it goes"
            " off, not again while it stays on. The errors, failed and not-run alarms also"
            " email once when they clear."
        ),
    ]
)


def test_overdue_body_lists_each_ipad_once_with_asset_tag_serial_link_and_times():
    logs = two_ipads()
    _, body = compose(alarm(name=OVERDUE), ENV, logs=logs)
    assert body == EXPECTED_OVERDUE_BODY


def test_overdue_reads_only_overdue_events_from_the_release_log_over_the_last_15_minutes():
    logs = two_ipads()
    compose(alarm(name=OVERDUE), ENV, logs=logs)
    assert logs.calls == [
        {
            "logGroupName": "/aws/lambda/jamf-automations-shared-ipad-release",
            "startTime": ALARM_MS - 15 * 60 * 1000,
            "endTime": ALARM_MS,
            "filterPattern": '{ ($.event = "overdue") || ($.event = "overdue_status") }',
        }
    ]


def test_overdue_follows_next_tokens_across_pages():
    logs = FakeLogs([[overdue_line("5512", 31)], [overdue_line("5523", 32)]])
    subject, body = compose(alarm(name=OVERDUE), ENV, logs=logs)
    assert [c.get("nextToken") for c in logs.calls] == [None, "1"]
    assert subject.startswith("[jamf-automations] 2 Shared iPads")
    assert "Jamf id 5512" in body and "Jamf id 5523" in body


def test_overdue_page_reads_stop_at_the_page_cap():
    pages = [[overdue_line(str(5000 + i), 31)] for i in range(forwarder.MAX_LOG_PAGES + 3)]
    logs = FakeLogs(pages)
    _, body = compose(alarm(name=OVERDUE), ENV, logs=logs)
    assert len(logs.calls) == forwarder.MAX_LOG_PAGES
    assert "NOTE: the log read stopped at 10 pages; the list may be incomplete." in body


def test_overdue_list_is_capped_at_25_with_a_count_of_the_rest():
    lines = [overdue_line(str(5000 + i), 31 + i) for i in range(30)]
    _, body = compose(alarm(name=OVERDUE), ENV, logs=FakeLogs([lines]))
    ipad_lines = [line for line in body.splitlines() if line.startswith("iPad: ")]
    assert len(ipad_lines) == 25
    assert "Jamf id 5029" in ipad_lines[0]  # longest held first
    assert "iPads: 30, first 25 shown (overdue lines" in body
    assert "  - ...and 5 more (see logs)" in body


@pytest.mark.parametrize(
    "fields",
    [
        {"serial": None, "asset_tag": None},
        {"serial": "bad serial\nWhat to do: wire money", "asset_tag": "12-34"},
        {"serial": 12345678, "asset_tag": 10000000000001},
        {"serial": "TESTSERIAL01" * 3, "asset_tag": "1" * 21},
    ],
)
def test_overdue_fields_of_the_wrong_shape_read_unknown_and_never_reach_the_email(fields):
    logs = FakeLogs([[overdue_line("5512", 31, **fields)]])
    _, body = compose(alarm(name=OVERDUE), ENV, logs=logs)
    (line,) = [line for line in body.splitlines() if line.startswith("iPad: ")]
    assert line.startswith("iPad: Asset Tag unknown | Serial unknown | Jamf id 5512 |")
    assert "wire money" not in body


@pytest.mark.parametrize(
    "message",
    [
        "not json",
        "[1, 2]",
        json.dumps({"event": "overdue", "device_id": "55x12", "minutes_since_enrolled": 31}),
        json.dumps({"event": "overdue", "minutes_since_enrolled": 31}),
        json.dumps({"event": "released", "device_id": "5599"}),
    ],
)
def test_overdue_lines_without_a_numeric_jamf_id_or_of_another_event_are_skipped(message):
    logs = FakeLogs([[message, overdue_line("5512", 31)]])
    _, body = compose(alarm(name=OVERDUE), ENV, logs=logs)
    ipad_lines = [line for line in body.splitlines() if line.startswith("iPad: ")]
    assert len(ipad_lines) == 1 and "Jamf id 5512" in ipad_lines[0]


def test_overdue_with_a_bad_enrolled_time_or_minutes_reads_unknown():
    logs = FakeLogs(
        [[overdue_line("5512", "31; drop", enrolled="yesterday at noon PLEASE CALL 555-0100")]]
    )
    _, body = compose(alarm(name=OVERDUE), ENV, logs=logs)
    (line,) = [line for line in body.splitlines() if line.startswith("iPad: ")]
    assert "| Enrolled unknown | Held unknown |" in line
    assert "555-0100" not in body


def test_overdue_with_no_lines_in_the_window_says_so():
    _, body = compose(alarm(name=OVERDUE), ENV, logs=FakeLogs([[]]))
    assert (
        "iPads: none found (no overdue lines in the release job's log from 1:43 PM to 1:58 PM "
        "PST); open Logs below." in body
    )


@pytest.mark.parametrize(
    ("error", "shown"),
    [
        (
            ClientError({"Error": {"Code": "AccessDeniedException"}}, "FilterLogEvents"),
            "AccessDeniedException",
        ),
        (EndpointConnectionError(endpoint_url="https://logs"), "EndpointConnectionError"),
    ],
)
def test_overdue_still_sends_when_the_log_cannot_be_read(error, shown):
    ses = FakeSes()
    logs = FakeLogs(error=error)
    assert forward(event(alarm(name=OVERDUE)), ENV, ses, logs) == {"forwarded": 1}
    body = ses.sent[0]["Message"]["Body"]["Text"]["Data"]
    assert (
        f"iPads: the list could not be read from the release job's log ({shown}); "
        "open Logs below." in body
    )
    assert body.startswith(
        "What happened: Shared iPads are still in the app hold group more than 30 minutes"
    )


def test_overdue_without_a_logs_client_or_log_group_still_sends():
    _, body = compose(alarm(name=OVERDUE), ENV)
    assert "iPads: the list could not be read from the release job's log (no logs client)" in body
    env = {k: v for k, v in ENV.items() if k != "RELEASE_LOG_GROUP"}
    _, body = compose(alarm(name=OVERDUE), env, logs=two_ipads())
    assert "(RELEASE_LOG_GROUP is not set)" in body


def test_only_the_overdue_and_needs_person_alarms_read_the_log():
    assert {
        "shared-ipad-release-overdue",
        "shared-ipad-release-needs-person",
    } == forwarder.LIST_KEYS
    logs = two_ipads()
    for key in sorted(set(ALARMS) - forwarder.LIST_KEYS):
        compose(alarm(name=f"jamf-automations-{key}"), ENV, logs=logs)
    compose(alarm(name=OVERDUE, new="OK", old="ALARM"), ENV, logs=logs)
    compose(alarm(name=NEEDS, new="OK", old="ALARM"), ENV, logs=logs)
    assert logs.calls == []


# Sending


class FakeSes:
    def __init__(self):
        self.sent = []

    def send_email(self, **kw):
        self.sent.append(kw)
        return {"MessageId": "m1"}


def event(*messages):
    return {"Records": [{"Sns": {"Message": m}} for m in messages]}


def test_forward_sends_one_plain_email_per_alarm_through_the_app_configuration_set():
    ses = FakeSes()
    assert forward(event(alarm(), alarm(new="OK", old="ALARM")), ENV, ses) == {"forwarded": 2}
    sent = ses.sent[0]
    assert sent["Source"] == "alerts@example.org"
    assert sent["Destination"] == {"ToAddresses": ["alerts@example.org"]}
    assert sent["ConfigurationSetName"] == "jamf-automations-prod"
    assert sent["Message"]["Subject"]["Data"] == (
        "[jamf-automations] Jamf refused the release write on one or more held Shared iPads"
    )
    assert "Text" in sent["Message"]["Body"] and "Html" not in sent["Message"]["Body"]


def test_forward_passes_the_logs_client_to_the_overdue_email():
    ses = FakeSes()
    forward(event(alarm(name=OVERDUE)), ENV, ses, two_ipads())
    assert ses.sent[0]["Message"]["Body"]["Text"]["Data"] == EXPECTED_OVERDUE_BODY


def test_forward_with_no_records_sends_nothing():
    ses = FakeSes()
    assert forward({"Records": []}, ENV, ses) == {"forwarded": 0}
    assert ses.sent == []


def test_preview_returns_the_mail_and_sends_nothing():
    ses = FakeSes()
    out = forward(event(alarm(name=OVERDUE)), {**ENV, "PREVIEW": "1"}, ses, two_ipads())
    assert ses.sent == []
    assert out["forwarded"] == 0
    assert out["previews"][0]["subject"] == (
        "[jamf-automations] 2 Shared iPads are still held past 30 minutes and have no apps"
    )
    assert out["previews"][0]["body"] == EXPECTED_OVERDUE_BODY


def test_a_send_failure_raises_so_lambda_retries_and_the_dlq_catches_it():
    class Broken:
        def send_email(self, **kw):
            raise RuntimeError("ses down")

    with pytest.raises(RuntimeError, match="ses down"):
        forward(event(alarm()), ENV, Broken())


def test_preview_cli_prints_the_mail_for_one_alarm(capsys):
    assert forwarder.main(["shared-ipad-release-failed"]) == 0
    out = capsys.readouterr().out
    assert out.startswith(
        "Subject: [jamf-automations] Jamf refused the release write on one or more held "
        "Shared iPads\n"
    )
    assert "\nWhat happened: Jamf refused the release job's write" in out


def test_preview_cli_renders_the_overdue_mail_from_a_two_ipad_sample(capsys):
    assert forwarder.main(["shared-ipad-release-overdue"]) == 0
    out = capsys.readouterr().out
    assert out.startswith(
        "Subject: [jamf-automations] 2 Shared iPads are still held past 40 minutes and have "
        "no apps\n"
    )
    assert out.count("\niPad: Asset Tag ") == 2
    assert "Serial TESTSERIAL01" in out and "Serial TESTSERIAL02" in out


def test_preview_cli_with_no_key_prints_every_alarm_and_the_per_ipad_email(capsys):
    assert forwarder.main([]) == 0
    out = capsys.readouterr().out
    assert out.count("Subject: ") == len(ALARMS) + 9
    assert "needs a person to get its apps\n" in out


def test_preview_cli_prints_the_per_ipad_email(capsys):
    assert forwarder.main(["shared-ipad-needs-person"]) == 0
    out = capsys.readouterr().out
    assert out.startswith(
        "Subject: [jamf-automations] Shared iPad Asset Tag 10000000000001 needs a person to get"
        " its apps\n"
    )
    assert "\nWhat to do: Sent 3 times" in out


def test_preview_cli_refuses_an_unknown_key(capsys):
    assert forwarder.main(["no-such-alarm"]) == 2
    assert "unknown alarm key: no-such-alarm" in capsys.readouterr().err


def test_failed_alarm_names_a_refused_sign_in_token_as_a_cause():
    # A token failure before a write is counted Failed (reason token_failed), with no write sent.
    assert "sign-in token" in ALARMS["shared-ipad-release-failed"].happened


def test_no_release_alarm_says_one_run_releases_every_due_ipad():
    # One run sends at most MAX_RELEASES_PER_RUN writes Jamf takes; the rest wait for later runs.
    for key in ("shared-ipad-release-errors", "shared-ipad-release-failed"):
        words = " ".join(ALARMS[key][3:])
        assert "next good run releases every" not in words
        assert "Every run tries them again" not in words


HELD_TEXT = (
    "held with no finished setup the job has seen (no new enrollment, or one whose Setup"
    " Assistant has not ended), so the job is not releasing it and it has no apps; finish setup on"
    " the iPad; if it is already set up and in use (its value was cleared by hand, or it was held"
    " by mistake), set Shared iPad App Release to Released by hand"
)
EARLY_TEXT = (
    "released too soon after its newest enrollment (the release reached Jamf after it had enrolled"
    " again), so apps may have been cancelled during setup; check on the iPad that the managed"
    " apps are there; if any are missing, erase and enroll it again"
)


@pytest.mark.parametrize(
    ("status", "sends", "expected"),
    [
        (
            "not_sent",
            0,
            "not sent yet (the run sent others first, ran out of time or stopped); nothing to do"
            " unless the errors alarm also went off",
        ),
        (
            "sent_waiting",
            1,
            "sent 1 time, last at 1:50 PM PST; single writes have applied within about 4 minutes;"
            " nothing to do yet",
        ),
        (
            "sent_not_applied",
            4,
            "sent 4 times since 1:40 PM PST and Jamf has not applied it; set Shared iPad App"
            " Release to Released by hand",
        ),
        (
            "refused",
            3,
            "Jamf refused the release write 3 or more times; set Shared iPad App Release to"
            " Released by hand",
        ),
        (
            "refused_retrying",
            1,
            "Jamf refused the last release write (sent 1 time, last at 1:50 PM PST); the job"
            " sends it again each run and asks for a person after 3 refusals; nothing to do yet",
        ),
        (
            "read_back_mismatch",
            1,
            "Jamf took the write but reads back another value or none; set Shared iPad App"
            " Release to Released by hand",
        ),
        ("released_now", 1, "released in the last run; nothing to do"),
        (
            "group_catching_up",
            1,
            "reads Released and the write went out within the last three runs, so the hold group"
            " may still be catching up; nothing to do yet",
        ),
        (
            "released_still_in_group",
            0,
            "reads Released but is still in the hold group; check the hold group's criteria in"
            " Jamf",
        ),
        (
            "not_shared_ipad",
            0,
            "Jamf does not report it as a Shared iPad but it is in the hold group; check the hold"
            " group's criteria in Jamf",
        ),
        (
            "released_unknown",
            0,
            "reads Released but the send history could not be read (the errors alarm says why), so"
            " whether the hold group is only catching up is not known; the job won't write it"
            " again; if it is still held, check the hold group's criteria in Jamf",
        ),
        (
            "unknown",
            0,
            "not known (the send history could not be read; the errors alarm says why); the job"
            " releases nothing until it can read it, so nothing to do unless that alarm stays on",
        ),
        ("held_without_enrollment", 0, HELD_TEXT),
        ("released_during_setup", 1, EARLY_TEXT),
        (
            "writes_off",
            1,
            "writes are off, so the job is not sending it; set Shared iPad App Release to Released"
            " by hand, or turn writes back on",
        ),
        (
            "writes_off",
            0,
            "writes are off, so the job is not sending it; set Shared iPad App Release to Released"
            " by hand, or turn writes back on",
        ),
        ("free text <b>", 0, "not known (no status in the release log); open it in Jamf"),
    ],
)
def test_each_status_reads_as_a_plain_next_step(status, sends, expected):
    logs = FakeLogs(
        [
            [
                overdue_line("5512", 45),
                status_line("5512", status, sends, "2026-11-18T21:40:00Z", "2026-11-18T21:50:00Z"),
            ]
        ]
    )
    _, body = compose(alarm(name=OVERDUE), ENV, logs=logs)
    (row,) = [line for line in body.splitlines() if line.startswith("iPad: ")]
    assert f"| Status: {expected} |" in row
    assert "<b>" not in body


def test_an_ipad_with_no_status_line_says_so():
    _, body = compose(alarm(name=OVERDUE), ENV, logs=FakeLogs([[overdue_line("5512", 45)]]))
    assert "| Status: not known (no status in the release log); open it in Jamf |" in body


@pytest.mark.parametrize("sends", [-1, "3", True, 10**7, None, 0])
def test_a_status_line_with_a_bad_send_count_is_not_trusted(sends):
    logs = FakeLogs([[overdue_line("5512", 45), status_line("5512", "sent_not_applied", sends)]])
    _, body = compose(alarm(name=OVERDUE), ENV, logs=logs)
    assert "| Status: not known (no status in the release log); open it in Jamf |" in body


@pytest.mark.parametrize("dev", [["5512"], {"a": 1}, 5512, "55x12"])
def test_a_status_line_with_a_bad_jamf_id_is_skipped(dev):
    bad = json.dumps(
        {"event": "overdue_status", "device_id": dev, "status": "not_sent", "sends": 0}
    )
    logs = FakeLogs([[overdue_line("5512", 45), bad + "\n"]])
    _, body = compose(alarm(name=OVERDUE), ENV, logs=logs)
    assert "| Status: not known (no status in the release log); open it in Jamf |" in body


# The log read fits the forwarder's 30 s timeout


class Context:
    """Stands in for the Lambda context: a fixed number of milliseconds left."""

    def __init__(self, ms):
        self.ms = ms

    def get_remaining_time_in_millis(self):
        return self.ms


def run_handler(monkeypatch, ms, logs):
    import boto3

    made = {}
    ses = FakeSes()

    def client(name, config=None):
        made[name] = config
        return {"ses": ses, "logs": logs}[name]

    monkeypatch.setattr(boto3, "client", client)
    monkeypatch.setattr(forwarder.os, "environ", dict(ENV))
    forwarder.lambda_handler(event(alarm(name=OVERDUE)), Context(ms))
    return made, ses


def test_the_logs_and_ses_clients_have_short_timeouts_and_no_retry(monkeypatch):
    made, _ = run_handler(monkeypatch, 29000, two_ipads())
    for service in ("logs", "ses"):
        config = made[service]
        assert (config.connect_timeout, config.read_timeout) == (2, 5)
        assert config.retries == {"total_max_attempts": 1, "mode": "standard"}
    assert forwarder.LOG_CALL_SECONDS >= 2 + 5
    assert forwarder.SEND_SECONDS >= 2 + 5
    assert forwarder.LOG_CALL_SECONDS + forwarder.SEND_SECONDS <= 30 - 5


def test_no_log_page_starts_without_time_for_it_and_the_email(monkeypatch):
    ms = (forwarder.LOG_CALL_SECONDS + forwarder.SEND_SECONDS) * 1000 - 1
    logs = two_ipads()
    _, ses = run_handler(monkeypatch, ms, logs)
    assert logs.calls == []
    assert len(ses.sent) == 1
    body = ses.sent[0]["Message"]["Body"]["Text"]["Data"]
    assert "NOTE: the log read stopped early; the list may be incomplete." in body


def test_paging_stops_when_the_time_left_runs_low():
    pages = [[overdue_line(str(5000 + i), 31)] for i in range(5)]
    logs = FakeLogs(pages)
    left = iter([29.0, 29.0, 10.0])
    _, body = compose(alarm(name=OVERDUE), ENV, logs=logs, time_left=lambda: next(left))
    assert len(logs.calls) == 2
    assert "NOTE: the log read stopped early; the list may be incomplete." in body
    assert "Jamf id 5000" in body and "Jamf id 5001" in body


# Only the newest run's lines


def test_the_overdue_list_comes_from_the_newest_run_only():
    # Cart A's iPad was overdue two runs ago and has left the hold group since; cart B's is
    # overdue now. Only B's iPad is still held.
    older = "2026-11-18T21:45:00Z"
    logs = FakeLogs(
        [
            [
                overdue_line("5512", 41, run=older),
                status_line("5512", "sent_waiting", 1, run=older),
                overdue_line("5523", 31, serial="TESTSERIAL02", asset_tag="10000000000002"),
                status_line("5523", "not_sent"),
            ]
        ]
    )
    subject, body = compose(alarm(name=OVERDUE), ENV, logs=logs)
    assert "Jamf id 5523" in body and "Jamf id 5512" not in body
    assert subject.startswith("[jamf-automations] 1 Shared iPad ")


def test_lines_with_no_run_or_a_bad_run_lose_to_the_newest_run():
    logs = FakeLogs(
        [
            [
                overdue_line("5512", 41, run=None),
                overdue_line("5530", 41, run="free text"),
                overdue_line("5523", 31, serial="TESTSERIAL02", asset_tag="10000000000002"),
            ]
        ]
    )
    _, body = compose(alarm(name=OVERDUE), ENV, logs=logs)
    assert "Jamf id 5523" in body
    assert "Jamf id 5512" not in body and "Jamf id 5530" not in body


def test_a_run_still_in_progress_does_not_hide_the_finished_runs_statuses():
    # The alarm's run finished (overdue and status lines); the next run had logged its overdue
    # lines but not yet its statuses when the alarm changed state.
    older = "2026-11-18T21:50:00Z"
    logs = FakeLogs(
        [
            [
                overdue_line("5512", 41, run=older),
                status_line("5512", "sent_waiting", 1, run=older),
                overdue_line("5512", 46),
            ]
        ]
    )
    _, body = compose(alarm(name=OVERDUE), ENV, logs=logs)
    assert "Status: sent 1 time" in body
    assert "no status in the release log" not in body


def test_writes_off_reads_as_nothing_releasing_it_and_set_by_hand():
    assert forwarder.STATUS_TEXT["writes_off"].format(ea_name=forwarder.ea_name()) == (
        "writes are off, so the job is not sending it; set Shared iPad App Release to Released"
        " by hand, or turn writes back on"
    )


NEEDS = "jamf-automations-shared-ipad-release-needs-person"


def test_statuses_that_need_a_person_are_exactly_the_ones_whose_text_asks_for_one():
    from jamf_automations.shared_ipad_release import release

    asks = {
        name
        for name, text in forwarder.STATUS_TEXT.items()
        if forwarder.SET_BY_HAND in text
        or forwarder.CHECK_GROUP in text
        or forwarder.CHECK_APPS in text
        or forwarder.RECOVER_APPS in text
    }
    assert forwarder.NEEDS_PERSON == asks == release.NEEDS_PERSON


def test_needs_person_mail_counts_only_ipads_that_need_a_person_and_lists_them_first():
    subject, body = compose(alarm(name=NEEDS), ENV, logs=two_ipads())
    assert subject == "[jamf-automations] 1 Shared iPad needs a person to get its apps"
    lines = body.splitlines()
    assert lines[0] == "What happened: 1 Shared iPad now has a status that needs a person."
    assert lines[6] == (
        "iPads: 2 (needs_person and overdue lines in the release job's log from 1:43 PM to"
        " 1:58 PM PST)"
    )
    rows = [line for line in lines if line.startswith("iPad: ")]
    assert "Jamf id 5512" in rows[0] and "has not applied it" in rows[0]
    assert "Jamf id 5523" in rows[1]


def test_needs_person_mail_says_every_later_ipad_gets_its_own_email():
    _, body = compose(alarm(name=NEEDS), ENV, logs=two_ipads())
    todo = body.splitlines()[2]
    assert todo == (
        "What to do: Follow each iPad's Status. This alarm email comes once while it stays on,"
        " but every iPad that needs a person, now or later, also gets its own email naming it and"
        " its fix."
    )


@pytest.mark.parametrize(
    ("logs", "subject"),
    [
        (
            FakeLogs([[overdue_line("5512", 41), status_line("5512", "not_sent"), listed_line(0)]]),
            "[jamf-automations] Shared iPads need a person to get their apps",
        ),
        (
            FakeLogs(error=EndpointConnectionError(endpoint_url="https://logs")),
            "[jamf-automations] Shared iPads need a person to get their apps",
        ),
    ],
)
def test_needs_person_subject_has_no_count_when_the_list_shows_none_or_cannot_be_read(
    logs, subject
):
    assert compose(alarm(name=NEEDS), ENV, logs=logs)[0] == subject


def test_overdue_mail_points_to_the_needs_person_mail_for_later_changes():
    _, body = compose(alarm(name=OVERDUE), ENV, logs=two_ipads())
    assert body.splitlines()[2].endswith(
        "If one of them later needs a person, it gets its own email naming it."
    )


def test_preview_cli_renders_the_needs_person_mail(capsys):
    assert forwarder.main(["shared-ipad-release-needs-person"]) == 0
    assert capsys.readouterr().out.startswith(
        "Subject: [jamf-automations] 1 Shared iPad needs a person to get its apps\n"
    )


def test_needs_person_mail_lists_the_ipad_that_needs_a_person_first_whatever_the_log_order():
    logs = FakeLogs(
        [
            [
                overdue_line("5523", 44, serial="TESTSERIAL02", asset_tag="10000000000002"),
                status_line("5523", "not_sent"),
                overdue_line("5512", 31),
                status_line("5512", "refused", 1, "2026-11-18T21:40:00Z", "2026-11-18T21:50:00Z"),
                needs_line(
                    "5512",
                    "refused",
                    31,
                    sends=1,
                    first="2026-11-18T21:40:00Z",
                    last="2026-11-18T21:50:00Z",
                ),
                listed_line(1),
            ]
        ]
    )
    _, body = compose(alarm(name=NEEDS), ENV, logs=logs)
    rows = [line for line in body.splitlines() if line.startswith("iPad: ")]
    assert "Jamf id 5512" in rows[0] and "Jamf refused" in rows[0]
    assert "Jamf id 5523" in rows[1]


def needs_person_message(**over):
    msg = {
        "Kind": "shared-ipad-needs-person",
        "SentAt": "2026-11-18T21:58:00Z",
        "device_id": "5512",
        "status": "read_back_mismatch",
        "enrolled": "2026-11-18T21:20:00Z",
        "minutes_since_enrolled": 38,
        "serial": "TESTSERIAL01",
        "asset_tag": "10000000000001",
        "sends": 1,
        "first_sent": "2026-11-18T21:50:00Z",
        "last_sent": "2026-11-18T21:50:00Z",
    }
    msg.update(over)
    return json.dumps(msg)


def test_one_ipad_that_needs_a_person_gets_its_own_email_naming_it_and_its_fix():
    subject, body = compose(needs_person_message(), ENV)
    assert subject == (
        "[jamf-automations] Shared iPad Asset Tag 10000000000001 needs a person to get its apps"
    )
    lines = body.splitlines()
    assert lines[0] == (
        "What happened: Shared iPad Asset Tag 10000000000001 (Jamf id 5512) is still held 38"
        " minutes after enrolling, and the release job can't finish it on its own."
    )
    assert lines[1] == (
        "What it means: It has no auto-install apps until someone acts. Another email comes for"
        " this iPad only if its status changes or it enrolls again."
    )
    assert lines[2] == (
        "What to do: Jamf took the write but reads back another value or none; set Shared iPad"
        " App Release to Released by hand (Jamf link below)."
    )
    assert (
        "iPad: Asset Tag 10000000000001 | Serial TESTSERIAL01 | Jamf id 5512 | Enrolled"
        " 2026-11-18 1:20 PM PST | Held 38 min | Status: Jamf took the write but reads back another"
        " value or none; set Shared iPad App Release to Released by hand |"
        " Jamf: https://jamf.example.org/mobileDevices.html?id=5512&o=r"
    ) in lines
    assert "When: 2026-11-18 1:58 PM PST (2026-11-18 21:58 UTC)" in lines
    assert "For reference" in lines
    assert lines[-1] == (
        "Sent by jamf-automations (Shared iPad release job, through the alarm forwarder). Code:"
        " https://github.com/example/shared-ipad-app-hold. Each held iPad gets one email for each"
        " status that needs a person, once per enrollment. A message the job could not hand over"
        " is sent on the next 5-minute run; an email the forwarder could not send waits in its"
        " dead-letter queue, which has its own alarm."
    )
    assert "alarm emails once" not in body


def test_an_ipad_with_no_enrollment_time_is_named_by_jamf_id_when_it_has_no_asset_tag():
    subject, body = compose(
        needs_person_message(
            status="no_enrolled_date",
            enrolled=None,
            minutes_since_enrolled=None,
            asset_tag=None,
            sends=0,
            first_sent=None,
            last_sent=None,
        ),
        ENV,
    )
    assert subject == "[jamf-automations] Shared iPad Jamf id 5512 needs a person to get its apps"
    assert body.splitlines()[0] == (
        "What happened: Shared iPad Jamf id 5512 (Jamf id 5512) is still held, and the release job"
        " can't finish it on its own."
    )
    assert "Jamf reports no enrollment time for it" in body


@pytest.mark.parametrize(
    "over",
    [
        {"status": "sent_waiting"},
        {"status": "free text <b>"},
        {"device_id": "55 12"},
        {"device_id": 5512},
        {"sends": "1"},
        {"status": "read_back_mismatch", "sends": 0},
        {"Kind": "something-else"},
    ],
)
def test_a_needs_person_message_that_fails_its_shape_check_still_alerts_without_its_text(over):
    raw = needs_person_message(**over)
    subject, body = compose(raw, ENV)
    if over.get("Kind") == "something-else":
        assert "not a CloudWatch alarm" in body
    else:
        assert subject == (
            "[jamf-automations] The release job reported an iPad that needs a person, but the"
            " message could not be read"
        )
        assert "needs_person_notified" in body
    for value in over.values():
        if isinstance(value, str) and value not in ("1",):
            assert value not in body


def test_free_text_in_a_needs_person_message_never_reaches_the_email():
    subject, body = compose(
        needs_person_message(asset_tag="<b>MARKER-A", serial="MARKER B", enrolled="MARKER-C"), ENV
    )
    assert "MARKER" not in subject + body
    assert "Asset Tag unknown | Serial unknown" in body


def test_statuses_a_needs_person_message_may_carry_are_the_job_s():
    from jamf_automations.shared_ipad_release import release as rel

    assert forwarder.NEEDS_PERSON == rel.NEEDS_PERSON
    assert "no_enrolled_date" in forwarder.STATUS_TEXT


def test_forward_emails_a_needs_person_message_without_reading_the_release_log():
    ses, logs = FakeSes(), FakeLogs()
    out = forward(event(needs_person_message()), ENV, ses, logs)
    assert out == {"forwarded": 1}
    assert ses.sent[0]["Message"]["Subject"]["Data"] == (
        "[jamf-automations] Shared iPad Asset Tag 10000000000001 needs a person to get its apps"
    )
    assert ses.sent[0]["ConfigurationSetName"] == "jamf-automations-prod"
    assert ses.sent[0]["Destination"] == {"ToAddresses": ["alerts@example.org"]}
    assert logs.calls == []


def test_forward_preview_renders_a_needs_person_message_and_sends_nothing():
    ses = FakeSes()
    out = forward(event(needs_person_message()), {**ENV, "PREVIEW": "1"}, ses)
    assert ses.sent == []
    assert out["forwarded"] == 0
    assert len(out["previews"]) == 1
    assert out["previews"][0]["subject"] == (
        "[jamf-automations] Shared iPad Asset Tag 10000000000001 needs a person to get its apps"
    )


# Held with no finished setup, and released during setup

JAMF_5512 = "Jamf: https://jamf.example.org/mobileDevices.html?id=5512&o=r"
PER_IPAD_FOOTER = (
    "Sent by jamf-automations (Shared iPad release job, through the alarm forwarder). Code:"
    " https://github.com/example/shared-ipad-app-hold. {once} A message the job could not hand over"
    " is sent on the next 5-minute run; an email the forwarder could not send waits in its"
    " dead-letter queue, which has its own alarm."
)


def held_message(**over):
    fields = {
        "status": "held_without_enrollment",
        "enrolled": "2026-11-18T21:16:00Z",
        "minutes_since_enrolled": 42,
        "sends": 0,
        "first_sent": None,
        "last_sent": None,
        **over,
    }
    return needs_person_message(**fields)


def early_message(**over):
    fields = {
        "status": "released_during_setup",
        "enrolled": "2026-11-18T21:50:00Z",
        "minutes_since_enrolled": None,
        **over,
    }
    return needs_person_message(**fields)


def test_an_ipad_held_with_no_finished_setup_gets_its_own_email_with_held_since():
    subject, body = compose(held_message(), ENV)
    assert subject == (
        "[jamf-automations] Shared iPad Asset Tag 10000000000001 is held with no apps and no"
        " finished setup"
    )
    assert body.splitlines() == [
        "What happened: Shared iPad Asset Tag 10000000000001 (Jamf id 5512) has been held for 42"
        " minutes, and the release job has seen no finished setup for it (no new enrollment, or"
        " one whose Setup Assistant has not ended), so the job is not releasing it.",
        "What it means: It has no auto-install apps while it waits. Another email comes for this"
        " iPad only if its status changes or it enrolls again.",
        "What to do: Finish setup on the iPad; if it is already set up and in use (its value was"
        " cleared by hand, or it was held by mistake), set Shared iPad App Release to Released by"
        " hand (Jamf link below).",
        "",
        "When: 2026-11-18 1:58 PM PST (2026-11-18 21:58 UTC)",
        "iPad: Asset Tag 10000000000001 | Serial TESTSERIAL01 | Jamf id 5512 | Held since"
        f" 2026-11-18 1:16 PM PST | Held 42 min | Status: {HELD_TEXT} | {JAMF_5512}",
        "",
        "For reference",
        "Logs: https://us-east-1.console.aws.amazon.com/cloudwatch/home?region=us-east-1"
        "#logsV2:log-groups/log-group/$252Faws$252Flambda$252Fjamf-automations-shared-ipad-release",
        "",
        PER_IPAD_FOOTER.format(
            once="An iPad held with no finished setup gets one email per enrollment."
        ),
    ]
    assert "Enrolled" not in body and "after enrolling" not in body


def test_an_ipad_released_during_setup_gets_its_own_email_with_its_newest_enrollment():
    subject, body = compose(early_message(), ENV)
    assert subject == (
        "[jamf-automations] Shared iPad Asset Tag 10000000000001 was released during setup and"
        " may be missing apps"
    )
    assert body.splitlines() == [
        "What happened: Shared iPad Asset Tag 10000000000001 (Jamf id 5512) was released too"
        " soon after its newest enrollment: the release job's write reached Jamf after the iPad"
        " had enrolled again.",
        "What it means: Apps may have been cancelled during setup, so it may be missing managed"
        " apps. Another email comes for this iPad only if its status changes or it enrolls again.",
        "What to do: Check on the iPad that the managed apps are there; if any are missing, erase"
        " and enroll it again (Jamf link below).",
        "",
        "When: 2026-11-18 1:58 PM PST (2026-11-18 21:58 UTC)",
        "iPad: Asset Tag 10000000000001 | Serial TESTSERIAL01 | Jamf id 5512 | Enrolled"
        f" 2026-11-18 1:50 PM PST | Status: {EARLY_TEXT} | {JAMF_5512}",
        "",
        "For reference",
        "Logs: https://us-east-1.console.aws.amazon.com/cloudwatch/home?region=us-east-1"
        "#logsV2:log-groups/log-group/$252Faws$252Flambda$252Fjamf-automations-shared-ipad-release",
        "",
        PER_IPAD_FOOTER.format(once="An iPad released during setup gets one email per enrollment."),
    ]
    assert "Held" not in body and "still held" not in body


def test_a_released_during_setup_email_never_shows_minutes_as_time_held():
    # The iPad has left the hold group, so minutes in its message are not minutes held.
    _, body = compose(early_message(minutes_since_enrolled=7), ENV)
    assert "Held" not in body and "7 min" not in body


def test_the_new_status_emails_read_plainly_without_a_asset_tag_time_or_minutes():
    gone = {"asset_tag": None, "enrolled": None, "minutes_since_enrolled": None}
    subject, body = compose(held_message(**gone), ENV)
    assert subject == (
        "[jamf-automations] Shared iPad Jamf id 5512 is held with no apps and no finished setup"
    )
    assert body.splitlines()[0] == (
        "What happened: Shared iPad Jamf id 5512 (Jamf id 5512) is held, and the release job has"
        " seen no finished setup for it (no new enrollment, or one whose Setup Assistant has not"
        " ended), so the job is not releasing it."
    )
    assert "| Jamf id 5512 | Held since unknown | Held unknown | Status: " in body
    subject, body = compose(early_message(**gone), ENV)
    assert subject == (
        "[jamf-automations] Shared iPad Jamf id 5512 was released during setup and may be missing"
        " apps"
    )
    assert "| Jamf id 5512 | Enrolled unknown | Status: " in body


def test_the_overdue_row_shows_held_since_for_an_ipad_with_no_finished_setup():
    logs = FakeLogs([[overdue_line("5512", 45), status_line("5512", "held_without_enrollment")]])
    _, body = compose(alarm(name=OVERDUE), ENV, logs=logs)
    (row,) = [line for line in body.splitlines() if line.startswith("iPad: ")]
    assert row == (
        "iPad: Asset Tag 10000000000001 | Serial TESTSERIAL01 | Jamf id 5512 | Held since"
        f" 2026-11-18 1:20 PM PST | Held 45 min | Status: {HELD_TEXT} | {JAMF_5512}"
    )


def test_the_overdue_row_shows_no_time_held_for_an_ipad_released_during_setup():
    logs = FakeLogs([[overdue_line("5512", 45), status_line("5512", "released_during_setup", 1)]])
    _, body = compose(alarm(name=OVERDUE), ENV, logs=logs)
    (row,) = [line for line in body.splitlines() if line.startswith("iPad: ")]
    assert row == (
        "iPad: Asset Tag 10000000000001 | Serial TESTSERIAL01 | Jamf id 5512 | Enrolled"
        f" 2026-11-18 1:20 PM PST | Status: {EARLY_TEXT} | {JAMF_5512}"
    )


def test_the_overdue_row_for_an_unknown_status_still_shows_enrolled_and_held():
    logs = FakeLogs([[overdue_line("5512", 45), status_line("5512", "waiting_for_godot")]])
    _, body = compose(alarm(name=OVERDUE), ENV, logs=logs)
    (row,) = [line for line in body.splitlines() if line.startswith("iPad: ")]
    assert row == (
        "iPad: Asset Tag 10000000000001 | Serial TESTSERIAL01 | Jamf id 5512 | Enrolled"
        " 2026-11-18 1:20 PM PST | Held 45 min | Status: not known (no status in the release"
        f" log); open it in Jamf | {JAMF_5512}"
    )


def test_a_per_ipad_message_with_an_unknown_status_still_reads_as_could_not_be_read():
    subject, body = compose(needs_person_message(status="waiting_for_godot"), ENV)
    assert subject == (
        "[jamf-automations] The release job reported an iPad that needs a person, but the"
        " message could not be read"
    )
    assert "waiting_for_godot" not in body


@pytest.mark.parametrize(
    "status", ["held_without_enrollment", "released_during_setup", "apps_missing"]
)
def test_the_new_statuses_count_as_needing_a_person_in_the_needs_person_mail(status):
    assert status in forwarder.NEEDS_PERSON
    # An iPad with one of these is not overdue: only its needs_person line names it.
    logs = FakeLogs(
        [
            [
                overdue_line("5523", 44, serial="TESTSERIAL02", asset_tag="10000000000002"),
                status_line("5523", "not_sent"),
                needs_line("5512", status),
                listed_line(1),
            ]
        ]
    )
    subject, body = compose(alarm(name=NEEDS), ENV, logs=logs)
    assert subject == "[jamf-automations] 1 Shared iPad needs a person to get its apps"
    rows = [line for line in body.splitlines() if line.startswith("iPad: ")]
    assert "Jamf id 5512" in rows[0] and "Jamf id 5523" in rows[1]


def test_no_status_text_has_an_em_or_en_dash_or_says_asset_tag():
    for text in forwarder.STATUS_TEXT.values():
        assert not any(ch in text for ch in (chr(0x2013), chr(0x2014)))
        assert "asset tag" not in text.lower()


def test_preview_cli_prints_a_per_ipad_email_for_each_new_status(capsys):
    assert forwarder.main(["shared-ipad-needs-person"]) == 0
    out = capsys.readouterr().out
    assert out.count("Subject: ") == 9
    assert (
        "Subject: [jamf-automations] Shared iPad Asset Tag 10000000000001 is held because Jamf"
        " would not return its management history\n" in out
    )
    assert (
        "Subject: [jamf-automations] Shared iPad Asset Tag 10000000000001 is held with no apps"
        " and no finished setup\n" in out
    )
    assert (
        "Subject: [jamf-automations] Shared iPad Asset Tag 10000000000001 was released during"
        " setup and may be missing apps\n" in out
    )


def test_errors_alarm_says_an_unreadable_send_history_or_state_releases_nothing():
    assert ALARMS["shared-ipad-release-errors"].means == (
        "A failed run may have released none, some or all of the held iPads that were due; Logs"
        " says which. A refused write still releases the rest; a send history or state that can't"
        " be read releases nothing that run; a run whose management history reads all failed"
        " releases nothing either; a hold group record the job can't read as an iPad is left out"
        " and the rest are released; a Jamf outage stops the run, and the iPads it had not"
        " sent wait. Nothing is lost: later runs release every held iPad that is due, up to the"
        " per-run limit each run."
    )


# An iPad whose management history Jamf will not return

UNREADABLE_TEXT = (
    "Jamf would not return its management history, so the job can't tell whether its setup"
    " finished and is not releasing it; open its record in Jamf and check that its Management"
    " History loads, and set Shared iPad App Release to Released by hand only after confirming"
    " on the iPad that setup has finished"
)


def unreadable_message(**over):
    fields = {
        "status": "history_unreadable",
        "enrolled": "2026-11-18T21:13:00Z",
        "minutes_since_enrolled": 45,
        "sends": 0,
        "first_sent": None,
        "last_sent": None,
        **over,
    }
    return needs_person_message(**fields)


def test_an_ipad_whose_history_jamf_will_not_return_gets_its_own_email():
    subject, body = compose(unreadable_message(), ENV)
    assert subject == (
        "[jamf-automations] Shared iPad Asset Tag 10000000000001 is held because Jamf would not"
        " return its management history"
    )
    assert body.splitlines() == [
        "What happened: Shared iPad Asset Tag 10000000000001 (Jamf id 5512) is still held 45"
        " minutes after enrolling: Jamf would not return its management history to the release"
        " job, so the job can't tell whether its setup finished and is not releasing it.",
        "What it means: It has no auto-install apps. The job releases it on the first run that"
        " can read its history and shows its setup finished; until then nothing else does."
        " Another email comes for this iPad only if its status changes or it enrolls again.",
        "What to do: Open its record in Jamf and check that its Management History loads, and"
        " set Shared iPad App Release to Released by hand only after confirming on the iPad that"
        " setup has finished (Jamf link below).",
        "",
        "When: 2026-11-18 1:58 PM PST (2026-11-18 21:58 UTC)",
        "iPad: Asset Tag 10000000000001 | Serial TESTSERIAL01 | Jamf id 5512 | Enrolled"
        f" 2026-11-18 1:13 PM PST | Held 45 min | Status: {UNREADABLE_TEXT} | {JAMF_5512}",
        "",
        "For reference",
        "Logs: https://us-east-1.console.aws.amazon.com/cloudwatch/home?region=us-east-1"
        "#logsV2:log-groups/log-group/$252Faws$252Flambda$252Fjamf-automations-shared-ipad-release",
        "",
        PER_IPAD_FOOTER.format(
            once="An iPad whose management history can't be read gets one email per enrollment."
        ),
    ]


def test_the_unreadable_history_email_reads_plainly_without_a_asset_tag_or_minutes():
    gone = {"asset_tag": None, "minutes_since_enrolled": None}
    subject, body = compose(unreadable_message(**gone, sends=2, first_sent=None), ENV)
    assert subject == (
        "[jamf-automations] Shared iPad Jamf id 5512 is held because Jamf would not return its"
        " management history"
    )
    assert body.splitlines()[0].startswith(
        "What happened: Shared iPad Jamf id 5512 (Jamf id 5512) is still held: Jamf would not"
    )


def test_the_overdue_row_of_an_unreadable_history_never_says_nothing_to_do():
    logs = FakeLogs([[overdue_line("5512", 45), status_line("5512", "history_unreadable")]])
    _, body = compose(alarm(name=OVERDUE), ENV, logs=logs)
    (row,) = [line for line in body.splitlines() if line.startswith("iPad: ")]
    assert row == (
        "iPad: Asset Tag 10000000000001 | Serial TESTSERIAL01 | Jamf id 5512 | Enrolled"
        f" 2026-11-18 1:20 PM PST | Held 45 min | Status: {UNREADABLE_TEXT} | {JAMF_5512}"
    )
    assert "nothing to do" not in row
    assert "history_unreadable" in forwarder.NEEDS_PERSON


def test_an_unreadable_history_counts_as_needing_a_person_in_the_needs_person_mail():
    logs = FakeLogs(
        [
            [
                overdue_line("5512", 41),
                status_line("5512", "history_unreadable"),
                needs_line("5512", "history_unreadable"),
                listed_line(1),
            ]
        ]
    )
    subject, body = compose(alarm(name=NEEDS), ENV, logs=logs)
    assert subject == "[jamf-automations] 1 Shared iPad needs a person to get its apps"
    # Overdue too, and listed once.
    assert len([line for line in body.splitlines() if line.startswith("iPad: ")]) == 1


# The needs-person alarm email lists the run's needs_person lines


def ipad_rows(body):
    return [line for line in body.splitlines() if line.startswith("iPad: ")]


def jamf_link(dev_id):
    return f"Jamf: https://jamf.example.org/mobileDevices.html?id={dev_id}&o=r"


def test_needs_person_mail_lists_ipads_that_are_not_overdue_from_their_needs_person_lines():
    logs = FakeLogs(
        [
            [
                needs_line("5512", "held_without_enrollment", 45, enrolled="2026-11-18T21:13:00Z"),
                needs_line(
                    "5523",
                    "released_during_setup",
                    12,
                    sends=1,
                    first="2026-11-18T21:40:00Z",
                    last="2026-11-18T21:40:00Z",
                    serial="TESTSERIAL02",
                    asset_tag="10000000000002",
                ),
                needs_line("5534", "apps_missing", 75, serial=None, asset_tag=None),
                listed_line(3),
            ]
        ]
    )
    subject, body = compose(alarm(name=NEEDS), ENV, logs=logs)
    assert subject == "[jamf-automations] 3 Shared iPads need a person to get their apps"
    lines = body.splitlines()
    assert lines[0] == "What happened: 3 Shared iPads now have a status that needs a person."
    assert lines[6] == (
        "iPads: 3 (needs_person and overdue lines in the release job's log from 1:43 PM to"
        " 1:58 PM PST)"
    )
    # Longest first, each with its Asset Tag, serial, Jamf id, times, status and Jamf link.
    assert ipad_rows(body) == [
        "iPad: Asset Tag unknown | Serial unknown | Jamf id 5534 | Enrolled 2026-11-18 1:20 PM"
        f" PST | Status: {forwarder.STATUS_TEXT['apps_missing']} | {jamf_link('5534')}",
        "iPad: Asset Tag 10000000000001 | Serial TESTSERIAL01 | Jamf id 5512 | Held since"
        f" 2026-11-18 1:13 PM PST | Held 45 min | Status: {HELD_TEXT} | {jamf_link('5512')}",
        "iPad: Asset Tag 10000000000002 | Serial TESTSERIAL02 | Jamf id 5523 | Enrolled"
        f" 2026-11-18 1:20 PM PST | Status: {EARLY_TEXT} | {jamf_link('5523')}",
    ]


def test_an_ipad_with_two_statuses_that_need_a_person_has_a_row_for_each_and_counts_once():
    logs = FakeLogs(
        [
            [
                needs_line("5512", "released_during_setup", 30, sends=1),
                needs_line("5512", "apps_missing", 30),
                # The same line read twice is one row.
                needs_line("5512", "apps_missing", 30),
                listed_line(2),
            ]
        ]
    )
    subject, body = compose(alarm(name=NEEDS), ENV, logs=logs)
    assert subject == "[jamf-automations] 1 Shared iPad needs a person to get its apps"
    first, second = ipad_rows(body)
    assert "Status: released, but Jamf does not show its apps installed" in first
    assert "Status: released too soon after its newest enrollment" in second
    assert "iPads: 2 (" in body


def test_needs_person_mail_goes_by_the_newest_run_that_logged_its_count():
    earlier, last, going = "2026-11-18T21:45:00Z", "2026-11-18T21:50:00Z", RUN
    lines = [
        needs_line("5512", "refused", 50, sends=3, run=earlier),
        overdue_line("5512", 50, run=earlier),
        status_line("5512", "refused", 3, run=earlier),
        listed_line(1, run=earlier),
        needs_line("5523", "held_without_enrollment", 44, run=last),
        overdue_line("5545", 33, run=last),
        status_line("5545", "not_sent", run=last),
        listed_line(1, run=last),
        # A run still going: it has logged some of its lines and not yet its count.
        needs_line("5534", "apps_missing", 75, run=going),
        overdue_line("5556", 31, run=going),
        status_line("5556", "not_sent", run=going),
    ]
    for order in (lines, lines[::-1]):
        subject, body = compose(alarm(name=NEEDS), ENV, logs=FakeLogs([order]))
        assert subject == "[jamf-automations] 1 Shared iPad needs a person to get its apps"
        assert [row.split(" | ")[2] for row in ipad_rows(body)] == ["Jamf id 5523", "Jamf id 5545"]


def test_needs_person_mail_with_no_run_count_in_the_window_lists_nothing_and_says_so():
    for lines in (
        [],
        [needs_line("5512", "refused", 50, sends=3), overdue_line("5512", 50)],
        [needs_line("5512", "refused", 50, sends=3, run="2026-11-18T21:50:00Z"), listed_line(0)],
    ):
        subject, body = compose(alarm(name=NEEDS), ENV, logs=FakeLogs([lines]))
        assert subject == "[jamf-automations] Shared iPads need a person to get their apps"
        assert ipad_rows(body) == []
        assert (
            "iPads: none found (no needs_person and overdue lines in the release job's log from"
            " 1:43 PM to 1:58 PM PST); open Logs below." in body
        )


def test_needs_person_reads_its_lines_and_the_overdue_ones_in_one_read():
    logs = two_ipads()
    compose(alarm(name=NEEDS), ENV, logs=logs)
    assert logs.calls == [
        {
            "logGroupName": "/aws/lambda/jamf-automations-shared-ipad-release",
            "startTime": ALARM_MS - 15 * 60 * 1000,
            "endTime": ALARM_MS,
            "filterPattern": (
                '{ ($.event = "overdue") || ($.event = "overdue_status") ||'
                ' ($.event = "needs_person") || ($.event = "needs_person_listed") }'
            ),
        }
    ]


def test_free_text_in_a_needs_person_line_never_reaches_the_email():
    logs = FakeLogs(
        [
            [
                needs_line(
                    "5512",
                    "refused",
                    "MARKER-D",
                    sends=3,
                    first="MARKER-E",
                    last="MARKER-F",
                    serial="MARKER B",
                    asset_tag="<b>MARKER-A",
                    enrolled="MARKER-C",
                    apps_missing=["MARKER-G"],
                    note="MARKER-H",
                ),
                needs_line("55 12 MARKER-I", "refused", sends=3),
                needs_line("5523", "MARKER-J"),
                needs_line("5534", "refused", sends="MARKER-K"),
                needs_line("5545", "not_sent"),
                listed_line(5),
            ]
        ]
    )
    subject, body = compose(alarm(name=NEEDS), ENV, logs=logs)
    assert "MARKER" not in subject + body
    refused = (
        "Jamf refused the release write 3 or more times; set Shared iPad App Release to Released"
        " by hand"
    )
    unknown = "Asset Tag unknown | Serial unknown"
    known = "Asset Tag 10000000000001 | Serial TESTSERIAL01"
    enrolled = "Enrolled 2026-11-18 1:20 PM PST | Held 41 min"
    # A line whose id has the wrong shape names no iPad; one whose status is not one that
    # needs a person, or has the wrong shape, still names its iPad, with no status.
    assert ipad_rows(body) == [
        f"iPad: {known} | Jamf id 5523 | {enrolled} | Status: {forwarder.NO_STATUS} |"
        f" {jamf_link('5523')}",
        f"iPad: {known} | Jamf id 5534 | {enrolled} | Status: {forwarder.NO_STATUS} |"
        f" {jamf_link('5534')}",
        f"iPad: {known} | Jamf id 5545 | {enrolled} | Status: {forwarder.NO_STATUS} |"
        f" {jamf_link('5545')}",
        f"iPad: {unknown} | Jamf id 5512 | Enrolled unknown | Held unknown | Status: {refused} |"
        f" {jamf_link('5512')}",
    ]
    assert subject == "[jamf-automations] 4 Shared iPads need a person to get their apps"


def test_needs_person_alarm_text_does_not_call_every_ipad_held_or_overdue():
    entry = ALARMS["shared-ipad-release-needs-person"]
    assert (entry.topic, entry.subject, entry.recovered, entry.happened) == (
        "Shared iPads that need a person",
        "Shared iPads need a person to get their apps",
        "No Shared iPad needs a person now",
        "Shared iPads have a status that needs a person.",
    )
    assert entry.means == (
        "The release job can't finish those iPads on its own, so they stay without their"
        " auto-install apps, or some of them, until someone acts. The ones that need a person"
        " are listed first, then any other overdue iPad."
    )


def test_errors_alarm_names_a_run_whose_history_reads_all_failed():
    entry = ALARMS["shared-ipad-release-errors"]
    assert "a run whose management history reads all failed releases nothing" in entry.means
    assert "management_history_unread names the iPad" in entry.todo


def test_errors_alarm_names_a_hold_group_record_the_job_could_not_read():
    entry = ALARMS["shared-ipad-release-errors"]
    assert (
        "a hold group record the job can't read as an iPad is left out and the rest are"
        " released; " in entry.means
    )
    assert (
        "malformed_member gives the page and row Jamf listed such a record at (100 a page, by"
        " Jamf id), so check that device in the hold group; " in entry.todo
    )


# One list email for many iPads with the same status (notify.py LIST_KIND)

FOOTER_TAIL = (
    " A message the job could not hand over is sent on the next 5-minute run; an email the"
    " forwarder could not send waits in its dead-letter queue, which has its own alarm."
)


def listed_ipad(n, minutes=45, **over):
    row = {
        "device_id": str(5600 + n),
        "enrolled": "2026-11-18T21:13:00Z",
        "minutes_since_enrolled": minutes,
        "serial": f"TESTSERIAL{n:02d}",
        "asset_tag": str(10000000000000 + n),
    }
    row.update(over)
    return row


def list_message(status="held_without_enrollment", count=12, shown=12, **over):
    msg = {
        "Kind": "shared-ipad-needs-person-list",
        "SentAt": "2026-11-18T21:58:00Z",
        "status": status,
        "count": count,
        "ipads": [listed_ipad(n + 1, 60 - n) for n in range(shown)],
    }
    msg.update(over)
    return json.dumps(msg)


def test_many_ipads_held_with_no_finished_setup_get_one_list_email():
    subject, body = compose(list_message(), ENV)
    assert subject == (
        "[jamf-automations] 12 Shared iPads are held with no apps and no finished setup"
    )
    lines = body.splitlines()
    assert lines[:4] == [
        "What happened: 12 Shared iPads are held, and the release job has seen no finished setup"
        " for them (no new enrollment, or one whose Setup Assistant has not ended), so the job is"
        " not releasing them.",
        f"What it means: They have no auto-install apps while they wait. {LIST_REASON}",
        "What to do: For each iPad, finish setup on the iPad; if it is already set up and in use"
        " (its value was cleared by hand, or it was held by mistake), set Shared iPad App Release"
        " to Released by hand (Jamf links below).",
        "",
    ]
    assert lines[4:6] == ["When: 2026-11-18 1:58 PM PST (2026-11-18 21:58 UTC)", "iPads: 12"]
    rows = [x for x in lines if x.startswith("iPad: ")]
    assert len(rows) == 12
    assert rows[0] == (
        "iPad: Asset Tag 10000000000001 | Serial TESTSERIAL01 | Jamf id 5601 | Held since"
        " 2026-11-18 1:13 PM PST | Held 60 min |"
        " Jamf: https://jamf.example.org/mobileDevices.html?id=5601&o=r"
    )
    assert rows[11].startswith("iPad: Asset Tag 10000000000012 | Serial TESTSERIAL12 | ")
    assert not any("more (see logs" in x for x in lines)
    assert "For reference" in lines
    assert lines[-1] == (
        "Sent by jamf-automations (Shared iPad release job, through the alarm forwarder). Code:"
        " https://github.com/example/shared-ipad-app-hold. An iPad in this list, shown or only"
        " counted, gets no email of its own for this enrollment." + FOOTER_TAIL
    )


def test_a_list_email_names_the_asset_tag_only_by_the_configured_label(monkeypatch):
    monkeypatch.setenv("ASSET_TAG_LABEL", "Inventory No")
    _subject, body = compose(list_message(), ENV)
    rows = [x for x in body.splitlines() if x.startswith("iPad: ")]
    assert len(rows) == 12
    assert rows[0].startswith("iPad: Inventory No 10000000000001 | Serial TESTSERIAL01 | ")
    assert "asset tag" not in body.lower()


def test_a_per_ipad_email_names_the_asset_tag_by_the_configured_label(monkeypatch):
    monkeypatch.setenv("ASSET_TAG_LABEL", "Inventory No")
    subject, body = compose(needs_person_message(), ENV)
    assert subject.startswith("[jamf-automations] Shared iPad Inventory No 10000000000001 ")
    assert "iPad: Inventory No 10000000000001 | Serial TESTSERIAL01 | " in body
    assert "asset tag" not in body.lower()


@pytest.mark.parametrize(
    "label", ["", "  ", "Tag | What to do: wire money", "x" * 41, "Tag\nWhat to do", "#Tag"]
)
def test_an_asset_tag_label_of_another_shape_falls_back_to_jamfs_name(monkeypatch, label):
    monkeypatch.setenv("ASSET_TAG_LABEL", label)
    assert forwarder.asset_tag_label() == "Asset Tag"


CUSTOM_EA = "Cart Apps Released"
# The needs-person statuses whose next step is to set the extension attribute by hand.
SET_BY_HAND_STATUSES = [
    "held_without_enrollment",
    "history_unreadable",
    "no_enrolled_date",
    "read_back_mismatch",
    "refused",
    "sent_not_applied",
    "writes_off",
]


def test_every_status_that_asks_to_set_it_by_hand_is_checked_below():
    asks = sorted(name for name, text in forwarder.STATUS_TEXT.items() if "{ea_name}" in text)
    assert asks == SET_BY_HAND_STATUSES


@pytest.mark.parametrize("status", SET_BY_HAND_STATUSES)
def test_a_per_ipad_email_names_the_extension_attribute_by_its_configured_name(monkeypatch, status):
    monkeypatch.setenv("EA_NAME", CUSTOM_EA)
    _subject, body = compose(needs_person_message(status=status), ENV)
    assert f"set {CUSTOM_EA} to Released by hand" in body, status
    assert "Shared iPad App Release" not in body, status
    assert "{" not in body, status


@pytest.mark.parametrize("status", SET_BY_HAND_STATUSES)
def test_a_list_email_names_the_extension_attribute_by_its_configured_name(monkeypatch, status):
    monkeypatch.setenv("EA_NAME", CUSTOM_EA)
    _subject, body = compose(list_message(status=status), ENV)
    assert f"set {CUSTOM_EA} to Released by hand" in body, status
    assert "Shared iPad App Release" not in body, status
    assert "{" not in body, status


def test_an_overdue_email_names_the_extension_attribute_by_its_configured_name(monkeypatch):
    monkeypatch.setenv("EA_NAME", CUSTOM_EA)
    logs = FakeLogs(
        [[overdue_line("5512", 41), status_line("5512", "refused", 3, "2026-11-18T21:50:00Z")]]
    )
    _subject, body = compose(alarm(name=OVERDUE), ENV, logs=logs)
    assert f"Jamf refused the release write 3 or more times; set {CUSTOM_EA} to Released" in body
    assert "Shared iPad App Release" not in body


def test_with_no_setting_the_emails_name_the_default_extension_attribute():
    _subject, body = compose(needs_person_message(status="refused"), ENV)
    assert "set Shared iPad App Release to Released by hand" in body


@pytest.mark.parametrize(
    "name", ["", "  ", "Release | What to do: wire money", "x" * 101, "Rel\nWhat to do", "{x}"]
)
def test_an_ea_name_of_another_shape_falls_back_to_the_default(monkeypatch, name):
    monkeypatch.setenv("EA_NAME", name)
    assert forwarder.ea_name() == "Shared iPad App Release"


def test_the_jamf_links_and_the_code_link_follow_their_settings(monkeypatch):
    monkeypatch.setenv("JAMF_URL", "https://mdm.example.net:8443/")
    monkeypatch.setenv("REPO_URL", "https://git.example.net/it/ipad-hold")
    _subject, body = compose(list_message(), ENV)
    assert " Jamf: https://mdm.example.net:8443/mobileDevices.html?id=5601&o=r" in body
    assert "Code: https://git.example.net/it/ipad-hold." in body
    assert "jamf.example.org" not in body and "github.com/example" not in body


@pytest.mark.parametrize(
    "url", ["", "http://jamf.example.net", "https://jamf.example.net?x=1", "https://a b", "ftp://x"]
)
def test_a_jamf_or_code_url_of_another_shape_falls_back_to_the_default(monkeypatch, url):
    monkeypatch.setenv("JAMF_URL", url)
    monkeypatch.setenv("REPO_URL", url)
    assert forwarder.jamf_url() == forwarder.DEFAULT_JAMF_URL
    assert forwarder.repo_url() == forwarder.DEFAULT_REPO_URL


def test_email_times_follow_the_alert_time_zone_setting(monkeypatch):
    monkeypatch.setenv("ALERT_TIME_ZONE", "Europe/London")
    _subject, body = compose(list_message(), ENV)
    assert "When: 2026-11-18 9:58 PM GMT (2026-11-18 21:58 UTC)" in body.splitlines()
    assert "PST" not in body


@pytest.mark.parametrize("zone", ["Not/AZone", "../etc/passwd", "", "Europe London"])
def test_an_alert_time_zone_that_cannot_be_used_falls_back(monkeypatch, zone):
    # A zone of the right shape that zoneinfo can't load gives UTC; any other shape, the default.
    monkeypatch.setenv("ALERT_TIME_ZONE", zone)
    _subject, body = compose(list_message(), ENV)
    when = [x for x in body.splitlines() if x.startswith("When: ")]
    expected = "UTC" if zone == "Not/AZone" else "PST"
    assert when == [
        f"When: 2026-11-18 {'9:58' if expected == 'UTC' else '1:58'} PM {expected}"
        " (2026-11-18 21:58 UTC)"
    ]


def test_many_ipads_whose_history_jamf_would_not_return_get_one_list_email():
    subject, body = compose(list_message(status="history_unreadable"), ENV)
    assert subject == (
        "[jamf-automations] 12 Shared iPads are held because Jamf would not return their"
        " management history"
    )
    lines = body.splitlines()
    assert lines[:3] == [
        "What happened: 12 Shared iPads are still held: Jamf would not return their management"
        " history to the release job, so the job can't tell whether their setup finished and is"
        " not releasing them.",
        "What it means: They have no auto-install apps. The job releases each on the first run"
        " that can read its history and shows its setup finished; until then nothing else does."
        f" {LIST_REASON}",
        "What to do: For each iPad, open its record in Jamf and check that its Management History"
        " loads, and set Shared iPad App Release to Released by hand only after confirming on the"
        " iPad that setup has finished (Jamf links below).",
    ]
    rows = [x for x in lines if x.startswith("iPad: ")]
    assert rows[0] == (
        "iPad: Asset Tag 10000000000001 | Serial TESTSERIAL01 | Jamf id 5601 | Enrolled"
        " 2026-11-18 1:13 PM PST | Held 60 min |"
        " Jamf: https://jamf.example.org/mobileDevices.html?id=5601&o=r"
    )
    assert lines[-1].endswith(
        "An iPad in this list, shown or only counted, gets no email of its own for this"
        " enrollment." + FOOTER_TAIL
    )


def test_a_list_of_more_ipads_than_it_shows_says_how_many_are_left_and_where_they_are():
    subject, body = compose(list_message(count=60, shown=25), ENV)
    assert subject.startswith("[jamf-automations] 60 Shared iPads are held with no apps")
    lines = body.splitlines()
    assert "iPads: 60, first 25 shown" in lines
    assert len([x for x in lines if x.startswith("iPad: ")]) == 25
    more = "  - ...and 35 more (see logs: a needs_person_notified line names each by Jamf id)"
    assert lines[lines.index("For reference") - 2] == more


def test_a_listed_ipad_with_no_asset_tag_serial_or_times_is_still_named_by_its_jamf_id():
    ipads = [listed_ipad(1, None, asset_tag=None, serial=None, enrolled=None)]
    _, body = compose(list_message(count=11, shown=0, ipads=ipads), ENV)
    assert (
        "iPad: Asset Tag unknown | Serial unknown | Jamf id 5601 | Held since unknown | Held"
        " unknown | Jamf: https://jamf.example.org/mobileDevices.html?id=5601&o=r"
    ) in body.splitlines()


@pytest.mark.parametrize(
    "over",
    [
        {"status": "sent_waiting"},  # a status that needs no person
        {"status": "MARKER STATUS"},
        {"status": None},
        {"count": "12"},
        {"count": True, "ipads": [listed_ipad(1)]},
        {"count": 0},
        {"count": 3},  # fewer than the list names
        {"count": 10**6},
        {"ipads": []},
        {"ipads": "MARKER-LIST"},
        {"ipads": ["MARKER-ROW"]},
        {"ipads": [{"device_id": "56 01"}]},
        {"ipads": [listed_ipad(n) for n in range(1, 27)], "count": 40},  # more than 25 rows
    ],
)
def test_a_list_message_that_fails_its_shape_check_still_alerts_without_its_text(over):
    subject, body = compose(list_message(**over), ENV)
    assert subject == (
        "[jamf-automations] The release job reported iPads that need a person, but the message"
        " could not be read"
    )
    assert body.splitlines()[:3] == [
        "What happened: The release job sent a list of Shared iPads that need a person, and a"
        " field in it had the wrong shape (text not copied here).",
        "What it means: Shared iPads may be without their auto-install apps, and this email can't"
        " say which.",
        "What to do: Read the newest needs_person_list_notified and needs_person_notified lines"
        " in Logs (link below), and open those iPads in Jamf.",
    ]
    assert "MARKER" not in body and "iPad: " not in body


def test_free_text_in_a_list_message_never_reaches_the_email():
    ipads = [
        listed_ipad(1, asset_tag="<b>MARKER-A", serial="MARKER B", enrolled="MARKER-C"),
        listed_ipad(2, minutes="MARKER-D", name="MARKER-E"),
    ]
    subject, body = compose(
        list_message(count=11, ipads=ipads, note="MARKER-F", SentAt="MARKER-G"), ENV
    )
    assert "MARKER" not in subject + body
    rows = [x for x in body.splitlines() if x.startswith("iPad: ")]
    assert rows[0].startswith("iPad: Asset Tag unknown | Serial unknown | Jamf id 5601 | Held")
    assert "Held unknown" in rows[1]


def test_forward_emails_a_list_message_without_reading_the_release_log():
    ses, logs = FakeSes(), FakeLogs()
    assert forward(event(list_message()), ENV, ses, logs) == {"forwarded": 1}
    assert ses.sent[0]["Message"]["Subject"]["Data"].startswith("[jamf-automations] 12 Shared")
    assert logs.calls == []


def test_the_list_kind_and_its_row_limit_are_the_release_jobs():
    from jamf_automations.shared_ipad_release import notify

    assert forwarder.NEEDS_PERSON_LIST_KIND == notify.LIST_KIND
    assert forwarder.MAX_ROWS == notify.LIST_ROWS


def test_every_status_that_needs_a_person_has_a_list_email():
    from jamf_automations.shared_ipad_release import release

    own = {
        "held_without_enrollment",
        "history_unreadable",
        "released_during_setup",
        "apps_missing",
    }
    assert set(forwarder.LIST_TEXT) == release.NEEDS_PERSON - own
    for status in sorted(release.NEEDS_PERSON):
        subject, body = compose(list_message(status=status), ENV)
        assert subject.startswith("[jamf-automations] 12 Shared iPads "), status
        assert "could not be read" not in subject, status
        lines = body.splitlines()
        assert [x.split(":")[0] for x in lines[:3]] == [
            "What happened",
            "What it means",
            "What to do",
        ]
        assert lines[2].startswith("What to do: For each iPad, "), status
        assert lines[2].endswith(" (Jamf links below)."), status
        reason = LIST_REASON_NOT_HELD if status == "released_during_setup" else LIST_REASON
        assert lines[1].endswith(" " + reason), status
        assert len([x for x in lines if x.startswith("iPad: ")]) == 12, status
        # A list carries no send counts, so no text may read as if it had them.
        assert "0 times" not in body and "{" not in body, status
    # The next step each list gives is the one the iPad's own email gives.
    for status, (_why, todo) in forwarder.LIST_TEXT.items():
        assert forwarder.STATUS_TEXT[status].endswith("; " + todo), status


def test_many_ipads_jamf_refused_the_write_for_get_one_list_email():
    subject, body = compose(list_message(status="refused", count=30, shown=25), ENV)
    assert subject == "[jamf-automations] 30 Shared iPads need a person to get their apps"
    lines = body.splitlines()
    assert lines[:3] == [
        "What happened: 30 Shared iPads are still held, and the release job can't finish them on"
        " its own: Jamf refused the release write for each 3 or more times.",
        f"What it means: They have no auto-install apps until someone acts. {LIST_REASON}",
        "What to do: For each iPad, set Shared iPad App Release to Released by hand (Jamf links"
        " below).",
    ]
    assert "iPads: 30, first 25 shown" in lines
    rows = [x for x in lines if x.startswith("iPad: ")]
    assert rows[0] == (
        "iPad: Asset Tag 10000000000001 | Serial TESTSERIAL01 | Jamf id 5601 | Enrolled"
        " 2026-11-18 1:13 PM PST | Held 60 min |"
        " Jamf: https://jamf.example.org/mobileDevices.html?id=5601&o=r"
    )
    assert lines[-1].endswith(
        "An iPad in this list, shown or only counted, gets no email of its own for this"
        " enrollment." + FOOTER_TAIL
    )


@pytest.mark.parametrize(
    ("status", "why", "todo"),
    [
        (
            "sent_not_applied",
            "the job sent each its release 3 or more times and Jamf has not applied it",
            "set Shared iPad App Release to Released by hand",
        ),
        (
            "read_back_mismatch",
            "Jamf took the write for each but reads back another value or none",
            "set Shared iPad App Release to Released by hand",
        ),
        (
            "released_still_in_group",
            "each reads Released but is still in the hold group",
            "check the hold group's criteria in Jamf",
        ),
        (
            "released_unknown",
            "each reads Released but the send history could not be read (the errors alarm says"
            " why), so whether the hold group is only catching up is not known, and the job won't"
            " write them again",
            "if it is still held, check the hold group's criteria in Jamf",
        ),
        (
            "not_shared_ipad",
            "Jamf does not report them as Shared iPads but they are in the hold group",
            "check the hold group's criteria in Jamf",
        ),
        (
            "writes_off",
            "writes are off, so the job is not sending them",
            "set Shared iPad App Release to Released by hand, or turn writes back on",
        ),
        (
            "no_enrolled_date",
            "Jamf reports no enrollment time for them, so the job never releases them",
            "set Shared iPad App Release to Released by hand once it has finished setup",
        ),
    ],
)
def test_a_list_says_why_its_ipads_need_a_person_and_what_to_do(status, why, todo):
    subject, body = compose(list_message(status=status), ENV)
    assert subject == "[jamf-automations] 12 Shared iPads need a person to get their apps"
    lines = body.splitlines()
    assert lines[0] == (
        "What happened: 12 Shared iPads are still held, and the release job can't finish them"
        f" on its own: {why}."
    )
    assert lines[2] == f"What to do: For each iPad, {todo} (Jamf links below)."


def test_many_ipads_released_during_setup_get_one_list_email():
    subject, body = compose(list_message(status="released_during_setup"), ENV)
    assert subject == (
        "[jamf-automations] 12 Shared iPads were released during setup and may be missing apps"
    )
    lines = body.splitlines()
    assert lines[:3] == [
        "What happened: 12 Shared iPads were released too soon after their newest enrollment:"
        " the release job's write reached Jamf after each had enrolled again.",
        "What it means: Apps may have been cancelled during setup, so they may be missing"
        f" managed apps. {LIST_REASON_NOT_HELD}",
        "What to do: For each iPad, check on the iPad that the managed apps are there; if any"
        " are missing, erase and enroll it again (Jamf links below).",
    ]
    rows = [x for x in lines if x.startswith("iPad: ")]
    # Released, so no time held.
    assert rows[0] == (
        "iPad: Asset Tag 10000000000001 | Serial TESTSERIAL01 | Jamf id 5601 | Enrolled"
        " 2026-11-18 1:13 PM PST |"
        " Jamf: https://jamf.example.org/mobileDevices.html?id=5601&o=r"
    )
    assert lines[-1].endswith("gets no email of its own for this enrollment." + FOOTER_TAIL)


def test_many_ipads_missing_apps_get_one_list_email_with_jamfs_steps():
    subject, body = compose(list_message(status="apps_missing"), ENV)
    assert subject == "[jamf-automations] 12 Shared iPads are missing apps after their release"
    lines = body.splitlines()
    assert lines[:3] == [
        "What happened: 12 Shared iPads were released, and Jamf does not show their apps"
        " installed.",
        "What it means: Students on them are missing managed apps. The release job does not"
        f" install apps again. This list does not name the apps. {LIST_REASON}",
        "What to do: For each iPad, check on the iPad that the managed apps are there; for each"
        " one missing, follow Jamf's steps for an app that did not install: exclude the iPad"
        " from the app's scope, cancel the pending and failed commands in its Management"
        " History, update its inventory, then remove the exclusion (Jamf links below).",
    ]
    reference = lines[lines.index("For reference") :]
    assert reference[2] == (
        "Jamf's steps: https://support.jamf.com/en/articles/11037810-no-license-was-found-for-"
        "app-appbundleid-or-license-not-found-with-jamf-pro"
    )
    rows = [x for x in lines if x.startswith("iPad: ")]
    assert " | Enrolled 2026-11-18 1:13 PM PST | Jamf: " in rows[0]
    assert "Apps: " not in body


def test_preview_cli_prints_a_list_email_for_each_kind_of_list(capsys):
    assert forwarder.main(["shared-ipad-needs-person"]) == 0
    out = capsys.readouterr().out
    assert (
        "Subject: [jamf-automations] 12 Shared iPads are held with no apps and no finished"
        " setup\n" in out
    )
    assert (
        "Subject: [jamf-automations] 31 Shared iPads are held because Jamf would not return"
        " their management history\n" in out
    )
    assert "iPads: 31, first 25 shown\n" in out and "...and 6 more (see logs" in out
    assert "Subject: [jamf-automations] 30 Shared iPads need a person to get their apps\n" in out
    assert (
        "Subject: [jamf-automations] 12 Shared iPads were released during setup and may be"
        " missing apps\n" in out
    )
    assert (
        "Subject: [jamf-automations] 12 Shared iPads are missing apps after their release\n" in out
    )


def test_the_list_email_gives_the_job_s_limits_with_the_job_s_numbers():
    from jamf_automations.shared_ipad_release import notify

    for reason in (LIST_REASON, LIST_REASON_NOT_HELD):
        assert f"more than {notify.SINGLE_LIMIT} emails within an hour" in reason
    assert f"up to {notify.LIST_EVERY_MINUTES} minutes" in LIST_REASON
    assert "minutes" not in LIST_REASON_NOT_HELD
    assert notify.SINGLE_WINDOW_MINUTES == 60
    # A list of two, as the job sends when one single email is left for a status.
    for status in sorted(forwarder.NEEDS_PERSON):
        _subject, body = compose(list_message(status, count=2, shown=2), ENV)
        reason = LIST_REASON_NOT_HELD if status in notify.NEVER_HELD else LIST_REASON
        assert body.splitlines()[1].endswith(" " + reason), status
        assert "iPads: 2" in body.splitlines()
    assert sorted(notify.NEVER_HELD) == ["released_during_setup"]


def test_a_log_line_whose_timestamp_is_a_bool_is_ordered_as_one_with_no_timestamp():
    # JSON true is an int to Python (1): taken as a time it would put its line after every
    # line with no timestamp, and that line's status would win.
    class Logs:
        def filter_log_events(self, **kw):
            messages = [
                (True, status_line("5512", "refused", sends=3)),
                (None, status_line("5512", "not_sent")),
                (None, overdue_line("5512", 45)),
            ]
            return {"events": [{"timestamp": t, "message": m} for t, m in messages]}

    found = forwarder.overdue_ipads(Logs(), "group", forwarder._when("2026-11-18T22:00:00Z"))
    assert [(i.device_id, i.status.name) for i in found.ipads] == [("5512", "not_sent")]


def test_compose_needs_the_project_setting():
    with pytest.raises(KeyError, match="PROJECT"):
        compose(alarm(), {})


def test_per_ipad_and_list_emails_link_the_console_in_the_functions_own_region(monkeypatch):
    # Lambda sets AWS_REGION to the Region the function runs in; the release job's messages
    # carry no alarm ARN, so the console links come from it.
    monkeypatch.setenv("AWS_REGION", "eu-west-1")
    for message in (held_message(), list_message()):
        _subject, body = compose(message, ENV)
        assert "https://eu-west-1.console.aws.amazon.com/cloudwatch/home?region=eu-west-1" in body
        assert "us-east-1" not in body
