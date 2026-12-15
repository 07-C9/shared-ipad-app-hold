# ABOUTME: Tests for the Shared iPad release Lambda entry: settings from the environment, the
# ABOUTME: writes switch, the EMF metrics line, alarm raises, and no secret in any output.
import io
import json
import urllib.error
from datetime import UTC, datetime, timedelta
from urllib.parse import parse_qs, urlsplit

import pytest

from jamf_automations.shared_ipad_release import handler as handler_module
from jamf_automations.shared_ipad_release.handler import (
    METRIC_NAMES,
    NAMESPACE,
    HistoryReadsFailed,
    HistoryUnavailable,
    MalformedMembers,
    NotifyFailed,
    ReleaseFailed,
    Settings,
    handle,
)
from jamf_automations.shared_ipad_release.release import RUN_DEADLINE_SECONDS

NOW = datetime(2026, 11, 18, 20, 0, 0, tzinfo=UTC)
ARN = "arn:aws:secretsmanager:us-east-1:111122223333:secret:jamf-automations-jamf-AbCdEf"
ENV = {
    "JAMF_URL": "https://jamf.example.org",
    "JAMF_SECRET_ARN": ARN,
    "HOLD_GROUP_ID": "4321",
    "EA_NAME": "Shared iPad App Release",
}
SECRET = "s3cr3t-value-xyz"
TOKEN = "t" * 120


class FakeSecrets:
    def __init__(self):
        self.asked = []

    def get_secret_value(self, SecretId):
        self.asked.append(SecretId)
        return {"SecretString": json.dumps({"client_id": "cid", "client_secret": SECRET})}


class _Resp:
    def __init__(self, status, body):
        self.status, self._body = status, json.dumps(body).encode()

    def read(self, size=-1):
        chunk, self._body = (
            (self._body, b"") if size < 0 else (self._body[:size], self._body[size:])
        )
        return chunk

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return None


def epoch_ms(text):
    """A time of whole seconds as Jamf gives a management command's: epoch milliseconds."""
    when = datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    return int(when.timestamp() * 1000)


class FakeJamfHttp:
    """Answers urllib requests the way Jamf would for a hold group of given devices."""

    def __init__(self, devices, *, fail_all_patches_with=None, down=False):
        self.devices = devices  # id -> (lastEnrolledDate, ea value list)
        self.requests = []
        self.fail_all_patches_with = fail_all_patches_with
        self.down = down
        self.in_setup = set()  # ids Jamf shows awaiting configuration
        self.configured = {}  # id -> when its DeviceConfigured completed; else a minute in
        self.history_status = {}  # id -> the HTTP status its management history read gets
        self.odd_records = []  # more hold group records, as Jamf sent them

    def __call__(self, req, timeout):
        self.requests.append(req)
        url = urlsplit(req.full_url)
        q = parse_qs(url.query)
        if url.path == "/api/oauth/token":
            return _Resp(200, {"access_token": TOKEN, "expires_in": 1200})
        if self.down:
            raise urllib.error.URLError("connection refused")
        if url.path == "/api/v1/mobile-device-extension-attributes":
            return _Resp(200, {"totalCount": 1, "results": [{"id": "7", "name": ENV["EA_NAME"]}]})
        if url.path == "/api/v2/mobile-devices/detail":
            flt = q["filter"][0]
            ids = sorted(self.devices)
            if flt.startswith("mobileDeviceId=="):
                ids = [flt.split("==", 1)[1].strip('"')]
            results = [self._rec(i) for i in ids]
            if not flt.startswith("mobileDeviceId"):
                results += self.odd_records
            return _Resp(200, {"totalCount": len(results), "results": results})
        if url.path.startswith("/JSSResource/mobiledevicehistory/id/"):
            # The release's read (thirteen commands completed since the enrollment: twelve
            # of the setup's own, then the DeviceConfigured that ends it) and the app
            # check's (app_check.py): one app still installing, so it waits.
            dev_id = url.path.split("/")[4]
            if dev_id in self.history_status:
                code = self.history_status[dev_id]
                raise urllib.error.HTTPError(req.full_url, code, "x", {}, io.BytesIO(b"{}"))
            pending = [{"name": "Install App - Sample App (Push)", "date_time_issued_epoch": 0}]
            finished = self.finished(dev_id)
            done = [
                {"name": "DeviceConfigured", "date_time_completed_epoch": epoch_ms(finished)},
                *[{"name": "Settings", "date_time_completed_epoch": self.enrolled_ms(dev_id)}] * 12,
            ]
            history = {"completed": done, "pending": pending, "failed": []}
            return _Resp(200, {"mobile_device_history": {"management_commands": history}})
        if req.get_method() == "PATCH":
            if self.fail_all_patches_with:
                code = self.fail_all_patches_with
                raise urllib.error.HTTPError(req.full_url, code, "x", {}, io.BytesIO(b"{}"))
            dev_id = url.path.rsplit("/", 1)[1]
            body = json.loads(req.data)
            self.devices[dev_id] = (
                self.devices[dev_id][0],
                body["updatedExtensionAttributes"][0]["value"],
            )
            return _Resp(200, {"id": dev_id})
        raise AssertionError(f"unexpected {req.get_method()} {url.path}")

    def _rec(self, dev_id):
        # Setup finished: not awaiting configuration. Jamf sends no attestation: the job
        # does not ask for the section.
        enrolled, value = self.devices[dev_id]
        general = {
            "sharedIpad": True,
            "lastEnrolledDate": enrolled,
            "awaitingConfiguration": dev_id in self.in_setup,
        }
        return {
            "mobileDeviceId": dev_id,
            "general": general,
            "extensionAttributes": [{"id": "7", "name": ENV["EA_NAME"], "value": value}],
        }

    def enrolled_ms(self, dev_id):
        """This iPad's enrollment time, to the second, as Jamf dates a command."""
        return epoch_ms(self.devices[dev_id][0][:19] + "Z")

    def finished(self, dev_id):
        """When this iPad's setup finished: the time its DeviceConfigured completed."""
        enrolled = datetime.strptime(self.devices[dev_id][0][:19], "%Y-%m-%dT%H:%M:%S")
        default = (enrolled + timedelta(seconds=60)).strftime("%Y-%m-%dT%H:%M:%SZ")
        return self.configured.get(dev_id, default)

    def settled(self, at):
        """The seen rows a good run at `at` would have left: each iPad's enrollment time
        accepted, seen held, its setup read finished, and its command count (thirteen
        completed) taken."""
        return [
            seen_row(
                dev_id,
                enrolled[:19] + "Z",
                held_seen=at,
                configured_at=self.finished(dev_id),
                history_mark="13",
            )
            for dev_id, (enrolled, _value) in self.devices.items()
        ]

    def patches(self):
        return [r for r in self.requests if r.get_method() == "PATCH"]


def run(env, http, lines=None):
    """One run. A live run needs a store: these get a table whose last good run, an hour
    before NOW, accepted every iPad's enrollment time and read its setup finished."""
    lines = [] if lines is None else lines
    rows = http.settled(LAST_RUN) if isinstance(http, FakeJamfHttp) else ()
    out = handle(
        dict(env),
        secrets=FakeSecrets(),
        open_url=http,
        now=lambda: NOW,
        emit=lines.append,
        dynamodb=FakeDynamoClient(last_run=LAST_RUN, items=rows),
    )
    return out, lines


def metrics(lines):
    found = [json.loads(line) for line in lines if '"_aws"' in line]
    assert len(found) == 1
    return found[0]


# Settings


def test_settings_defaults():
    s = Settings.from_env(ENV)
    assert (s.jamf_url, s.secret_arn, s.hold_group_id, s.ea_name) == (
        "https://jamf.example.org",
        ARN,
        "4321",
        "Shared iPad App Release",
    )
    assert (s.ea_id, s.release_after_minutes, s.writes, s.max_releases) == (None, 10, False, 10)
    assert s.overdue_after_minutes == 30


def test_settings_overrides():
    s = Settings.from_env(
        {
            **ENV,
            "EA_ID": "7",
            "RELEASE_AFTER_MINUTES": "15",
            "WRITES_ENABLED": "true",
            "HISTORY_TABLE": "jamf-automations-shared-ipad-release-history",
            "MAX_RELEASES_PER_RUN": "5",
            "OVERDUE_AFTER_MINUTES": "45",
        }
    )
    assert (s.ea_id, s.release_after_minutes, s.writes, s.max_releases) == ("7", 15, True, 5)
    assert s.overdue_after_minutes == 45
    assert s.history_table == "jamf-automations-shared-ipad-release-history"


def test_the_per_run_limit_can_not_exceed_the_unanswered_limit():
    with pytest.raises(ValueError, match="setting MAX_RELEASES_PER_RUN must be at most 10"):
        Settings.from_env({**ENV, "MAX_RELEASES_PER_RUN": "11"})


@pytest.mark.parametrize("overdue", ["10", "5"])
def test_overdue_must_be_later_than_the_release_time(overdue):
    with pytest.raises(ValueError, match="setting OVERDUE_AFTER_MINUTES must be greater"):
        Settings.from_env({**ENV, "RELEASE_AFTER_MINUTES": "10", "OVERDUE_AFTER_MINUTES": overdue})


@pytest.mark.parametrize("value", ["True", "TRUE", "yes", "1", "", " true"])
def test_only_lowercase_true_turns_writes_on(value):
    assert Settings.from_env({**ENV, "WRITES_ENABLED": value}).writes is False


@pytest.mark.parametrize("key", ["JAMF_URL", "JAMF_SECRET_ARN", "HOLD_GROUP_ID", "EA_NAME"])
def test_a_missing_required_setting_is_named(key):
    env = {k: v for k, v in ENV.items() if k != key}
    with pytest.raises(ValueError, match=f"setting {key} is missing"):
        Settings.from_env(env)


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("JAMF_URL", "http://jamf.example.org"),
        ("HOLD_GROUP_ID", "32a"),
        ("EA_ID", "x7"),
        ("RELEASE_AFTER_MINUTES", "-1"),
        ("RELEASE_AFTER_MINUTES", "0"),
        ("RELEASE_AFTER_MINUTES", "ten"),
        ("MAX_RELEASES_PER_RUN", "0"),
        ("MAX_RELEASES_PER_RUN", "2.5"),
        ("OVERDUE_AFTER_MINUTES", "0"),
        ("OVERDUE_AFTER_MINUTES", "thirty"),
        ("EA_NAME", 'a"b'),
        ("HOLD_GROUP_ID", "\u0663\u0662\u0661"),
        ("EA_ID", "\u0667"),
        ("RELEASE_AFTER_MINUTES", "\u0661\u0660"),
        ("MAX_RELEASES_PER_RUN", "\u0665"),
        ("OVERDUE_AFTER_MINUTES", "\u0664\u0660"),
    ],
)
def test_a_bad_setting_is_named_without_its_value(key, value):
    with pytest.raises(ValueError, match=f"setting {key}") as e:
        Settings.from_env({**ENV, key: value})
    assert value not in str(e.value)


# Runs


def test_dry_run_reads_the_secret_by_arn_and_emits_metrics_without_writing():
    http = FakeJamfHttp({"5512": ("2026-11-18T19:40:00.12Z", [])})
    sm = FakeSecrets()
    lines = []
    out = handle(dict(ENV), secrets=sm, open_url=http, now=lambda: NOW, emit=lines.append)
    assert sm.asked == [ARN]
    assert http.patches() == []
    m = metrics(lines)
    assert m["_aws"]["CloudWatchMetrics"][0]["Namespace"] == NAMESPACE == "jamf-automations"
    assert m["_aws"]["CloudWatchMetrics"][0]["Dimensions"] == [["Job"]]
    assert m["Job"] == "shared-ipad-release"
    names = [x["Name"] for x in m["_aws"]["CloudWatchMetrics"][0]["Metrics"]]
    assert tuple(names) == METRIC_NAMES
    assert (m["HeldSeen"], m["Due"], m["WouldRelease"], m["Released"], m["RunCompleted"]) == (
        1,
        1,
        1,
        0,
        1,
    )
    assert m["WritesEnabled"] == 0
    assert out["RunCompleted"] == 1
    assert m["LiveRunCompleted"] == 0


def test_metric_names_the_alarms_use():
    for name in (
        "HeldSeen",
        "Due",
        "Released",
        "Failed",
        "Skipped",
        "RunCompleted",
        "LiveRunCompleted",
    ):
        assert name in METRIC_NAMES


def test_live_run_releases_and_completes():
    http = FakeJamfHttp(
        {"5512": ("2026-11-18T19:40:00Z", []), "5523": ("2026-11-18T19:58:00Z", [])}
    )
    out, lines = run(HISTORY_ENV, http)
    assert out["Released"] == 1
    assert [urlsplit(r.full_url).path for r in http.patches()] == ["/api/v2/mobile-devices/5512"]
    m = metrics(lines)
    assert (m["Due"], m["Attempted"], m["Released"], m["Failed"], m["RunCompleted"]) == (
        1,
        1,
        1,
        0,
        1,
    )
    assert m["Attempted"] == m["Released"] + m["Failed"]


def test_failed_releases_raise_after_the_metrics_line():
    http = FakeJamfHttp({"5512": ("2026-11-18T19:40:00Z", [])}, fail_all_patches_with=422)
    lines = []
    with pytest.raises(ReleaseFailed, match="1 of 1"):
        run(HISTORY_ENV, http, lines)
    m = metrics(lines)
    assert (m["Failed"], m["RunCompleted"]) == (1, 1)


def test_more_due_than_the_per_run_limit_releases_that_many_and_does_not_raise():
    devices = {str(5000 + i): ("2026-11-18T19:40:00Z", []) for i in range(3)}
    http = FakeJamfHttp(devices)
    lines = []
    env = {**HISTORY_ENV, "MAX_RELEASES_PER_RUN": "2"}
    run(env, http, lines)
    assert len(http.patches()) == 2
    m = metrics(lines)
    assert (m["Released"], m["Deferred"], m["RunCompleted"]) == (2, 1, 1)


def test_jamf_wide_failure_during_writes_emits_incomplete_run_and_raises():
    http = FakeJamfHttp({"5512": ("2026-11-18T19:40:00Z", [])}, fail_all_patches_with=503)
    lines = []
    with pytest.raises(handler_module.HttpError, match="503"):
        run(HISTORY_ENV, http, lines)
    m = metrics(lines)
    assert (m["Aborted"], m["Failed"], m["RunCompleted"]) == (1, 1, 0)


def test_jamf_down_before_any_write_emits_incomplete_run_and_raises():
    http = FakeJamfHttp({}, down=True)
    lines = []
    with pytest.raises(handler_module.HttpError):
        run(ENV, http, lines)
    m = metrics(lines)
    assert (m["RunCompleted"], m["LiveRunCompleted"]) == (0, 0)
    # Counts the run never measured are left out, never reported as 0.
    for name in ("HeldSeen", "Failed", "Overdue", "Released"):
        assert name not in m


def test_no_secret_or_token_reaches_any_output_line():
    http = FakeJamfHttp({"5512": ("2026-11-18T19:40:00Z", [])}, fail_all_patches_with=422)
    lines = []
    with pytest.raises(ReleaseFailed) as e:
        run(HISTORY_ENV, http, lines)
    blob = "\n".join(lines) + str(e.value)
    assert SECRET not in blob and TOKEN not in blob and "cid" not in blob


def test_every_output_line_is_json():
    http = FakeJamfHttp({"5512": ("2026-11-18T19:40:00Z", [])})
    _, lines = run(ENV, http)
    assert len(lines) >= 2
    for line in lines:
        json.loads(line)


def test_lambda_handler_builds_the_real_clients(monkeypatch):
    built = {}

    def fake_handle(environ, *, secrets, **kw):
        built["secrets"] = secrets
        built["env"] = environ
        return {"RunCompleted": 1}

    class FakeBoto3:
        @staticmethod
        def client(name, config=None):
            built["service"] = name
            return "sm-client"

    monkeypatch.setattr(handler_module, "handle", fake_handle)
    monkeypatch.setitem(__import__("sys").modules, "boto3", FakeBoto3)
    for k, v in ENV.items():
        monkeypatch.setenv(k, v)
    assert handler_module.handler({"source": "aws.scheduler"}, None) == {"RunCompleted": 1}
    assert built["service"] == "secretsmanager" and built["secrets"] == "sm-client"
    assert built["env"]["HOLD_GROUP_ID"] == "4321"


def test_live_run_completed_counts_only_runs_with_writes_on():
    http = FakeJamfHttp(
        {"5512": ("2026-11-18T19:40:00Z", []), "5523": ("2026-11-18T19:58:00Z", [])}
    )
    out, lines = run(HISTORY_ENV, http)
    m = metrics(lines)
    assert (m["RunCompleted"], m["LiveRunCompleted"]) == (1, 1)
    assert out["LiveRunCompleted"] == 1


def test_the_handler_gives_the_jamf_client_the_jamf_deadline():
    # The clock reads the start once, then jumps to the Jamf deadline, which is before the run
    # deadline (time is left for a history write): no Jamf request may go out.
    from jamf_automations.shared_ipad_release.release import JAMF_DEADLINE_SECONDS

    reads = iter([1000.0])
    http = FakeJamfHttp({"5512": ("2026-11-18T19:40:00.12Z", [])})
    lines = []
    with pytest.raises(handler_module.HttpError):
        handle(
            dict(ENV),
            secrets=FakeSecrets(),
            open_url=http,
            now=lambda: NOW,
            emit=lines.append,
            monotonic=lambda: next(reads, 1000.0 + JAMF_DEADLINE_SECONDS),
        )
    assert http.requests == []
    assert metrics(lines)["RunCompleted"] == 0


# Send history


class FakeDynamoClient:
    """A boto3 DynamoDB client stand-in: a table that keeps what is put and records the puts, or
    one that refuses. last_run seeds the row for the last good run."""

    def __init__(self, *, refuse=False, last_run=None, items=()):
        self.puts = []  # send rows and needs-a-person marks
        self.state_puts = []  # keys of the run state rows written, in order
        self.app_puts = []  # the app check's list writes
        self.refuse = refuse
        self.items = {i["device_id"]["S"]: i for i in items}
        if last_run is not None:
            self.items["run#last"] = {"device_id": {"S": "run#last"}, "at": {"S": last_run}}

    def _maybe_refuse(self, op):
        if self.refuse:
            from botocore.exceptions import ClientError

            raise ClientError({"Error": {"Code": "AccessDeniedException", "Message": "x"}}, op)

    def batch_get_item(self, RequestItems):
        self._maybe_refuse("BatchGetItem")
        (table,) = RequestItems
        keys = [k["device_id"]["S"] for k in RequestItems[table]["Keys"]]
        return {"Responses": {table: [self.items[k] for k in keys if k in self.items]}}

    def put_item(self, TableName, Item):
        self._maybe_refuse("PutItem")
        key = Item["device_id"]["S"]
        self.items[key] = Item
        if key.startswith("appcheck#"):
            # The app check's tracked list (app_check.py), kept apart from the release rows.
            self.app_puts.append(key)
            return
        if key.startswith(("seen#", "run#", "tracked#")):
            self.state_puts.append(key)
            return
        outcome = Item["last_outcome"]["S"] if "last_outcome" in Item else "notified"
        self.puts.append((TableName, key, outcome))


HISTORY_ENV = {
    **ENV,
    "WRITES_ENABLED": "true",
    "HISTORY_TABLE": "jamf-automations-shared-ipad-release-history",
}
# The last good run in these tests, unless one sets its own: an hour before NOW, so the job
# accepts every enrollment time they use.
LAST_RUN = "2026-11-18T19:00:00Z"


def run_with_history(env, http, dynamo):
    lines = []
    out = handle(
        dict(env),
        secrets=FakeSecrets(),
        open_url=http,
        now=lambda: NOW,
        emit=lines.append,
        dynamodb=dynamo,
    )
    return out, lines


def test_a_live_run_records_each_release_in_the_history_table():
    http = FakeJamfHttp({"5512": ("2026-11-18T19:40:00.000Z", [])})
    dynamo = FakeDynamoClient(last_run=LAST_RUN, items=http.settled(LAST_RUN))
    out, _lines = run_with_history(HISTORY_ENV, http, dynamo)
    assert dynamo.puts == [("jamf-automations-shared-ipad-release-history", "5512", "released")]
    assert out["HistoryFailed"] == 0


def test_a_history_failure_releases_nothing_then_fails_the_run_after_the_metrics_line():
    http = FakeJamfHttp({"5512": ("2026-11-18T19:40:00.000Z", [])})
    lines = []
    dynamo = FakeDynamoClient(refuse=True, last_run=LAST_RUN)
    with pytest.raises(HistoryUnavailable, match="1 send history reads or writes failed"):
        handle(
            dict(HISTORY_ENV),
            secrets=FakeSecrets(),
            open_url=http,
            now=lambda: NOW,
            emit=lines.append,
            dynamodb=dynamo,
        )
    # Without its rows the run can't tell which enrollment times it accepted, so it sends
    # nothing; the read failed, so it writes no row either.
    assert len(http.patches()) == 0
    assert (dynamo.puts, dynamo.state_puts) == ([], [])
    deferred = [json.loads(x) for x in lines if "release_deferred" in x]
    assert [(d["device_id"], d["reason"]) for d in deferred] == [("5512", "state_unavailable")]
    assert metrics(lines)["HistoryFailed"] == 1
    assert (metrics(lines)["Due"], metrics(lines)["Deferred"]) == (1, 1)
    assert metrics(lines)["RunCompleted"] == 1


def test_without_a_history_table_a_preview_orders_by_waiting_time_alone():
    http = FakeJamfHttp({"5512": ("2026-11-18T19:40:00.000Z", [])})
    out, _lines = run(ENV, http)
    assert (out["WouldRelease"], out["HistoryFailed"], out["Released"]) == (1, 0, 0)
    assert http.patches() == []


def test_writes_on_without_a_history_table_is_a_settings_error():
    # A live run with no store would release on whatever enrollment time Jamf reports.
    env = {**ENV, "WRITES_ENABLED": "true"}
    with pytest.raises(
        ValueError, match=r"^setting HISTORY_TABLE is required when WRITES_ENABLED is true$"
    ):
        Settings.from_env(env)
    http = FakeJamfHttp({"5512": ("2026-11-18T19:40:00.000Z", [])})
    sm = FakeSecrets()
    lines = []
    with pytest.raises(ValueError, match="setting HISTORY_TABLE is required"):
        handle(
            env,
            secrets=sm,
            open_url=http,
            now=lambda: NOW,
            emit=lines.append,
            dynamodb=FakeDynamoClient(last_run=LAST_RUN),
        )
    assert (http.requests, sm.asked, lines) == ([], [], [])
    for off in ("false", "", "True"):
        assert Settings.from_env({**ENV, "WRITES_ENABLED": off}).history_table is None


def test_a_live_run_without_a_dynamodb_client_is_refused_before_anything_is_read():
    http = FakeJamfHttp({"5512": ("2026-11-18T19:40:00.000Z", [])})
    sm = FakeSecrets()
    lines = []
    with pytest.raises(ValueError, match=r"^a live run needs a DynamoDB client for HISTORY_TABLE$"):
        handle(dict(HISTORY_ENV), secrets=sm, open_url=http, now=lambda: NOW, emit=lines.append)
    assert (http.requests, sm.asked, lines) == ([], [], [])
    # A preview has nothing to protect: without a client it runs with no store.
    out = handle(
        {**HISTORY_ENV, "WRITES_ENABLED": "false"},
        secrets=sm,
        open_url=http,
        now=lambda: NOW,
        emit=lines.append,
    )
    assert (out["WouldRelease"], http.patches()) == (1, [])


def seen_row(
    dev,
    enrolled="",
    released_for="",
    waiting_since="",
    waiting_seen="",
    held_seen=None,
    configured_at="",
    history_mark="",
):
    return {
        "device_id": {"S": "seen#" + dev},
        "enrolled": {"S": enrolled},
        "released_for": {"S": released_for},
        "waiting_since": {"S": waiting_since},
        "waiting_seen": {"S": waiting_seen},
        "held_seen": {"S": waiting_seen if held_seen is None else held_seen},
        "early_for": {"S": ""},
        "configured_at": {"S": configured_at},
        "void_for": {"S": ""},
        "history_mark": {"S": history_mark},
        "read_at": {"S": ""},
        "ready_at": {"S": ""},
        "unread_at": {"S": ""},
    }


def test_a_held_ipad_with_a_six_day_old_enrollment_time_is_not_released_or_called_overdue():
    # Erased, back in the hold group with a blank value, Jamf still reporting the
    # enrollment of six days before. The job ran five minutes ago and has never seen this time.
    http = FakeJamfHttp({"5512": ("2026-11-12T20:00:00.000Z", [])})
    dynamo = FakeDynamoClient(last_run="2026-11-18T19:55:00Z")
    out, lines = run_with_history(HISTORY_ENV, http, dynamo)
    assert http.patches() == []
    m = metrics(lines)
    assert (m["HeldSeen"], m["EnrollmentNotComplete"], m["ReleasedEarly"]) == (1, 1, 0)
    assert (m["Due"], m["Overdue"], m["Attempted"], m["NeedsPerson"]) == (0, 0, 0, 0)
    assert (m["RunCompleted"], m["LiveRunCompleted"]) == (1, 1)
    assert {"EnrollmentNotComplete", "ReleasedEarly"} <= set(METRIC_NAMES)
    deferred = [json.loads(x) for x in lines if "release_deferred" in x]
    assert deferred == [
        {
            "job": "shared-ipad-release",
            "event": "release_deferred",
            "device_id": "5512",
            "reason": "enrollment_not_complete",
        }
    ]
    assert (dynamo.puts, dynamo.state_puts) == ([], ["seen#5512", "run#last"])
    assert dynamo.items["seen#5512"]["waiting_since"] == {"S": "2026-11-18T20:00:00Z"}
    assert dynamo.items["run#last"]["at"] == {"S": "2026-11-18T20:00:00Z"}
    assert out["HistoryFailed"] == 0


def test_an_ipad_that_has_waited_as_long_as_the_overdue_time_is_emailed_once():
    http = FakeJamfHttp({"5512": ("2026-11-12T20:00:00.000Z", [])})
    dynamo = FakeDynamoClient(
        last_run="2026-11-18T19:55:00Z",
        items=[seen_row("5512", "", "", "2026-11-18T19:20:00Z", "2026-11-18T19:55:00Z")],
    )
    env = {**HISTORY_ENV, "ALERT_TOPIC_ARN": TOPIC, "OVERDUE_AFTER_MINUTES": "40"}
    sns = FakeSns()
    published = []
    for at in (NOW, NOW.replace(minute=5)):
        lines = []
        out = handle(
            dict(env),
            secrets=FakeSecrets(),
            open_url=http,
            now=lambda at=at: at,
            emit=lines.append,
            dynamodb=dynamo,
            sns=sns,
        )
        published.append(len(sns.published))
        assert (out["NeedsPerson"], out["Overdue"], out["EnrollmentNotComplete"]) == (1, 0, 1)
    assert published == [1, 1]
    topic, message = sns.published[0]
    assert (topic, message["Kind"]) == (TOPIC, "shared-ipad-needs-person")
    assert (message["device_id"], message["status"]) == ("5512", "held_without_enrollment")
    assert (message["enrolled"], message["minutes_since_enrolled"]) == ("2026-11-18T19:20:00Z", 40)
    assert http.patches() == []


def history_reads(http):
    """The ids whose management history was asked for, in order."""
    paths = [urlsplit(r.full_url).path for r in http.requests]
    return [p.split("/")[4] for p in paths if "/mobiledevicehistory/" in p]


def test_an_ipad_still_in_setup_waits_and_is_released_five_minutes_after_its_setup_ends():
    # Enrolled 20 minutes ago, since the last good run an hour ago, and left in Setup Assistant.
    http = FakeJamfHttp({"5512": ("2026-11-18T19:40:00.000Z", [])})
    http.in_setup.add("5512")
    dynamo = FakeDynamoClient(last_run=LAST_RUN)
    waits = {
        "job": "shared-ipad-release",
        "event": "release_deferred",
        "device_id": "5512",
        "reason": "setup_not_finished",
    }

    def run_at(minute):
        lines = []
        out = handle(
            dict(HISTORY_ENV),
            secrets=FakeSecrets(),
            open_url=http,
            now=lambda: NOW.replace(minute=minute),
            emit=lines.append,
            dynamodb=dynamo,
        )
        return out, lines

    out, lines = run_at(0)
    m = metrics(lines)
    assert (m["HeldSeen"], m["SetupNotFinished"], m["EnrollmentNotComplete"]) == (1, 1, 0)
    assert (m["Due"], m["Overdue"], m["Attempted"], out["SetupNotFinished"]) == (0, 0, 0, 1)
    assert "SetupNotFinished" in METRIC_NAMES
    assert [json.loads(x) for x in lines if "release_deferred" in x] == [waits]
    assert dynamo.items["seen#5512"]["enrolled"] == {"S": "2026-11-18T19:40:00Z"}
    assert dynamo.items["seen#5512"]["configured_at"] == {"S": ""}
    assert history_reads(http) == []
    # The job asks Jamf for the three sections it reads, and not the attestation's.
    detail = [r for r in http.requests if urlsplit(r.full_url).path.endswith("/detail")]
    assert parse_qs(urlsplit(detail[0].full_url).query)["section"] == [
        "GENERAL",
        "EXTENSION_ATTRIBUTES",
        "HARDWARE",
    ]
    # Setup ends at 20:03 and Jamf stops showing it awaiting configuration. The run at 20:05
    # reads the time from the management history, stores it and waits: two minutes is not
    # five.
    http.in_setup.clear()
    http.configured["5512"] = "2026-11-18T20:03:00Z"
    out, lines = run_at(5)
    assert (metrics(lines)["SetupNotFinished"], http.patches()) == (1, [])
    assert dynamo.items["seen#5512"]["configured_at"] == {"S": "2026-11-18T20:03:00Z"}
    assert history_reads(http) == ["5512"]
    out, lines = run_at(10)
    m = metrics(lines)
    assert (m["SetupNotFinished"], m["Released"], len(http.patches())) == (0, 1, 1)
    assert dynamo.items["seen#5512"]["released_for"] == {"S": "2026-11-18T19:40:00Z"}


@pytest.mark.parametrize("name", ["ab", "jamf automations", "x" * 256, "table/1"])
def test_a_bad_history_table_name_is_refused_without_echoing_it(name):
    with pytest.raises(ValueError, match=r"^setting HISTORY_TABLE must be a DynamoDB table name$"):
        run({**ENV, "HISTORY_TABLE": name}, FakeJamfHttp({}))


@pytest.mark.parametrize(
    ("budget", "puts"), [(RUN_DEADLINE_SECONDS - 1, 1), (RUN_DEADLINE_SECONDS + 1, 0)]
)
def test_history_calls_need_their_budget_left_before_the_run_deadline(monkeypatch, budget, puts):
    # The fake clock never moves, so the run always has RUN_DEADLINE_SECONDS left: a call budget
    # just under that runs, one just over it never starts. A run that could not start its reads
    # sends nothing.
    from jamf_automations.shared_ipad_release import history

    monkeypatch.setattr(history, "CALL_SECONDS", budget)
    http = FakeJamfHttp({"5512": ("2026-11-18T19:40:00.000Z", [])})
    dynamo = FakeDynamoClient(last_run=LAST_RUN, items=http.settled(LAST_RUN))
    try:
        run_with_history(HISTORY_ENV, http, dynamo)
    except HistoryUnavailable:
        assert puts == 0
    assert len(dynamo.puts) == puts
    # The iPad seen held, the release confirmed, the tracked send, the run's start.
    assert dynamo.state_puts == ["seen#5512", "seen#5512", "tracked#sends", "run#last"] * puts
    assert len(http.patches()) == puts


def test_the_lambda_entry_point_gives_the_dynamodb_client_the_history_limits(monkeypatch):
    import boto3

    from jamf_automations.shared_ipad_release import handler as mod
    from jamf_automations.shared_ipad_release.history import CLIENT_CONFIG

    made = {}

    def client(name, config=None):
        made[name] = config
        return object()

    monkeypatch.setattr(boto3, "client", client)
    monkeypatch.setattr(mod, "handle", lambda env, **kw: {})
    monkeypatch.setattr(mod.os, "environ", {"HISTORY_TABLE": "jamf-automations-x-history"})
    mod.handler({}, None)
    for service in ("dynamodb", "secretsmanager"):
        config = made[service]
        assert config.connect_timeout == CLIENT_CONFIG["connect_timeout"]
        assert config.read_timeout == CLIENT_CONFIG["read_timeout"]
        assert config.retries == CLIENT_CONFIG["retries"]


# Needs-a-person messages

TOPIC = "arn:aws:sns:us-east-1:111122223333:jamf-automations-alerts"


class FakeSns:
    def __init__(self, *, refuse=False):
        self.published = []
        self.refuse = refuse

    def publish(self, TopicArn, Message):
        if self.refuse:
            from botocore.exceptions import ClientError

            raise ClientError({"Error": {"Code": "AuthorizationError", "Message": "x"}}, "Publish")
        self.published.append((TopicArn, json.loads(Message)))
        return {"MessageId": "m-1"}


def run_with_topic(http, sns, env=None, dynamodb=None):
    lines = []
    out = handle(
        dict(env or {**HISTORY_ENV, "ALERT_TOPIC_ARN": TOPIC}),
        secrets=FakeSecrets(),
        open_url=http,
        now=lambda: NOW,
        emit=lines.append,
        dynamodb=dynamodb or FakeDynamoClient(),
        sns=sns,
    )
    return out, lines


def test_a_held_ipad_that_needs_a_person_is_published_once_to_the_alerts_topic():
    http = FakeJamfHttp({"5512": (None, []), "5523": ("2026-11-18T19:55:00.000Z", [])})
    sns = FakeSns()
    out, lines = run_with_topic(http, sns)
    assert [(t, m["device_id"], m["status"], m["Kind"]) for t, m in sns.published] == [
        (TOPIC, "5512", "no_enrolled_date", "shared-ipad-needs-person")
    ]
    assert out["NeedsPersonNotified"] == 1 and out["NotifyFailed"] == 0
    assert metrics(lines)["NeedsPersonNotified"] == 1


def test_a_refused_publish_fails_the_run_after_the_metrics_line():
    http = FakeJamfHttp({"5512": (None, [])})
    lines = []
    with pytest.raises(NotifyFailed, match="1 needs-a-person message"):
        handle(
            {**HISTORY_ENV, "ALERT_TOPIC_ARN": TOPIC},
            secrets=FakeSecrets(),
            open_url=http,
            now=lambda: NOW,
            emit=lines.append,
            dynamodb=FakeDynamoClient(),
            sns=FakeSns(refuse=True),
        )
    assert metrics(lines)["NotifyFailed"] == 1
    assert metrics(lines)["RunCompleted"] == 1


@pytest.mark.parametrize(
    "arn",
    [
        "arn:aws:sns:us-east-1:111122223333:other-topic",
        "arn:aws:sns:us-east-1:12:jamf-automations-alerts",
        "jamf-automations-alerts",
    ],
)
def test_the_topic_setting_must_be_one_of_this_app_s_topics(arn):
    with pytest.raises(ValueError, match="setting ALERT_TOPIC_ARN must be a jamf-automations"):
        Settings.from_env({**ENV, "ALERT_TOPIC_ARN": arn})


def test_a_fault_in_the_email_step_keeps_the_run_s_counts_and_fails_the_run():
    class Broken(FakeSns):
        def publish(self, TopicArn, Message):
            raise RuntimeError("boom")

    http = FakeJamfHttp({"5512": (None, [])})
    lines = []
    with pytest.raises(NotifyFailed, match="1 needs-a-person"):
        handle(
            {**HISTORY_ENV, "ALERT_TOPIC_ARN": TOPIC},
            secrets=FakeSecrets(),
            open_url=http,
            now=lambda: NOW,
            emit=lines.append,
            dynamodb=FakeDynamoClient(),
            sns=Broken(),
        )
    m = metrics(lines)
    assert m["RunCompleted"] == 1 and m["NotifyFailed"] == 1 and m["HeldSeen"] == 1
    failed = [json.loads(x) for x in lines if "needs_person_notify_failed" in x]
    assert [(f["step"], f["error"]) for f in failed] == [("notify", "RuntimeError")]
    assert "boom" not in "".join(lines)


def test_ipads_left_for_the_next_run_are_logged_with_their_count(monkeypatch):
    # A status gets three single messages or one list a run, so ten messages take more
    # statuses than one run of this fake Jamf has: the step's count stands in for them.
    from jamf_automations.shared_ipad_release import handler as handler_module

    monkeypatch.setattr(handler_module, "notify", lambda *a, **kw: (10, 0, 2))
    http = FakeJamfHttp({"5512": (None, [])})
    out, lines = run_with_topic(http, FakeSns())
    assert (out["NeedsPersonNotified"], out["NotifyFailed"]) == (10, 0)
    waiting = [json.loads(x) for x in lines if "needs_person_notify_waiting" in x]
    assert [(w["event"], w["count"]) for w in waiting] == [("needs_person_notify_waiting", 2)]


def test_more_than_ten_ipads_with_one_status_are_published_as_one_list():
    http = FakeJamfHttp({str(5000 + i): (None, []) for i in range(12)})
    sns = FakeSns()
    out, lines = run_with_topic(http, sns)
    assert [(m["Kind"], m["status"], m["count"]) for _t, m in sns.published] == [
        ("shared-ipad-needs-person-list", "no_enrolled_date", 12)
    ]
    assert out["NeedsPersonNotified"] == 1
    assert not any("needs_person_notify_waiting" in x for x in lines)


def test_a_single_email_is_marked_by_family_and_its_time_is_stored_by_status():
    http = FakeJamfHttp({"5512": (None, []), "5523": ("2026-11-18T19:55:00.000Z", [])})
    dynamo = FakeDynamoClient()
    run_with_topic(http, FakeSns(), dynamodb=dynamo)
    assert dynamo.items["notified#5512"]["families"] == {
        "M": {"release": {"M": {"key": {"S": "none"}, "statuses": {"S": "no_enrolled_date"}}}}
    }
    assert dynamo.items["notified#singles"]["sent"] == {
        "M": {"no_enrolled_date": {"S": "2026-11-18T20:00:00Z"}}
    }
    # The role may read with BatchGetItem and write with PutItem, and the fake has no more.
    assert not hasattr(dynamo, "update_item") and not hasattr(dynamo, "get_item")


def singles_row(*minutes_past_19):
    """The stored times of single emails for no_enrolled_date, at these minutes past 19:00."""
    sent = ",".join(f"2026-11-18T19:{m:02d}:00Z" for m in minutes_past_19)
    return {
        "device_id": {"S": "notified#singles"},
        "sent": {"M": {"no_enrolled_date": {"S": sent}}},
    }


def test_after_three_single_emails_of_a_status_in_the_hour_the_next_ipads_share_one_list():
    http = FakeJamfHttp({"5512": (None, []), "5523": (None, [])})
    # The newest of the three is 30 minutes old at this run.
    singles = singles_row(20, 25, 30)
    dynamo = FakeDynamoClient(items=[singles])
    sns = FakeSns()
    out, _lines = run_with_topic(http, sns, dynamodb=dynamo)
    assert [(m["Kind"], m["status"], m["count"]) for _t, m in sns.published] == [
        ("shared-ipad-needs-person-list", "no_enrolled_date", 2)
    ]
    assert (out["NeedsPersonNotified"], out["NotifyFailed"]) == (1, 0)
    assert {"notified#5512", "notified#5523"} <= dynamo.items.keys()
    # The list's time is stored beside the single emails' times, which stay as they were.
    stored = dynamo.items["notified#singles"]
    assert stored["sent"] == singles["sent"]
    assert stored["listed"] == {"M": {"no_enrolled_date": {"S": "2026-11-18T20:00:00Z"}}}
    # The next run tells nobody again.
    again = FakeSns()
    run_with_topic(http, again, dynamodb=dynamo)
    assert again.published == []


def test_a_run_holds_the_fourth_ipad_of_a_status_the_run_before_sent_three_emails_for():
    three = {str(5512 + i): (None, []) for i in range(3)}
    dynamo = FakeDynamoClient()
    sns = FakeSns()
    run_with_topic(FakeJamfHttp(three), sns, dynamodb=dynamo)
    assert [m["Kind"] for _t, m in sns.published] == ["shared-ipad-needs-person"] * 3
    stored = dict(dynamo.items["notified#singles"])
    assert stored["sent"] == {
        "M": {"no_enrolled_date": {"S": ",".join(["2026-11-18T20:00:00Z"] * 3)}}
    }
    assert stored["listed"] == {"M": {}}
    # The next run reads those three times back and holds the fourth for a list.
    later = FakeSns()
    _out, lines = run_with_topic(
        FakeJamfHttp({**three, "5599": (None, [])}), later, dynamodb=dynamo
    )
    assert later.published == []
    held = [json.loads(x) for x in lines if "needs_person_held_for_list" in x]
    assert [(x["status"], x["count"]) for x in held] == [("no_enrolled_date", 1)]
    assert dynamo.items["notified#singles"] == stored


def test_an_ipad_held_for_a_list_is_still_counted_and_logged_as_needing_a_person():
    http = FakeJamfHttp({"5512": (None, []), "5523": (None, [])})
    # The newest of the three single emails is 25 minutes old: the two wait for a list.
    singles = singles_row(25, 30, 35)
    dynamo = FakeDynamoClient(items=[singles])
    sns = FakeSns()
    out, lines = run_with_topic(http, sns, dynamodb=dynamo)
    assert sns.published == []
    assert (out["NeedsPersonNotified"], out["NotifyFailed"]) == (0, 0)
    assert dynamo.items["notified#singles"] == singles
    assert not {"notified#5512", "notified#5523"} & dynamo.items.keys()
    held = [json.loads(x) for x in lines if "needs_person_held_for_list" in x]
    assert [(x["event"], x["status"], x["count"]) for x in held] == [
        ("needs_person_held_for_list", "no_enrolled_date", 2)
    ]
    assert [(x["event"], x.get("device_id"), x.get("count")) for x in needs_lines(lines)] == [
        ("needs_person", "5512", None),
        ("needs_person", "5523", None),
        ("needs_person_listed", None, 2),
    ]
    assert not [x for x in lines if "needs_person_notify_waiting" in x]


def test_a_mark_stored_with_one_enrollment_for_the_ipad_still_keeps_its_email_from_repeating():
    http = FakeJamfHttp({"5512": (None, [])})
    old = {
        "device_id": {"S": "notified#5512"},
        "enrolled": {"S": "none"},
        "statuses": {"S": "no_enrolled_date"},
        "notified_at": {"S": "2026-11-18T19:00:00Z"},
    }
    sns = FakeSns()
    out, _lines = run_with_topic(http, sns, dynamodb=FakeDynamoClient(items=[old]))
    assert (sns.published, out["NotifyFailed"]) == ([], 0)
    # Without that mark the same run sends the email.
    run_with_topic(http, sns)
    assert [m["device_id"] for _t, m in sns.published] == ["5512"]


def test_no_topic_setting_or_no_client_sends_nothing():
    http = FakeJamfHttp({"5512": (None, [])})
    sns = FakeSns()
    out, _ = run_with_topic(http, sns, env=dict(HISTORY_ENV))
    assert sns.published == [] and out["NeedsPersonNotified"] == 0
    lines = []
    out = handle(
        {**HISTORY_ENV, "ALERT_TOPIC_ARN": TOPIC},
        secrets=FakeSecrets(),
        open_url=FakeJamfHttp({"5512": (None, [])}),
        now=lambda: NOW,
        emit=lines.append,
        dynamodb=FakeDynamoClient(),
    )
    assert out["NeedsPersonNotified"] == 0 and out["NotifyFailed"] == 0


# Management history reads that fail


def test_a_run_whose_history_reads_all_failed_fails_after_the_metrics_line():
    http = FakeJamfHttp(
        {"5512": ("2026-11-18T19:40:00Z", []), "5513": ("2026-11-18T19:41:00Z", [])}
    )
    http.history_status = {"5512": 500, "5513": 404}
    lines = []
    with pytest.raises(HistoryReadsFailed, match="all 2 management history reads failed"):
        run(HISTORY_ENV, http, lines)
    m = metrics(lines)
    assert (m["HistoryReadFailed"], m["Released"], m["Deferred"], m["Due"]) == (2, 0, 2, 2)
    # The run read the hold group and decided: it completed, and the errors alarm reports it.
    assert (m["RunCompleted"], m["LiveRunCompleted"], m["Aborted"]) == (1, 1, 0)
    assert http.patches() == []
    unread = [json.loads(x) for x in lines if "management_history_unread" in x]
    assert [(u["device_id"], u["reason"]) for u in unread] == [
        ("5512", "http_500"),
        ("5513", "unreadable"),  # the client reads a 404 as no record
    ]


def test_three_history_reads_jamf_was_too_busy_for_end_the_reads_and_fail_the_run():
    ids = ("5512", "5513", "5514", "5515")
    http = FakeJamfHttp({d: ("2026-11-18T19:40:00Z", []) for d in ids})
    http.history_status = dict.fromkeys(ids, 503)
    lines = []
    with pytest.raises(HistoryReadsFailed, match="all 3 management history reads failed"):
        run(HISTORY_ENV, http, lines)
    m = metrics(lines)
    assert (m["HistoryReadFailed"], m["Released"], m["Deferred"], m["Due"]) == (3, 0, 4, 4)
    assert (m["RunCompleted"], m["LiveRunCompleted"], m["Aborted"]) == (1, 1, 0)
    deferred = [json.loads(x) for x in lines if "release_deferred" in x]
    assert [(d["device_id"], d["reason"]) for d in deferred] == [
        ("5512", "state_unavailable"),
        ("5513", "state_unavailable"),
        ("5514", "state_unavailable"),
        ("5515", "unanswered_read_limit"),
    ]


def test_a_run_jamf_refused_the_sign_in_for_skips_its_app_check_and_counts_it():
    http = FakeJamfHttp({"5512": ("2026-11-18T19:40:00Z", [])})
    http.history_status = {"5512": 403}
    lines = []
    with pytest.raises(handler_module.HttpError, match="403"):
        run(HISTORY_ENV, http, lines)
    m = metrics(lines)
    assert (m["Aborted"], m["AppCheckSkipped"], m["AppCheckFailed"]) == (1, 1, 0)
    skipped = [json.loads(x) for x in lines if "app_check_skipped" in x]
    assert [x["reason"] for x in skipped] == ["sign_in_refused"]


def test_the_run_docstring_names_every_alarm_it_raises():
    from jamf_automations.shared_ipad_release import handler

    raises = handler.handle.__doc__.split("Raises:")[1]
    alarms = [c.__name__ for c in handler.ReleaseAlarm.__subclasses__()]
    assert sorted(alarms) == [
        "AppCheckFailed",
        "HistoryReadsFailed",
        "HistoryUnavailable",
        "MalformedMembers",
        "NotifyFailed",
        "ReleaseFailed",
    ]
    assert [a for a in alarms if f"{a}:" not in raises] == []


def test_a_malformed_hold_group_record_fails_the_run_after_the_rest_are_released():
    http = FakeJamfHttp(
        {"5512": ("2026-11-18T19:40:00Z", []), "5513": ("2026-11-18T19:41:00Z", [])}
    )
    http.odd_records = ["MARKER-ROW", {"general": {"name": "MARKER NAME"}}]
    lines = []
    with pytest.raises(MalformedMembers, match=r"^2 hold group records could not be read$"):
        run(HISTORY_ENV, http, lines)
    m = metrics(lines)
    assert (m["MalformedMember"], m["HeldSeen"], m["Released"]) == (2, 2, 2)
    # The run read the group and released the rest: it completed, and the errors alarm
    # reports the records it could not read.
    assert (m["RunCompleted"], m["LiveRunCompleted"], m["Aborted"]) == (1, 1, 0)
    assert sorted(p.full_url.rsplit("/", 1)[1] for p in http.patches()) == ["5512", "5513"]
    odd = [json.loads(x) for x in lines if "malformed_member" in x]
    assert [(x["reason"], x["page"], x["row"]) for x in odd] == [
        ("not_an_object", 0, 2),
        ("no_numeric_id", 0, 3),
    ]
    assert "MARKER" not in "".join(lines)
    assert "MalformedMember" in METRIC_NAMES


def test_one_failed_history_read_among_good_ones_is_counted_and_does_not_fail_the_run():
    http = FakeJamfHttp(
        {"5512": ("2026-11-18T19:40:00Z", []), "5513": ("2026-11-18T19:41:00Z", [])}
    )
    http.history_status = {"5512": 500}
    out, _ = run(HISTORY_ENV, http)
    assert (out["HistoryReadFailed"], out["Released"], out["Deferred"]) == (1, 1, 1)
    assert [urlsplit(r.full_url).path for r in http.patches()] == ["/api/v2/mobile-devices/5513"]
    assert "HistoryReadFailed" in METRIC_NAMES


def test_a_run_that_read_no_history_does_not_fail_for_its_history_reads():
    # Nothing was due, so nothing was read: none failed.
    http = FakeJamfHttp({"5523": ("2026-11-18T19:58:00Z", [])})
    out, _lines = run(HISTORY_ENV, http)
    assert (out["HistoryReadFailed"], out["NotYetDue"]) == (0, 1)


# The needs_person lines of a run, which the needs-person alarm email lists


def needs_lines(lines):
    found = [json.loads(x) for x in lines if '"needs_person' in x]
    return [x for x in found if x["event"] in ("needs_person", "needs_person_listed")]


def waiting_run(at=NOW, sns=None):
    """A run that finds one iPad forty minutes into a wait for a new enrollment: not overdue,
    and one that needs a person."""
    http = FakeJamfHttp({"5512": ("2026-11-12T20:00:00.000Z", [])})
    dynamo = FakeDynamoClient(
        last_run="2026-11-18T19:55:00Z",
        items=[seen_row("5512", "", "", "2026-11-18T19:20:00Z", "2026-11-18T19:55:00Z")],
    )
    env = {**HISTORY_ENV, "OVERDUE_AFTER_MINUTES": "40"}
    lines = []
    out = handle(
        dict({**env, "ALERT_TOPIC_ARN": TOPIC} if sns is not None else env),
        secrets=FakeSecrets(),
        open_url=http,
        now=lambda: at,
        emit=lines.append,
        dynamodb=dynamo,
        sns=sns,
    )
    return out, lines


@pytest.mark.parametrize("with_topic", [True, False])
def test_a_run_logs_each_ipad_that_needs_a_person_and_their_count(with_topic):
    out, lines = waiting_run(sns=FakeSns() if with_topic else None)
    assert (out["NeedsPerson"], out["Overdue"]) == (1, 0)
    assert needs_lines(lines) == [
        {
            "job": "shared-ipad-release",
            "event": "needs_person",
            "device_id": "5512",
            "status": "held_without_enrollment",
            "enrolled": "2026-11-18T19:20:00Z",
            "minutes_since_enrolled": 40,
            "serial": None,
            "asset_tag": None,
            "sends": 0,
            "first_sent": None,
            "last_sent": None,
            "run": "2026-11-18T20:00:00Z",
        },
        {
            "job": "shared-ipad-release",
            "event": "needs_person_listed",
            "count": 1,
            "run": "2026-11-18T20:00:00Z",
        },
    ]
    # Logged before the metrics line, so a run that then fails has still named them.
    assert lines.index(json.dumps(needs_lines(lines)[-1])) < len(lines) - 1


def test_a_run_with_nobody_needing_a_person_logs_a_count_of_none():
    http = FakeJamfHttp({"5512": ("2026-11-18T19:45:00.000Z", [])})
    _out, lines = run(HISTORY_ENV, http)
    assert needs_lines(lines) == [
        {
            "job": "shared-ipad-release",
            "event": "needs_person_listed",
            "count": 0,
            "run": "2026-11-18T20:00:00Z",
        }
    ]


def test_an_ipad_the_app_check_found_short_of_apps_is_in_the_run_s_needs_person_lines(
    monkeypatch,
):
    from jamf_automations.shared_ipad_release import handler as handler_module
    from jamf_automations.shared_ipad_release.app_check import AppCounts

    def short_of_apps(transport, summary, store, now, log, **kw):
        summary.needing.append(
            {
                "device_id": "5534",
                "status": "apps_missing",
                "enrolled": "2026-11-18T18:45:00Z",
                "minutes_since_enrolled": 75,
                "serial": "TESTSERIAL01",
                "asset_tag": "10000000000001",
                "sends": 0,
                "first_sent": None,
                "last_sent": None,
                "apps_installed": 3,
                "apps_expected": 5,
                "apps_missing": ["Sample App"],
            }
        )
        return AppCounts(apps_missing=1)

    monkeypatch.setattr(handler_module, "check_apps", short_of_apps)
    _out, lines = run(HISTORY_ENV, FakeJamfHttp({"5512": ("2026-11-18T19:45:00.000Z", [])}))
    assert [
        (x["event"], x.get("device_id"), x.get("status"), x.get("count"))
        for x in needs_lines(lines)
    ] == [
        ("needs_person", "5534", "apps_missing", None),
        ("needs_person_listed", None, None, 1),
    ]
    # The log names no app.
    assert "Sample App" not in "".join(lines)


class ReleaseLog:
    """Stands in for CloudWatch Logs holding the lines a run emitted."""

    def __init__(self, lines, at):
        self.events = [{"timestamp": int(at.timestamp() * 1000), "message": x} for x in lines]

    def filter_log_events(self, **_kw):
        return {"events": self.events}


def test_the_needs_person_alarm_email_lists_an_ipad_that_is_not_overdue_from_the_run_s_log():
    from jamf_automations.alerting import forwarder

    _out, lines = waiting_run()
    alarm = {
        "AlarmName": "jamf-automations-shared-ipad-release-needs-person",
        "NewStateValue": "ALARM",
        "OldStateValue": "OK",
        "StateChangeTime": "2026-11-18T20:02:00.000+0000",
    }
    environ = {
        "PROJECT": "jamf-automations",
        "LOG_GROUP": "/aws/lambda/jamf-automations-shared-ipad-release",
        "RELEASE_LOG_GROUP": "/aws/lambda/jamf-automations-shared-ipad-release",
        "OVERDUE_AFTER_MINUTES": "40",
    }
    subject, body = forwarder.compose(json.dumps(alarm), environ, ReleaseLog(lines, NOW))
    assert subject == "[jamf-automations] 1 Shared iPad needs a person to get its apps"
    rows = [line for line in body.splitlines() if line.startswith("iPad: ")]
    assert rows == [
        "iPad: Asset Tag unknown | Serial unknown | Jamf id 5512 | Held since 2026-11-18"
        " 11:20 AM PST | Held 40 min | Status:"
        f" {forwarder.STATUS_TEXT['held_without_enrollment'].format(ea_name=ENV['EA_NAME'])}"
        " | Jamf: https://jamf.example.org/mobileDevices.html?id=5512&o=r"
    ]
    assert "none found" not in body


# Stored rows of another shape than the job writes

E_5512 = "2026-11-18T19:40:00Z"


def _state_rows():
    """The table a good run an hour before NOW left: the enrollment time of 5512 and of 5514
    accepted, each seen held, its setup read finished."""
    rows = {"run#last": {"device_id": {"S": "run#last"}, "at": {"S": LAST_RUN}}}
    for dev in ("5512", "5514"):
        rows["seen#" + dev] = seen_row(
            dev,
            E_5512,
            held_seen=LAST_RUN,
            configured_at="2026-11-18T19:41:00Z",
            history_mark="13",
        )
    return rows


# Every kind of row the job keeps in its table, each with one stored in a shape the job never
# writes: the key, the item, the count the run reports it under, and what the run then does
# with a cart of four (5512 and 5514 ready to release; 5513 and 5515 with no enrollment time,
# so each needs a person): the iPads deferred for their state, released and emailed, and
# whether the app list is saved. A row that is one iPad's own stops that iPad; a row every
# iPad shares stops the step that reads it.
ONE_IPAD = "one iPad"
THE_STEP = "the step"
MALFORMED_ROWS = [
    (
        "5512",
        {"device_id": {"S": "5512"}, "sends": {"N": "x"}},
        "HistoryFailed",
        ONE_IPAD,
        (["5512"], ["5514"], ["5513", "5515"], True),
    ),
    (
        "seen#5512",
        {**seen_row("5512", E_5512, held_seen=LAST_RUN), "history_mark": {"N": "13"}},
        "HistoryFailed",
        ONE_IPAD,
        (["5512"], ["5514"], ["5513", "5515"], True),
    ),
    (
        "notified#5513",
        {"device_id": {"S": "notified#5513"}, "families": {"S": "release"}},
        "NotifyFailed",
        ONE_IPAD,
        ([], ["5512", "5514"], ["5515"], True),
    ),
    (
        "run#last",
        {"device_id": {"S": "run#last"}, "at": {"S": "yesterday"}},
        "HistoryFailed",
        THE_STEP,
        (["5512", "5514"], [], ["5513", "5515"], False),
    ),
    (
        "tracked#sends",
        {"device_id": {"S": "tracked#sends"}, "sends": {"S": '[["5512"]]'}},
        "HistoryFailed",
        THE_STEP,
        (["5512", "5514"], [], ["5513", "5515"], False),
    ),
    (
        "notified#singles",
        {"device_id": {"S": "notified#singles"}, "sent": {"S": "no_enrolled_date"}},
        "NotifyFailed",
        THE_STEP,
        ([], ["5512", "5514"], [], True),
    ),
    (
        "appcheck#ipads",
        {"device_id": {"S": "appcheck#ipads"}, "ipads": {"S": '[["5512"]]'}},
        "AppCheckFailed",
        THE_STEP,
        ([], ["5512", "5514"], ["5513", "5515"], False),
    ),
]


@pytest.mark.parametrize(("key", "item", "metric", "stops", "outcome"), MALFORMED_ROWS)
def test_a_stored_row_of_another_shape_is_counted_named_and_never_written_over(
    key, item, metric, stops, outcome
):
    ready = ("2026-11-18T19:40:00.000Z", [])
    http = FakeJamfHttp({"5512": ready, "5513": (None, []), "5514": ready, "5515": (None, [])})
    dynamo = FakeDynamoClient()
    dynamo.items.update(_state_rows())
    dynamo.items[key] = json.loads(json.dumps(item))
    sns = FakeSns()
    lines = []
    alarm = {
        "HistoryFailed": HistoryUnavailable,
        "NotifyFailed": handler_module.NotifyFailed,
        "AppCheckFailed": handler_module.AppCheckFailed,
    }[metric]
    with pytest.raises(alarm):
        handle(
            {**HISTORY_ENV, "ALERT_TOPIC_ARN": TOPIC},
            secrets=FakeSecrets(),
            open_url=http,
            now=lambda: NOW,
            emit=lines.append,
            dynamodb=dynamo,
            sns=sns,
        )
    # The row is as it was, and no write named its key.
    assert dynamo.items[key] == item
    written = [k for _t, k, _o in dynamo.puts] + dynamo.state_puts + dynamo.app_puts
    assert key not in written
    assert metrics(lines)[metric] == 1
    named = "malformed_list" if key == "appcheck#ipads" else f"malformed_row:{key}"
    events = [json.loads(x) for x in lines if x.startswith("{")]
    told = [x for x in events if named in (x.get("error"), x.get("reason"))]
    assert len(told) == 1
    # What rests on the row did not happen; the rest of the run did.
    deferred = [
        x["device_id"]
        for x in events
        if x.get("event") == "release_deferred" and x.get("reason") == "state_unavailable"
    ]
    released = [r.full_url.rsplit("/", 1)[1] for r in http.patches()]
    emailed = [m["device_id"] for _t, m in sns.published]
    saved = dynamo.app_puts == ["appcheck#ipads"]
    assert (deferred, released, emailed, saved) == outcome
    assert dynamo.app_puts in ([], ["appcheck#ipads"])
    if stops == ONE_IPAD:
        # Nothing of that iPad's was written: no send row, no seen row, no mark.
        dev = key.rsplit("#", 1)[-1]
        assert told[0].get("device_id") == dev
        assert not {dev, "seen#" + dev, "notified#" + dev} & set(written)
        assert dev not in released + emailed


# What a run logs so a stall or a timeout can be read from the log (a run that sat
# silent for 148 seconds and was killed at its limit)


def events(lines):
    return [json.loads(x) for x in lines if '"_aws"' not in x]


def test_a_run_logs_its_start_its_phases_every_call_and_its_end():
    http = FakeJamfHttp({"5512": ("2026-11-18T19:40:00.12Z", [])})
    lines = []
    run(HISTORY_ENV, http, lines)
    ev = events(lines)
    assert ev[0] == {
        "job": "shared-ipad-release",
        "event": "run_start",
        "writes": True,
        "max_releases": 10,
    }
    assert [e["phase"] for e in ev if e["event"] == "phase_done"] == ["release", "app_check"]
    assert all(isinstance(e["ms"], int) for e in ev if e["event"] == "phase_done")
    # Every call that started also ended: nothing was left in flight.
    for kind in ("jamf_call", "aws_call"):
        assert (
            [e["event"] for e in ev].count(kind + "_start")
            == [e["event"] for e in ev].count(kind)
            > 0
        )
    services = {e["service"] for e in ev if e["event"] == "aws_call"}
    assert {"dynamodb"} <= services
    end = ev[-1]
    assert end["event"] == "run_end" and end["outcome"] == "finished"
    assert isinstance(end["ms"], int) and isinstance(end["seconds_left"], int)
    assert end["peak_memory_mb"] is None or end["peak_memory_mb"] > 0


def test_the_secret_is_read_through_a_logged_call_and_never_logged():
    http = FakeJamfHttp({"5512": ("2026-11-18T19:40:00.12Z", [])})
    lines = []
    run(HISTORY_ENV, http, lines)
    ops = [(e["service"], e["operation"]) for e in events(lines) if e["event"] == "aws_call"]
    assert ("secretsmanager", "get_secret_value") in ops
    assert SECRET not in "\n".join(lines) and ARN not in "\n".join(lines)


def test_a_failed_run_logs_what_failed_and_then_its_end():
    http = FakeJamfHttp({}, down=True)
    lines = []
    with pytest.raises(handler_module.HttpError):
        run(HISTORY_ENV, http, lines)
    ev = events(lines)
    assert [e["event"] for e in ev][-2:] == ["run_failed", "run_end"]
    assert ev[-1]["outcome"] == "failed"
    assert any(e["event"] == "jamf_call" and e.get("error") for e in ev)


def test_a_run_that_ends_in_an_error_logs_run_end_failed_never_finished():
    http = FakeJamfHttp({"5512": ("2026-11-18T19:40:00Z", [])}, fail_all_patches_with=422)
    lines = []
    with pytest.raises(ReleaseFailed):
        run(HISTORY_ENV, http, lines)
    ends = [e for e in events(lines) if e["event"] == "run_end"]
    assert [e["outcome"] for e in ends] == ["failed"]
    assert events(lines)[-1]["event"] == "run_end"


def test_a_run_that_ends_clean_logs_run_end_finished_once():
    http = FakeJamfHttp({"5512": ("2026-11-18T19:40:00.12Z", [])})
    lines = []
    run(HISTORY_ENV, http, lines)
    assert [e["outcome"] for e in events(lines) if e["event"] == "run_end"] == ["finished"]


def test_a_run_with_a_slow_jamf_call_shows_which_call_took_the_time():
    class Slow(FakeJamfHttp):
        def __call__(self, req, timeout):
            if "/mobiledevicehistory/" in req.full_url:
                tick.t += 12.0
            return super().__call__(req, timeout)

    class Clock:
        t = 0.0

        def __call__(self):
            return self.t

    tick = Clock()
    http = Slow({"5512": ("2026-11-18T19:40:00.12Z", [])})
    lines = []
    handle(
        dict(HISTORY_ENV),
        secrets=FakeSecrets(),
        open_url=http,
        now=lambda: NOW,
        emit=lines.append,
        monotonic=tick,
        dynamodb=FakeDynamoClient(last_run=LAST_RUN, items=http.settled(LAST_RUN)),
    )
    slow = [e for e in events(lines) if e["event"] == "jamf_call" and e["ms"] >= 12000]
    assert slow and all("/mobiledevicehistory/" in e["call"] for e in slow)


def test_peak_memory_is_read_from_the_process_status_and_unreadable_is_none(tmp_path):
    status = tmp_path / "status"
    status.write_text("Name:\tpython\nVmHWM:\t  131072 kB\nVmRSS:\t 100000 kB\n")
    assert handler_module.peak_memory_mb(str(status)) == 128
    status.write_text("Name:\tpython\nVmHWM:\t lots kB\n")
    assert handler_module.peak_memory_mb(str(status)) is None
    status.write_text("Name:\tpython\n")
    assert handler_module.peak_memory_mb(str(status)) is None
    assert handler_module.peak_memory_mb(str(tmp_path / "missing")) is None
