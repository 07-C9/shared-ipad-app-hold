# ABOUTME: Tests for the Shared iPad release logic: EA lookup by name, paged hold-group read,
# ABOUTME: due, skip, per-run limit and rotation, dry run, PATCH body, read-back, reconcile.
from datetime import UTC, datetime, timedelta
from urllib.parse import parse_qs, urlsplit

import pytest

from jamf_automations.jamf import TIMEOUT_SECONDS, TOKEN_TIMEOUT_SECONDS, HttpError, JamfClient
from jamf_automations.shared_ipad_release.history import (
    CALL_SECONDS,
    HistoryError,
    Notified,
    RunState,
    SeenRecord,
    SendRecord,
    SendRows,
    Tracked,
    by_family,
    next_record,
)
from jamf_automations.shared_ipad_release.release import (
    COUNT_NAMES,
    DEVICE_RESERVE_SECONDS,
    JAMF_DEADLINE_SECONDS,
    MAX_UNANSWERED_SENDS,
    RELEASED,
    RUN_DEADLINE_SECONDS,
    WRITE_TIMEOUT_SECONDS,
    Config,
    JamfError,
    Member,
    Summary,
    command_time,
    held_members,
    log_needing,
    read_command_lists,
    resolve_ea_id,
    set_released,
    setup_history,
)
from jamf_automations.shared_ipad_release.release import run_release as job_run_release

NOW = datetime(2026, 11, 18, 20, 0, 0, tzinfo=UTC)
EA = "Shared iPad App Release"
EA_ID = "7"


def config(**kw):
    base = {
        "hold_group_id": "4321",
        "ea_name": EA,
        "ea_id": None,
        "release_after": timedelta(minutes=10),
        "overdue_after": timedelta(minutes=30),
        "writes": False,
        "max_releases": 10,
    }
    base.update(kw)
    return Config(**base)


# For device(): a key Jamf does not send.
ABSENT = object()


def device(
    dev_id,
    *,
    enrolled="2026-11-18T19:40:00.123Z",
    shared=True,
    value=None,
    where="top",
    serial="TESTSERIAL01",
    asset_tag="10000000000001",
    name="Cart 3 iPad 12",
    awaiting=False,
):
    """One /v2/mobile-devices/detail result, with the release EA where Jamf might put it.

    As Jamf shows an iPad whose setup has finished, unless told otherwise: not awaiting
    configuration.
    """
    general = {
        "sharedIpad": shared,
        "lastEnrolledDate": enrolled,
        "extensionAttributes": [],
        "assetTag": asset_tag,
        "displayName": name,
    }
    if awaiting is not ABSENT:
        general["awaitingConfiguration"] = awaiting
    hardware = {"serialNumber": serial}
    rec = {"mobileDeviceId": dev_id, "deviceType": "iOS", "general": general, "hardware": hardware}
    if value is not None:
        ea = {"id": EA_ID, "name": EA, "type": "STRING", "value": value}
        if where == "top":
            rec["extensionAttributes"] = [ea]
        else:
            general["extensionAttributes"] = [ea]
    return rec


def enrolled_of(dev):
    """The enrollment time of a device() record, to the second; None when it has none."""
    text = dev["general"].get("lastEnrolledDate")
    if not isinstance(text, str):
        return None
    return datetime.strptime(text[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=UTC)


# The completed and failed management commands FakeJamf lists for an iPad unless told
# otherwise; the job counts the completed ones dated since its enrollment.
COMMANDS = (40, 0)
# How long after an iPad's enrollment FakeJamf dates its DeviceConfigured, and its other commands.
CONFIGURED_AFTER, COMMANDS_AFTER = timedelta(seconds=60), timedelta(seconds=30)
HISTORY_PATH = "/JSSResource/mobiledevicehistory/id/"


def command_lists(completed, failed, pending=1, *, at, configured=None, old=0):
    """A management history reply: this many completed commands at this time, the first of
    them the DeviceConfigured when it has a time, then this many dated a day earlier, and
    failed and pending ones."""
    done = [{"name": "Settings", "date_time_completed_epoch": ms(at)} for _ in range(completed)]
    if configured is not None and done:
        done[0] = {"name": "DeviceConfigured", "date_time_completed_epoch": ms(configured)}
    done += [
        {"name": "Profile List", "date_time_completed_epoch": ms(at - timedelta(days=1))}
        for _ in range(old)
    ]
    return {
        "mobile_device_history": {
            "management_commands": {
                "completed": done,
                "pending": [{"name": "Install App - Docs"}] * pending,
                "failed": [
                    {"name": "Install App - Keynote", "date_time_failed_epoch": ms(at)}
                    for _ in range(failed)
                ],
            }
        }
    }


class FakeJamf:
    """Stands in for JamfClient.request: answers the EA list, the hold-group pages, the PATCH,
    the per-device read-back and the management history, and records every call."""

    def __init__(self, members, *, eas=None, page_size=100, total=None, outside=()):
        self.members = {m["mobileDeviceId"]: m for m in members}
        # Devices Jamf has that are not in the hold group: only a read by id returns them.
        self.outside = {m["mobileDeviceId"]: m for m in outside}
        self.order = [m["mobileDeviceId"] for m in members]
        self.eas = [{"id": EA_ID, "name": EA, "dataType": "STRING"}] if eas is None else eas
        self.page_size = page_size
        self.total = total
        self.calls = []
        self.patch_errors = {}  # device id -> HttpError
        self.ignore_patch = set()  # device ids whose PATCH "succeeds" but does not stick
        self.timeouts = []  # (method, timeout) for every call that passed one
        self.commands = {}  # device id -> (completed, failed) management commands
        # device id -> when its DeviceConfigured completed (None: there is none); unless set,
        # CONFIGURED_AFTER its enrollment
        self.configured = {}
        self.old = {}  # device id -> completed commands dated a day before its enrollment
        self.history_errors = {}  # device id -> the error its management history read raises
        self.history_replies = {}  # device id -> a reply in place of its command lists

    def __call__(self, method, path, body=None, *, timeout=None, not_found_ok=True):
        self.calls.append((method, path, body))
        if timeout is not None:
            self.timeouts.append((method, timeout))
        url = urlsplit(path)
        q = parse_qs(url.query)
        if url.path == "/api/v1/mobile-device-extension-attributes":
            name = q["filter"][0].split("==", 1)[1].strip('"')
            hits = [e for e in self.eas if e["name"] == name]
            return {"totalCount": len(hits), "results": hits}
        if url.path == "/api/v2/mobile-devices/detail":
            flt = q["filter"][0]
            known = {**self.outside, **self.members}
            if flt.startswith("mobileDeviceId=in=("):
                ids = flt.removeprefix("mobileDeviceId=in=(").removesuffix(")").split(",")
                hit = [known[i] for i in ids if i in known]
                return {"totalCount": len(hit), "results": hit}
            if flt.startswith("mobileDeviceId=="):
                dev_id = flt.split("==", 1)[1].strip('"')
                hit = [known[dev_id]] if dev_id in known else []
                return {"totalCount": len(hit), "results": hit}
            page, size = int(q["page"][0]), int(q["page-size"][0])
            ids = self.order[page * size : (page + 1) * size]
            total = len(self.order) if self.total is None else self.total
            return {"totalCount": total, "results": [self.members[i] for i in ids]}
        if method == "GET" and url.path.startswith(HISTORY_PATH):
            dev_id = url.path.removeprefix(HISTORY_PATH).split("/")[0]
            assert url.path == f"{HISTORY_PATH}{dev_id}/subset/ManagementCommands"
            if dev_id in self.history_errors:
                raise self.history_errors[dev_id]
            if dev_id in self.history_replies:
                return self.history_replies[dev_id]
            if dev_id not in self.members and dev_id not in self.outside:
                return None  # a 404
            enrolled = enrolled_of({**self.outside, **self.members}[dev_id]) or NOW
            # An enrollment time at the end of the calendar leaves no room after it.
            enrolled = min(enrolled, datetime(9000, 1, 1, tzinfo=UTC))
            return command_lists(
                *self.commands.get(dev_id, COMMANDS),
                at=enrolled + COMMANDS_AFTER,
                configured=self.configured.get(dev_id, enrolled + CONFIGURED_AFTER),
                old=self.old.get(dev_id, 0),
            )
        if method == "PATCH" and url.path.startswith("/api/v2/mobile-devices/"):
            dev_id = url.path.rsplit("/", 1)[1]
            if dev_id in self.patch_errors:
                raise self.patch_errors[dev_id]
            if dev_id not in self.members:
                if not_found_ok:
                    return None
                raise HttpError("PATCH failed: HTTP 404", status=404)
            if dev_id not in self.ignore_patch:
                rec = self.members[dev_id]
                value = body["updatedExtensionAttributes"][0]["value"]
                rec["extensionAttributes"] = [
                    {"id": EA_ID, "name": EA, "type": "STRING", "value": value}
                ]
            return {"id": dev_id}
        raise AssertionError(f"unexpected call {method} {path}")

    def patches(self):
        return [c for c in self.calls if c[0] == "PATCH"]

    def history_reads(self):
        """The ids whose management history was read, in order."""
        return [
            c[1].removeprefix(HISTORY_PATH).split("/")[0]
            for c in self.calls
            if c[1].startswith(HISTORY_PATH)
        ]


def logs():
    lines = []
    return lines, lines.append


def assert_no_device_details(lines):
    """Every line but overdue and released_early carries Jamf ids only: no serial, asset_tag or
    device name. Those two name the iPad by serial and asset_tag, never by device name."""
    for line in lines:
        if line.get("event") in ("overdue", "released_early"):
            assert "Cart 3" not in str(line) and "name" not in line, line
            continue
        text = str(line)
        for word in ("serial", "asset_tag", "name", "TESTSERIAL", "10000000000001", "Cart 3"):
            assert word not in text, (word, line)


def is_read_back(method, path):
    """True for the one-device detail read the job does after a PATCH."""
    flt = parse_qs(urlsplit(path).query).get("filter", [""])[0]
    return method == "GET" and flt.startswith("mobileDeviceId==")


# EA lookup


def test_ea_id_is_resolved_by_exact_name():
    t = FakeJamf([])
    assert resolve_ea_id(t, EA) == EA_ID
    method, path, body = t.calls[0]
    url = urlsplit(path)
    assert (method, url.path, body) == ("GET", "/api/v1/mobile-device-extension-attributes", None)
    assert parse_qs(url.query)["filter"] == ['name=="Shared iPad App Release"']


def test_missing_ea_is_an_error():
    with pytest.raises(JamfError, match="no mobile device extension attribute named"):
        resolve_ea_id(FakeJamf([], eas=[]), EA)


def test_two_eas_with_the_name_is_an_error():
    eas = [{"id": "7", "name": EA}, {"id": "8", "name": EA}]
    with pytest.raises(JamfError, match="2 mobile device extension attributes"):
        resolve_ea_id(FakeJamf([], eas=eas), EA)


def test_a_configured_ea_id_must_match_the_name():
    assert resolve_ea_id(FakeJamf([]), EA, expected_id="7") == "7"
    with pytest.raises(JamfError, match="EA_ID 9 does not match"):
        resolve_ea_id(FakeJamf([]), EA, expected_id="9")


def test_ea_list_404_is_an_error():
    with pytest.raises(JamfError, match="404"):
        resolve_ea_id(lambda *a, **k: None, EA)


@pytest.mark.parametrize("name", ["", 'bad"name', "bad\\name", "x" * 256])
def test_an_ea_name_that_could_change_the_filter_is_refused(name):
    with pytest.raises(ValueError, match="EA name"):
        resolve_ea_id(FakeJamf([]), name)


# Hold-group read


def test_members_are_read_from_device_detail_filtered_by_group_with_both_sections():
    t = FakeJamf([device("5512", value=[]), device("5523", value=["Released"], where="general")])
    got = held_members(t, "4321", EA_ID, EA)
    assert got == [
        Member(
            "5512",
            True,
            datetime(2026, 11, 18, 19, 40, 0, 123000, tzinfo=UTC),
            (),
            serial="TESTSERIAL01",
            asset_tag="10000000000001",
            awaiting_configuration=False,
        ),
        Member(
            "5523",
            True,
            datetime(2026, 11, 18, 19, 40, 0, 123000, tzinfo=UTC),
            (RELEASED,),
            serial="TESTSERIAL01",
            asset_tag="10000000000001",
            awaiting_configuration=False,
        ),
    ]
    method, path, _ = t.calls[0]
    url = urlsplit(path)
    q = parse_qs(url.query)
    assert (method, url.path) == ("GET", "/api/v2/mobile-devices/detail")
    assert q["section"] == ["GENERAL", "EXTENSION_ATTRIBUTES", "HARDWARE"]
    assert q["filter"] == ['groupId=="4321"']
    assert q["page-size"] == ["100"] and q["page"] == ["0"]
    assert q["sort"] == ["mobileDeviceId:asc"]


def test_members_page_until_total_count():
    members = [device(str(5000 + i)) for i in range(205)]
    t = FakeJamf(members)
    got = held_members(t, "4321", EA_ID, EA)
    assert [m.device_id for m in got] == [str(5000 + i) for i in range(205)]
    assert [parse_qs(urlsplit(c[1]).query)["page"][0] for c in t.calls] == ["0", "1", "2"]


def test_an_ipad_joining_between_pages_does_not_list_another_twice():
    # Membership changes live: a lower id joining after page 0 shifts page 1 down by one, so
    # the last iPad of page 0 comes back first on page 1.
    members = [device(str(5100 + i)) for i in range(150)]
    t = FakeJamf(members)
    real = t.__call__

    def joins_after_page_0(method, path, body=None, **kw):
        if "page=1" in path and "5000" not in t.members:
            t.members["5000"] = device("5000")
            t.order.insert(0, "5000")
        return real(method, path, body, **kw)

    got = held_members(joins_after_page_0, "4321", EA_ID, EA)
    ids = [m.device_id for m in got]
    assert len(ids) == len(set(ids))
    assert ids[:100] == [str(5100 + i) for i in range(100)]


def test_pages_ending_before_total_count_is_an_error():
    t = FakeJamf([device("5512")], total=3)
    with pytest.raises(JamfError, match="listed 3 held devices but pages ended at 1"):
        held_members(t, "4321", EA_ID, EA)


def test_more_members_than_the_page_cap_is_an_error():
    with pytest.raises(JamfError, match="cap is 1000"):
        held_members(FakeJamf([], total=1001), "4321", EA_ID, EA)


def test_group_read_404_is_an_error_not_an_empty_group():
    with pytest.raises(JamfError, match="404"):
        held_members(lambda *a, **k: None, "4321", EA_ID, EA)


@pytest.mark.parametrize(
    ("enrolled", "expected"),
    [
        ("2026-11-18T19:40:00Z", datetime(2026, 11, 18, 19, 40, tzinfo=UTC)),
        ("2026-11-18T19:40:00.12Z", datetime(2026, 11, 18, 19, 40, 0, 120000, tzinfo=UTC)),
        ("2026-11-18T19:40:00.999Z", datetime(2026, 11, 18, 19, 40, 0, 999000, tzinfo=UTC)),
        ("", None),
        (None, None),
        ("not a date", None),
        ("2026-11-18 19:40:00", None),
        ("2026-11-18T19:40:00Z\n", None),
        ("\u0662\u0660\u0662\u0666-11-18T19:40:00Z", None),
    ],
)
def test_last_enrolled_date_parsing(enrolled, expected):
    t = FakeJamf([device("5512", enrolled=enrolled)])
    assert held_members(t, "4321", EA_ID, EA)[0].last_enrolled == expected


@pytest.mark.parametrize("device_id", ["55/12", "5512\n", "\u0665\u0665\u0661\u0662", ""])
def test_a_member_id_that_is_not_ascii_digits_is_an_error(device_id):
    with pytest.raises(JamfError, match="device id"):
        held_members(FakeJamf([device(device_id)]), "4321", EA_ID, EA)


def with_odd_record(t, record, at=1):
    """t with one more hold group record, as Jamf sent it, at this place in the group."""
    key = f"odd{len(t.order)}"
    t.members[key] = record
    t.order.insert(at, key)
    return t


ODD_RECORDS = [
    ("MARKER-ROW", "not_an_object"),
    (None, "not_an_object"),
    (7, "not_an_object"),
    (["MARKER-ROW"], "not_an_object"),
    ({"general": {"assetTag": "MARKER-TAG", "name": "MARKER NAME"}}, "no_numeric_id"),
    ({"mobileDeviceId": "55/12"}, "no_numeric_id"),
    ({"mobileDeviceId": "MARKER 12"}, "no_numeric_id"),
    ({"mobileDeviceId": None}, "no_numeric_id"),
]


@pytest.mark.parametrize(("record", "reason"), ODD_RECORDS)
def test_a_malformed_hold_group_record_is_skipped_and_reported_to_the_caller(record, reason):
    t = with_odd_record(FakeJamf([device("5512"), device("5523")]), record)
    reported = []
    got = held_members(t, "4321", EA_ID, EA, malformed=lambda *where: reported.append(where))
    assert [m.device_id for m in got] == ["5512", "5523"]
    # Why, and where Jamf listed it: the page and the row of that page.
    assert reported == [(reason, 0, 1)]


def test_a_malformed_record_on_a_later_page_is_reported_with_its_page_and_row():
    t = FakeJamf([device(str(5000 + n)) for n in range(105)])
    with_odd_record(t, "MARKER-ROW", at=103)
    reported = []
    got = held_members(t, "4321", EA_ID, EA, malformed=lambda *where: reported.append(where))
    assert [m.device_id for m in got] == [str(5000 + n) for n in range(105)]
    assert reported == [("not_an_object", 1, 3)]


@pytest.mark.parametrize("record", ["MARKER-ROW", None, ["x"]])
def test_without_a_caller_that_counts_them_a_record_that_is_no_object_is_an_error(record):
    t = with_odd_record(FakeJamf([device("5512")]), record)
    with pytest.raises(JamfError, match=r"^a held device record is not an object$"):
        held_members(t, "4321", EA_ID, EA)


@pytest.mark.parametrize("total", ["many", [3], {"n": 3}, True, False])
def test_a_total_count_that_is_no_number_fails_the_read_whoever_counts_bad_records(total):
    # Without a count the pages can't be trusted, so nothing is released.
    t = FakeJamf([device("5512")], total=total)
    with pytest.raises((ValueError, TypeError)):
        held_members(t, "4321", EA_ID, EA, malformed=lambda *where: None)


@pytest.mark.parametrize("results", ["MARKER-ROWS", {"0": device("5512")}, 7])
def test_a_page_whose_results_are_no_list_is_an_error(results):
    def odd(method, path, body=None, **kw):
        return {"totalCount": 1, "results": results}

    with pytest.raises(JamfError, match=r"^hold group page 0 has no list of results$"):
        held_members(odd, "4321", EA_ID, EA, malformed=lambda *where: None)


@pytest.mark.parametrize(("record", "reason"), ODD_RECORDS)
def test_a_run_skips_a_malformed_record_counts_it_and_releases_the_rest(record, reason):
    t = with_odd_record(FakeJamf([device("5512"), device("5523")]), record)
    lines, log = logs()
    s = run_release(t, config(writes=True), NOW, log)
    assert (patched_ids(t), s.released, s.failed, s.aborted) == (["5512", "5523"], 2, 0, False)
    c = s.counts()
    assert (c["HeldSeen"], c["MalformedMember"], c["Skipped"]) == (2, 1, 0)
    # Where it was, and nothing of what it held.
    assert [x for x in lines if x["event"] == "malformed_member"] == [
        {"event": "malformed_member", "reason": reason, "page": 0, "row": 1}
    ]
    assert "MARKER" not in str(lines)
    assert_no_device_details(lines)


def test_a_run_with_no_malformed_record_counts_none_and_the_count_follows_the_skips():
    s = run_release(FakeJamf([device("5512")]), config(writes=True), NOW, logs()[1])
    assert s.counts()["MalformedMember"] == 0
    assert COUNT_NAMES[COUNT_NAMES.index("NotSharedIpad") + 1] == "MalformedMember"


@pytest.mark.parametrize("group_id", ["32a", "4321\n", "\u0663\u0662\u0661", ""])
def test_a_group_id_that_is_not_ascii_digits_is_refused(group_id):
    with pytest.raises(ValueError, match="group id must be digits"):
        held_members(FakeJamf([device("5512")]), group_id, EA_ID, EA)


def test_ea_matched_by_name_when_id_differs():
    rec = device("5512")
    rec["extensionAttributes"] = [{"id": "99", "name": EA, "value": ["Released"]}]
    assert held_members(FakeJamf([rec]), "4321", EA_ID, EA)[0].release_value == (RELEASED,)


# PATCH body


def test_set_released_sends_the_schema_body_by_ea_name():
    t = FakeJamf([device("5512")])
    set_released(t, "5512", EA)
    assert t.calls == [
        (
            "PATCH",
            "/api/v2/mobile-devices/5512",
            {"updatedExtensionAttributes": [{"name": EA, "type": "STRING", "value": ["Released"]}]},
        )
    ]


# Runs


def test_dry_run_logs_what_it_would_release_and_writes_nothing():
    t = FakeJamf(
        [
            device("5512", enrolled="2026-11-18T19:49:00Z"),  # 11 min: due
            device("5523", enrolled="2026-11-18T19:55:00Z"),  # 5 min: waiting
        ]
    )
    lines, log = logs()
    s = run_release(t, config(), NOW, log)
    assert t.patches() == []
    assert (s.held_seen, s.due, s.would_release, s.attempted, s.released) == (2, 1, 1, 0, 0)
    assert s.not_yet_due == 1
    assert {"event": "would_release", "device_id": "5512", "minutes_since_enrolled": 11} in lines
    assert_no_device_details(lines)


def test_exactly_the_threshold_is_due():
    t = FakeJamf([device("5512", enrolled="2026-11-18T19:50:00Z")])
    assert run_release(t, config(), NOW, logs()[1]).due == 1


def test_a_future_enrollment_time_is_not_due():
    t = FakeJamf([device("5512", enrolled="2026-11-18T20:30:00Z")])
    s = run_release(t, config(), NOW, logs()[1])
    assert (s.due, s.not_yet_due) == (0, 1)


def test_live_run_patches_each_due_device_and_reads_it_back():
    t = FakeJamf([device("5512"), device("5523")])
    lines, log = logs()
    s = run_release(t, config(writes=True), NOW, log)
    assert [c[1] for c in t.patches()] == [
        "/api/v2/mobile-devices/5512",
        "/api/v2/mobile-devices/5523",
    ]
    readbacks = [
        parse_qs(urlsplit(c[1]).query)["filter"][0] for c in t.calls if is_read_back(c[0], c[1])
    ]
    assert readbacks == ['mobileDeviceId=="5512"', 'mobileDeviceId=="5523"']
    assert (s.due, s.attempted, s.released, s.failed) == (2, 2, 2, 0)
    assert {"event": "released", "device_id": "5512"} in lines


def test_a_patch_that_does_not_stick_is_a_failure_and_the_rest_still_run():
    t = FakeJamf([device("5512"), device("5523")])
    t.ignore_patch.add("5512")
    lines, log = logs()
    s = run_release(t, config(writes=True), NOW, log)
    assert (s.attempted, s.released, s.failed) == (2, 1, 1)
    assert s.attempted == s.released + s.failed
    assert {"event": "release_failed", "device_id": "5512", "reason": "read_back_mismatch"} in lines


def test_a_device_gone_at_read_back_is_a_failure():
    t = FakeJamf([device("5512")])
    real = t.__call__

    def vanish(method, path, body=None, **kw):
        if is_read_back(method, path):
            return {"totalCount": 0, "results": []}
        return real(method, path, body, **kw)

    s = run_release(vanish, config(writes=True), NOW, logs()[1])
    assert (s.attempted, s.released, s.failed) == (1, 0, 1)


@pytest.mark.parametrize("status", [400, 404, 409, 422, 500])
def test_a_per_device_refusal_counts_failed_and_the_run_goes_on(status):
    t = FakeJamf([device("5512"), device("5523")])
    t.patch_errors["5512"] = HttpError(f"PATCH failed: HTTP {status}", status=status)
    lines, log = logs()
    s = run_release(t, config(writes=True), NOW, log)
    assert (s.attempted, s.released, s.failed, s.aborted) == (2, 1, 1, False)
    assert {"event": "release_failed", "device_id": "5512", "reason": f"http_{status}"} in lines


def test_a_patch_answered_with_an_empty_2xx_is_read_back_and_counted_released():
    # The client returns None for an empty 2xx body; a 404 on the write raises instead
    # (set_released passes not_found_ok=False), so None here means Jamf answered.
    t = FakeJamf([device("5512")])
    real = t.__call__

    def empty(method, path, body=None, **kw):
        if method == "PATCH":
            real(method, path, body, **kw)
            return None
        return real(method, path, body, **kw)

    s = run_release(empty, config(writes=True), NOW, logs()[1])
    assert (s.attempted, s.released, s.failed) == (1, 1, 0)


def test_the_release_write_asks_the_client_to_raise_on_404():
    seen = []

    def record(method, path, body=None, **kw):
        seen.append(kw)
        return {}

    set_released(record, "5512", EA)
    assert seen == [{"timeout": WRITE_TIMEOUT_SECONDS, "not_found_ok": False}]


@pytest.mark.parametrize("status", [401, 403, 429, 502, 503, 504])
def test_a_jamf_wide_failure_stops_writing_and_marks_the_run_aborted(status):
    t = FakeJamf([device("5512"), device("5523")])
    t.patch_errors["5512"] = HttpError("PATCH failed", status=status)
    s = run_release(t, config(writes=True), NOW, logs()[1])
    assert len(t.patches()) == 1
    assert (s.attempted, s.released, s.failed, s.aborted) == (1, 0, 1, True)
    assert isinstance(s.abort_error, HttpError)


def test_a_token_failure_past_the_deadline_is_deferred_not_failed():
    t = FakeJamf([device("5512"), device("5523")])
    t.patch_errors["5512"] = HttpError(
        "token request not sent", status=None, deadline_reached=True, token_failure=True
    )
    s = run_release(t, config(writes=True), NOW, logs()[1])
    assert (s.attempted, s.failed, s.deferred, s.aborted) == (0, 0, 2, False)


def test_the_unanswered_limit_is_the_highest_per_run_limit_allowed():
    # A per-run limit above it would let the unanswered limit bind again without anyone seeing.
    assert MAX_UNANSWERED_SENDS == 10


@pytest.mark.parametrize("status", [400, 500])
def test_a_token_refused_with_a_per_device_status_still_stops_the_run(status):
    # The token is Jamf-wide: every later device would ask for a token again and be refused.
    t = FakeJamf([device("5512"), device("5523")])
    t.patch_errors["5512"] = HttpError(
        f"token request to /api/oauth/token failed: HTTP {status}",
        status=status,
        token_failure=True,
    )
    lines, log = logs()
    s = run_release(t, config(writes=True), NOW, log)
    assert len(t.patches()) == 1
    assert (s.attempted, s.failed, s.deferred, s.aborted) == (1, 1, 1, True)
    assert {"event": "release_failed", "device_id": "5512", "reason": "token_failed"} in lines


def aged(dev_id, minutes_before_now):
    """A held device that enrolled this many minutes before NOW."""
    at = (NOW - timedelta(minutes=minutes_before_now)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    return device(dev_id, enrolled=at)


def patched_ids(t):
    return [p[1].rsplit("/", 1)[-1] for p in t.patches()]


def test_more_due_than_the_per_run_limit_sends_the_longest_waiting_and_defers_the_rest():
    t = FakeJamf([aged("5001", 12), aged("5002", 20), aged("5003", 15)])
    lines, log = logs()
    s = run_release(t, config(writes=True, max_releases=2), NOW, log)
    assert patched_ids(t) == ["5002", "5003"]
    assert (s.due, s.released, s.deferred) == (3, 2, 1)
    assert {"event": "release_deferred", "device_id": "5001", "reason": "per_run_limit"} in lines


def test_a_preview_picks_the_same_ipads_as_a_live_run():
    members = [aged(str(5000 + i), 12 + 5 * i) for i in range(7)]
    preview, live = FakeJamf(members), FakeJamf(members)
    lines, log = logs()
    run_release(preview, config(writes=False, max_releases=3), NOW, log)
    run_release(live, config(writes=True, max_releases=3), NOW, logs()[1])
    assert preview.patches() == []
    picked = [x["device_id"] for x in lines if x["event"] == "would_release"]
    assert picked == patched_ids(live)
    assert sum(x.get("reason") == "per_run_limit" for x in lines) == 4


def test_writes_jamf_refuses_do_not_use_up_the_per_run_limit():
    # Ten long-held iPads Jamf refuses every run sit at the front of the line; the run still
    # sends ten writes Jamf takes, so stuck iPads can't hold the slots a cart needs.
    stuck = [aged(str(5000 + i), 300) for i in range(10)]
    cart = [aged(str(6000 + i), 12) for i in range(12)]
    t = FakeJamf(stuck + cart)
    for m in stuck:
        t.patch_errors[m["mobileDeviceId"]] = HttpError("PATCH failed: HTTP 422", status=422)
    lines, log = logs()
    s = run_release(t, config(writes=True, max_releases=10), NOW, log)
    accepted = [i for i in patched_ids(t) if i.startswith("6")]
    assert (len(accepted), s.failed, s.released, s.deferred) == (10, 10, 10, 2)
    assert {"event": "release_deferred", "device_id": "6011", "reason": "per_run_limit"} in lines


def test_ipads_that_enrolled_in_the_same_minute_as_stuck_ones_are_still_sent():
    # Same enrollment minute, stuck ones on the lowest Jamf ids: the rest still go out this run.
    t = FakeJamf([aged(str(5000 + i), 20) for i in range(30)])
    for i in range(10):
        t.patch_errors[str(5000 + i)] = HttpError("PATCH failed: HTTP 500", status=500)
    s = run_release(t, config(writes=True, max_releases=10), NOW, logs()[1])
    assert (s.failed, s.released, s.deferred) == (10, 10, 10)


def test_with_more_due_than_the_limit_a_run_sends_the_longest_waiting():
    # The newest are deferred and are the next ones out as the oldest leave the hold group, so no
    # window of iPads is left behind.
    ids = [aged(str(5000 + i), 10 + i) for i in range(12)]
    t = FakeJamf(ids)
    s = run_release(t, config(writes=True, max_releases=10), NOW, logs()[1])
    assert patched_ids(t) == [str(5000 + i) for i in range(11, 1, -1)]
    assert s.deferred == 2


def test_a_cart_of_unanswered_writes_sends_the_per_run_limit_before_the_unanswered_limit():
    # Jamf answers no release write within the wait (canary), so every send is
    # unanswered; at the default per-run limit of 10 a run must still send all 10.
    t = FakeJamf([aged(str(5000 + i), 20 + i) for i in range(30)])
    for i in range(30):
        t.patch_errors[str(5000 + i)] = HttpError("PATCH failed: TimeoutError", no_reply=True)
    lines, log = logs()
    s = run_release(t, config(writes=True, max_releases=10), NOW, log)
    assert (len(t.patches()), s.sent, s.deferred) == (10, 10, 20)
    reasons = [x.get("reason") for x in lines if x["event"] == "release_deferred"]
    assert reasons == ["per_run_limit"] * 20


def test_already_released_missing_date_and_not_shared_are_skipped_never_patched():
    t = FakeJamf(
        [
            device("5501", value=["Released"]),
            device("5502", enrolled=""),
            device("5503", shared=False),
            device("5504", shared=None),
            device("5505"),
        ]
    )
    lines, log = logs()
    s = run_release(t, config(writes=True), NOW, log)
    assert [c[1] for c in t.patches()] == ["/api/v2/mobile-devices/5505"]
    assert (s.already_released, s.missing_enrolled_date, s.not_shared_ipad) == (1, 1, 2)
    assert s.skipped == 4
    assert {"event": "skipped", "device_id": "5502", "reason": "missing_enrolled_date"} in lines
    assert {"event": "skipped", "device_id": "5503", "reason": "not_shared_ipad"} in lines
    assert {"event": "skipped", "device_id": "5501", "reason": "already_released"} in lines


def test_not_shared_wins_over_every_other_reason():
    t = FakeJamf([device("5503", shared=False, enrolled="", value=["Released"])])
    s = run_release(t, config(writes=True), NOW, logs()[1])
    assert (s.not_shared_ipad, s.already_released, s.missing_enrolled_date) == (1, 0, 0)


def test_released_only_counts_an_exact_single_value():
    t = FakeJamf([device("5501", value=["released"]), device("5502", value=["Released", "x"])])
    s = run_release(t, config(writes=False), NOW, logs()[1])
    assert (s.already_released, s.would_release) == (0, 2)


def test_an_empty_hold_group_is_a_clean_run():
    s = run_release(FakeJamf([]), config(writes=True), NOW, logs()[1])
    assert (s.held_seen, s.due, s.attempted) == (0, 0, 0)
    assert not s.aborted


def test_a_configured_ea_id_is_checked_once_per_run():
    t = FakeJamf([device("5512")])
    run_release(t, config(ea_id="7"), NOW, logs()[1])
    assert sum("extension-attributes" in c[1] for c in t.calls) == 1
    with pytest.raises(JamfError, match="does not match"):
        run_release(FakeJamf([]), config(ea_id="8"), NOW, logs()[1])


def test_counts_map_to_every_metric_name():
    s = run_release(FakeJamf([device("5512")]), config(writes=True), NOW, logs()[1])
    counts = s.counts()
    assert tuple(counts) == COUNT_NAMES
    assert counts["Released"] == 1 and counts["WritesEnabled"] == 1
    assert counts["Skipped"] == 0 and counts["Aborted"] == 0
    assert "RunCompleted" not in COUNT_NAMES


# Send and confirm: Jamf completes a release write minutes after it stops answering
# (canary: the value landed about 2 min 40 s and 2 min 50 s after a 30 s client timeout).
def test_a_patch_with_no_reply_counts_sent_not_failed_and_the_run_goes_on():
    t = FakeJamf([device("5512"), device("5523")])
    t.patch_errors["5512"] = HttpError("PATCH failed: TimeoutError", status=None, no_reply=True)
    lines, log = logs()
    s = run_release(t, config(writes=True), NOW, log)
    assert len(t.patches()) == 2
    assert (s.attempted, s.released, s.sent, s.failed, s.aborted) == (2, 1, 1, 0, False)
    assert s.attempted == s.released + s.failed + s.sent
    assert {"event": "release_sent", "device_id": "5512", "reason": "no_reply"} in lines
    assert not any(is_read_back(c[0], c[1]) and "5512" in c[1] for c in t.calls)


def test_the_release_patch_waits_only_the_short_write_timeout():
    t = FakeJamf([device("5512")])
    run_release(t, config(writes=True), NOW, logs()[1])
    # The PATCH and its read-back both wait the short time; the group read waits the default.
    assert t.timeouts == [("PATCH", WRITE_TIMEOUT_SECONDS), ("GET", WRITE_TIMEOUT_SECONDS)]
    assert WRITE_TIMEOUT_SECONDS < 30


def test_a_read_back_with_no_reply_counts_sent_and_the_run_goes_on():
    t = FakeJamf([device("5512"), device("5523")])
    real = t.__call__

    def slow_read(method, path, body=None, **kw):
        if is_read_back(method, path) and "5512" in path:
            t.calls.append((method, path, body))
            raise HttpError("GET failed: TimeoutError", status=None, no_reply=True)
        return real(method, path, body, **kw)

    lines, log = logs()
    s = run_release(slow_read, config(writes=True), NOW, log)
    assert (s.attempted, s.released, s.sent, s.failed, s.aborted) == (2, 1, 1, 0, False)
    assert s.attempted == s.released + s.failed + s.sent
    assert {
        "event": "release_sent",
        "device_id": "5512",
        "reason": "read_back_no_response",
    } in lines


def test_a_read_back_with_no_reply_uses_up_the_unanswered_budget():
    ids = [str(5000 + i) for i in range(MAX_UNANSWERED_SENDS + 1)]
    t = FakeJamf([device(i) for i in ids])
    real = t.__call__

    def slow_read(method, path, body=None, **kw):
        if is_read_back(method, path):
            t.calls.append((method, path, body))
            raise HttpError("GET failed: TimeoutError", status=None, no_reply=True)
        return real(method, path, body, **kw)

    lines, log = logs()
    # The backstop can only bind above the allowed per-run limit, which run_release itself takes.
    s = run_release(slow_read, config(writes=True, max_releases=25), NOW, log)
    assert (s.sent, s.deferred, s.failed) == (MAX_UNANSWERED_SENDS, 1, 0)
    assert {
        "event": "release_deferred",
        "device_id": ids[-1],
        "reason": "unanswered_limit",
    } in lines


def test_the_run_deadline_leaves_room_to_report_inside_the_function_timeout():
    # Every call starts only if it can finish by the deadline, so the run ends by it and still
    # has time to print its metrics line before the function's 180 s timeout
    # (infra/aws/release.tf, checked in test_infra).
    assert RUN_DEADLINE_SECONDS <= 180 - 10
    # The EA lookup and one hold-group page, each with its token request, always fit. Devices
    # after them start only while a full device (two tokens, write, read-back) still fits.
    assert 4 * TIMEOUT_SECONDS <= JAMF_DEADLINE_SECONDS
    assert DEVICE_RESERVE_SECONDS == 2 * TOKEN_TIMEOUT_SECONDS + 2 * WRITE_TIMEOUT_SECONDS


def test_a_device_starts_only_if_both_tokens_its_write_and_its_read_back_fit():
    # A token is fetched before every call (60 s token lifetime), so a device needs two token
    # waits and two call waits.
    t = FakeJamf([device("5512")])
    clock = [0.0]
    real = t.__call__

    def late(method, path, body=None, **kw):
        reply = real(method, path, body, **kw)
        if "/mobile-devices/detail" in path and not is_read_back(method, path):
            # The hold-group page came back with less than a device's four waits left.
            clock[0] = JAMF_DEADLINE_SECONDS - DEVICE_RESERVE_SECONDS + 1
        return reply

    lines, log = logs()
    s = run_release(late, config(writes=True), NOW, log, clock=lambda: clock[0])
    assert {"event": "release_deferred", "device_id": "5512", "reason": "out_of_time"} in lines
    assert (s.attempted, s.deferred) == (0, 1)
    assert t.patches() == []


def test_a_slow_multi_page_hold_group_read_stops_at_the_deadline_and_writes_nothing():
    # A cart re-enrolled at once (more than one page) while Jamf is slow: 80 s per page.
    ids = [str(5000 + i) for i in range(250)]
    t = FakeJamf([device(i) for i in ids])
    clock = [0.0]
    real = t.__call__
    page_starts = []

    def slow_pages(method, path, body=None, **kw):
        flt = parse_qs(urlsplit(path).query).get("filter", [""])[0]
        if flt.startswith("groupId=="):
            page_starts.append(clock[0])
            clock[0] += 80
        return real(method, path, body, **kw)

    with pytest.raises(JamfError, match="deadline"):
        run_release(slow_pages, config(writes=True), NOW, logs()[1], clock=lambda: clock[0])
    assert t.patches() == []
    assert all(st + TIMEOUT_SECONDS <= JAMF_DEADLINE_SECONDS for st in page_starts)
    assert len(page_starts) == 2


def test_the_oldest_enrollment_is_released_first():
    newer = device("5512", enrolled="2026-11-18T19:45:00.000Z")
    older = device("5523", enrolled="2026-11-18T19:20:00.000Z")
    t = FakeJamf([newer, older])
    run_release(t, config(writes=True), NOW, logs()[1])
    assert [c[1] for c in t.patches()] == [
        "/api/v2/mobile-devices/5523",
        "/api/v2/mobile-devices/5512",
    ]


def test_slow_answered_writes_stop_at_the_time_budget_and_the_rest_are_deferred():
    # Every call is answered but takes 9 s: never a timeout, so only the run deadline stops it.
    ids = [str(5000 + i) for i in range(25)]
    t = FakeJamf([device(i) for i in ids])
    clock = [0.0]
    real = t.__call__
    starts = []

    def slow(method, path, body=None, **kw):
        if method == "PATCH":
            starts.append(clock[0])
        if method == "PATCH" or is_read_back(method, path):
            clock[0] += 9
        return real(method, path, body, **kw)

    lines, log = logs()
    # run_release takes any limit; 25 (above the allowed 10) lets the deadline be what binds.
    cfg = config(writes=True, max_releases=25)
    s = run_release(slow, cfg, NOW, log, clock=lambda: clock[0])
    assert s.released + s.deferred == 25 and s.deferred > 0 and s.failed == 0
    assert all(st + DEVICE_RESERVE_SECONDS <= JAMF_DEADLINE_SECONDS for st in starts)
    assert {"event": "release_deferred", "device_id": ids[-1], "reason": "out_of_time"} in lines


def test_writes_stop_after_the_unanswered_send_limit_and_the_rest_are_deferred():
    ids = [str(5000 + i) for i in range(MAX_UNANSWERED_SENDS + 2)]
    t = FakeJamf([device(i) for i in ids])
    for i in ids:
        t.patch_errors[i] = HttpError("PATCH failed: TimeoutError", status=None, no_reply=True)
    lines, log = logs()
    # The backstop can only bind above the allowed per-run limit, which run_release itself takes.
    s = run_release(t, config(writes=True, max_releases=25), NOW, log)
    assert len(t.patches()) == MAX_UNANSWERED_SENDS
    assert (s.sent, s.deferred, s.failed, s.aborted) == (MAX_UNANSWERED_SENDS, 2, 0, False)
    assert s.attempted == s.released + s.failed + s.sent
    assert {
        "event": "release_deferred",
        "device_id": ids[-1],
        "reason": "unanswered_limit",
    } in lines


def test_a_held_device_past_the_overdue_time_is_counted_and_logged():
    late = device("5512", enrolled="2026-11-18T19:29:00.000Z")  # 31 min before NOW
    t = FakeJamf([late])
    lines, log = logs()
    s = run_release(t, config(writes=True), NOW, log)
    assert s.overdue == 1
    assert {
        "event": "overdue",
        "device_id": "5512",
        "minutes_since_enrolled": 31,
        "enrolled": "2026-11-18T19:29:00Z",
        "serial": "TESTSERIAL01",
        "asset_tag": "10000000000001",
        "run": "2026-11-18T20:00:00Z",
    } in lines
    assert s.counts()["Overdue"] == 1


def test_only_the_overdue_line_names_the_ipad_and_never_by_device_name():
    t = FakeJamf(
        [
            device("5512", enrolled="2026-11-18T19:29:00.000Z"),  # overdue, due
            device("5523", enrolled="2026-11-18T19:49:00Z"),  # due
            device("5530", enrolled="2026-11-18T19:55:00Z"),  # waiting
            device("5541", value=[RELEASED]),  # skipped
            device("5550", shared=False),  # skipped
        ]
    )
    t.ignore_patch.add("5523")
    lines, log = logs()
    run_release(t, config(writes=True), NOW, log)
    overdue = [line for line in lines if line["event"] == "overdue"]
    assert [line["device_id"] for line in overdue] == ["5512"]
    assert all("Cart 3" not in str(line) and "name" not in line for line in overdue)
    events = {line["event"] for line in lines}
    assert {"released", "release_failed", "skipped", "overdue"} <= events
    assert_no_device_details(lines)
    dry_lines, dry_log = logs()
    run_release(FakeJamf([device("5512", enrolled="2026-11-18T19:49:00Z")]), config(), NOW, dry_log)
    assert_no_device_details(dry_lines)


@pytest.mark.parametrize(
    ("serial", "asset_tag"),
    [
        (None, None),
        ("", ""),
        ("short7X", "12a4"),
        ("TESTSERIAL0123", "123456789012345678901"),  # 14 is fine; 21 digits is not
        ("testserial01", " 10000000000001"),
        ("TEST-SERIAL1", "1000000000000.1"),
        ("TESTSERIAL01\n", "10000000000001\n"),
        (12345678, 10000000000001),
        ("TESTS\u00c9RIAL01", "\uff13\uff10\uff16\uff19"),
    ],
)
def test_an_overdue_line_logs_null_for_a_serial_or_asset_tag_of_the_wrong_shape(serial, asset_tag):
    late = device("5512", enrolled="2026-11-18T19:00:00Z", serial=serial, asset_tag=asset_tag)
    lines, log = logs()
    run_release(FakeJamf([late]), config(), NOW, log)
    (line,) = [line for line in lines if line["event"] == "overdue"]
    expected_serial = "TESTSERIAL0123" if serial == "TESTSERIAL0123" else None
    assert (line["serial"], line["asset_tag"]) == (expected_serial, None)


@pytest.mark.parametrize(
    ("serial", "asset_tag"),
    [("TESTSER1", "1"), ("TESTSERIAL0123", "12345678901234567890")],
)
def test_an_overdue_line_keeps_serials_and_asset_tags_at_the_shape_limits(serial, asset_tag):
    late = device("5512", enrolled="2026-11-18T19:00:00Z", serial=serial, asset_tag=asset_tag)
    lines, log = logs()
    run_release(FakeJamf([late]), config(), NOW, log)
    (line,) = [line for line in lines if line["event"] == "overdue"]
    assert (line["serial"], line["asset_tag"]) == (serial, asset_tag)


def test_an_overdue_line_reads_a_missing_hardware_section_as_null():
    late = device("5512", enrolled="2026-11-18T19:00:00Z")
    late["hardware"] = "x"
    del late["general"]["assetTag"]
    lines, log = logs()
    run_release(FakeJamf([late]), config(), NOW, log)
    (line,) = [line for line in lines if line["event"] == "overdue"]
    assert (line["serial"], line["asset_tag"], line["enrolled"]) == (
        None,
        None,
        "2026-11-18T19:00:00Z",
    )


def test_exactly_the_overdue_time_is_overdue_and_a_minute_less_is_not():
    on_time = device("5512", enrolled="2026-11-18T19:30:00.000Z")
    early = device("5523", enrolled="2026-11-18T19:31:00.000Z")
    s = run_release(FakeJamf([on_time, early]), config(writes=False), NOW, logs()[1])
    assert s.overdue == 1


def test_overdue_is_counted_in_a_dry_run_too():
    late = device("5512", enrolled="2026-11-18T19:00:00.000Z")
    s = run_release(FakeJamf([late]), config(writes=False), NOW, logs()[1])
    assert (s.overdue, s.would_release) == (1, 1)


def test_a_member_released_but_still_held_past_the_overdue_time_is_overdue_and_not_rewritten():
    # Jamf set the value but the iPad never left the hold group: it still has no apps.
    late = device("5512", enrolled="2026-11-18T19:00:00.000Z", value=[RELEASED])
    t = FakeJamf([late])
    s = run_release(t, config(writes=True), NOW, logs()[1])
    assert (s.overdue, s.already_released, len(t.patches())) == (1, 1, 0)


def test_a_member_released_and_not_yet_overdue_is_not_overdue():
    fresh = device("5512", enrolled="2026-11-18T19:45:00.000Z", value=[RELEASED])
    s = run_release(FakeJamf([fresh]), config(writes=True), NOW, logs()[1])
    assert (s.overdue, s.already_released) == (0, 1)


def test_new_counts_have_metric_names():
    for name in ("Sent", "Deferred", "Overdue"):
        assert name in COUNT_NAMES


def test_a_write_that_never_reached_jamf_stops_the_run_and_is_never_counted_sent():
    # A connection error or a refused token: the write was never sent, so Jamf will not
    # apply it later.
    t = FakeJamf([device("5512"), device("5523")])
    real = t.__call__
    err = HttpError("failed: URLError", status=None, no_reply=False)

    def broken(method, path, body=None, **kw):
        if method == "PATCH":
            t.calls.append((method, path, body))
            raise err
        return real(method, path, body, **kw)

    lines, log = logs()
    s = run_release(broken, config(writes=True), NOW, log)
    assert (s.attempted, s.sent, s.failed, s.aborted) == (1, 0, 1, True)
    assert s.abort_error is err
    assert not any(line.get("event") == "release_sent" for line in lines)


@pytest.mark.parametrize(
    ("err", "reason", "aborts"),
    [
        (HttpError("GET failed: URLError", status=None), "read_back_not_reached", True),
        (HttpError("GET failed: HTTP 503", status=503), "read_back_http_503", True),
        (HttpError("GET failed: HTTP 401", status=401), "read_back_http_401", True),
        (HttpError("GET failed: HTTP 422", status=422), "read_back_http_422", False),
        (
            HttpError("token request failed: HTTP 400", status=400, token_failure=True),
            "read_back_token_failed",
            True,
        ),
        (
            HttpError("token request failed: HTTP 500", status=500, token_failure=True),
            "read_back_token_failed",
            True,
        ),
    ],
)
def test_a_refused_read_back_after_an_answered_write_counts_sent_never_failed(err, reason, aborts):
    # Jamf accepted the write, so the device is sent; a Jamf-wide refusal still stops the run.
    t = FakeJamf([device("5512"), device("5523")])
    real = t.__call__

    def refused(method, path, body=None, **kw):
        if is_read_back(method, path) and "5512" in path:
            raise err
        return real(method, path, body, **kw)

    lines, log = logs()
    s = run_release(refused, config(writes=True), NOW, log)
    assert (s.sent, s.failed, s.aborted) == (1, 0, aborts)
    assert s.attempted == s.released + s.failed + s.sent
    assert s.due == s.attempted + s.deferred
    assert {"event": "release_sent", "device_id": "5512", "reason": reason} in lines
    assert (s.abort_error is err) is aborts


@pytest.mark.parametrize("bad", [[], "x", {"results": "x"}, {"results": ["x"]}])
def test_an_unreadable_read_back_counts_sent_and_the_run_goes_on(bad):
    t = FakeJamf([device("5512"), device("5523")])
    real = t.__call__

    def odd(method, path, body=None, **kw):
        if is_read_back(method, path) and "5512" in path:
            t.calls.append((method, path, body))
            return bad
        return real(method, path, body, **kw)

    lines, log = logs()
    s = run_release(odd, config(writes=True), NOW, log)
    assert (s.attempted, s.released, s.sent, s.failed, s.aborted) == (2, 1, 1, 0, False)
    assert {
        "event": "release_sent",
        "device_id": "5512",
        "reason": "read_back_no_response",
    } in lines


def test_a_write_refused_at_the_deadline_is_deferred_with_the_rest_and_nothing_fails():
    t = FakeJamf([device("5512"), device("5523")])
    t.patch_errors["5512"] = HttpError(
        "PATCH not sent: run deadline reached", deadline_reached=True
    )
    lines, log = logs()
    s = run_release(t, config(writes=True), NOW, log)
    assert (s.attempted, s.sent, s.failed, s.deferred, s.aborted) == (0, 0, 0, 2, False)
    assert len(t.patches()) == 1
    assert {"event": "release_deferred", "device_id": "5523", "reason": "out_of_time"} in lines


def test_a_read_back_refused_at_the_deadline_counts_the_answered_write_as_sent():
    t = FakeJamf([device("5512")])
    real = t.__call__

    def late(method, path, body=None, **kw):
        if is_read_back(method, path):
            raise HttpError("GET not sent: run deadline reached", deadline_reached=True)
        return real(method, path, body, **kw)

    s = run_release(late, config(writes=True), NOW, logs()[1])
    assert (s.attempted, s.sent, s.failed, s.aborted) == (1, 1, 0, False)


def test_an_aborted_run_logs_every_due_device_it_did_not_try():
    t = FakeJamf([device("5512"), device("5523"), device("5530")])
    t.patch_errors["5512"] = HttpError("PATCH failed: HTTP 503", status=503)
    lines, log = logs()
    s = run_release(t, config(writes=True), NOW, log)
    assert (s.attempted, s.failed, s.deferred, s.aborted) == (1, 1, 2, True)
    assert s.due == s.attempted + s.deferred
    for dev in ("5523", "5530"):
        assert {"event": "release_deferred", "device_id": dev, "reason": "run_aborted"} in lines


@pytest.mark.parametrize(
    "eas", [{"id": EA_ID}, "x", 7, [None], ["x"], [{"id": EA_ID, "name": EA, "value": 7}]]
)
def test_a_malformed_ea_list_on_one_device_does_not_stop_the_others(eas):
    odd = device("5512")
    odd["extensionAttributes"] = eas
    t = FakeJamf([odd, device("5523")])
    s = run_release(t, config(writes=True), NOW, logs()[1])
    assert (s.held_seen, s.due, s.released) == (2, 2, 2)


def test_the_deadline_counts_from_the_start_the_caller_gives():
    # The handler starts the clock before reading its secret; run_release must use that start.
    t = FakeJamf([device("5512")])
    with pytest.raises(JamfError, match="deadline"):
        run_release(t, config(writes=True), NOW, logs()[1], clock=lambda: 1000.0, started=0.0)


@pytest.mark.parametrize("general", ["x", 7, ["x"]])
def test_a_malformed_general_section_skips_that_device_and_keeps_the_others(general):
    odd = device("5512")
    odd["general"] = general
    t = FakeJamf([odd, device("5523")])
    s = run_release(t, config(writes=True), NOW, logs()[1])
    assert (s.held_seen, s.not_shared_ipad, s.released) == (2, 1, 1)


@pytest.mark.parametrize("read_back_err", ["no_reply", "deadline_reached"])
def test_a_patch_404_is_failed_even_when_the_read_back_would_not_answer(read_back_err):
    t = FakeJamf([device("5512"), device("5523")])
    real = t.__call__
    read_backs = []

    def gone_then_slow(method, path, body=None, **kw):
        if method == "PATCH" and path.endswith("/5512"):
            t.calls.append((method, path, body))
            raise HttpError("PATCH failed: HTTP 404", status=404)
        if is_read_back(method, path) and "5512" in path:
            read_backs.append(path)
            raise HttpError("GET failed", **{read_back_err: True})
        return real(method, path, body, **kw)

    lines, log = logs()
    s = run_release(gone_then_slow, config(writes=True), NOW, log)
    assert (s.attempted, s.released, s.sent, s.failed) == (2, 1, 0, 1)
    assert {"event": "release_failed", "device_id": "5512", "reason": "http_404"} in lines
    assert read_backs == []


class _Reply:
    def __init__(self, status, text):
        self.status, self._text = status, text

    def read(self, size=-1):
        data = self._text.encode()
        chunk, self._text = (
            (data, "")
            if size < 0
            else (data[:size].decode("utf-8", "ignore"), data[size:].decode("utf-8", "ignore"))
        )
        return chunk.encode()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _real_client(read_back_status, read_back_text):
    """A real JamfClient whose opener answers like Jamf for one held device; the PATCH is
    answered 204 with no body and the read-back as given."""
    import json
    import urllib.error
    from io import BytesIO

    rec = device("5512")

    def opener(req, timeout):
        url = urlsplit(req.full_url)
        q = parse_qs(url.query)
        if url.path == "/api/oauth/token":
            return _Reply(200, json.dumps({"access_token": "t" * 40, "expires_in": 1200}))
        if url.path == "/api/v1/mobile-device-extension-attributes":
            body = {"totalCount": 1, "results": [{"id": EA_ID, "name": EA}]}
            return _Reply(200, json.dumps(body))
        if url.path == "/api/v2/mobile-devices/detail":
            if q["filter"][0].startswith("mobileDeviceId=="):
                if read_back_status >= 400:
                    raise urllib.error.HTTPError(
                        req.full_url, read_back_status, "x", {}, BytesIO(b"")
                    )
                return _Reply(read_back_status, read_back_text)
            return _Reply(200, json.dumps({"totalCount": 1, "results": [rec]}))
        if req.get_method() == "PATCH":
            return _Reply(204, "")
        raise AssertionError(req.full_url)

    creds = {"client_id": "i", "client_secret": "s"}
    return JamfClient("https://jamf.example.org", creds, open_url=opener).request


@pytest.mark.parametrize(
    ("status", "text", "reason"),
    [
        (404, "", "read_back_http_404"),
        (204, "", "read_back_no_response"),
        (200, "", "read_back_no_response"),
    ],
)
def test_a_read_back_answered_404_or_empty_after_an_accepted_write_is_sent(status, text, reason):
    lines, log = logs()
    s = run_release(_real_client(status, text), config(writes=True), NOW, log)
    assert (s.attempted, s.released, s.sent, s.failed, s.aborted) == (1, 0, 1, 0, False)
    assert {"event": "release_sent", "device_id": "5512", "reason": reason} in lines


def test_a_read_back_listing_no_such_device_through_the_real_client_is_still_failed():
    lines, log = logs()
    s = run_release(
        _real_client(200, '{"totalCount": 0, "results": []}'), config(writes=True), NOW, log
    )
    assert (s.sent, s.failed) == (0, 1)
    assert {
        "event": "release_failed",
        "device_id": "5512",
        "reason": "read_back_mismatch",
    } in lines


@pytest.mark.parametrize(
    ("failing_token", "sent", "failed"),
    [
        (3, 0, 1),  # the PATCH's own token: nothing was sent, so the write failed
        (4, 1, 0),  # the read-back's token: Jamf already accepted the write, so it is sent
    ],
)
def test_a_token_renewal_with_no_reply_stops_the_run_on_the_write_or_the_read_back(
    failing_token, sent, failed
):
    # A token endpoint that does not answer is a Jamf-wide failure: the run stops either way
    # (the errors alarm reports it). Tokens here last 30 s, inside the 60 s renewal window, so
    # every call fetches one: EA lookup (1), hold group (2), PATCH (3), read-back (4).
    import json

    rec = device("5512")
    tokens = [0]

    def opener(req, timeout):
        url = urlsplit(req.full_url)
        if url.path == "/api/oauth/token":
            tokens[0] += 1
            if tokens[0] == failing_token:
                raise TimeoutError("timed out")
            return _Reply(200, json.dumps({"access_token": "t" * 40, "expires_in": 30}))
        if url.path == "/api/v1/mobile-device-extension-attributes":
            return _Reply(
                200, json.dumps({"totalCount": 1, "results": [{"id": EA_ID, "name": EA}]})
            )
        if url.path == "/api/v2/mobile-devices/detail":
            return _Reply(200, json.dumps({"totalCount": 1, "results": [rec]}))
        if req.get_method() == "PATCH":
            return _Reply(204, "")
        raise AssertionError(req.full_url)

    creds = {"client_id": "i", "client_secret": "s"}
    transport = JamfClient("https://jamf.example.org", creds, open_url=opener).request
    s = run_release(transport, config(writes=True), NOW, logs()[1])
    assert tokens[0] == failing_token
    assert (s.attempted, s.sent, s.failed, s.aborted) == (1, sent, failed, True)
    assert isinstance(s.abort_error, HttpError)
    assert s.abort_error.no_reply is False


def test_a_run_stops_sending_after_twice_the_per_run_limit_in_refusals():
    # Jamf answers HTTP 500 to every write: refusals don't use up the limit, but a run stops after
    # twice the limit in refusals, so a Jamf refusing every write gets twice the limit in writes.
    t = FakeJamf([aged(str(5000 + i), 20) for i in range(30)])
    for i in range(30):
        t.patch_errors[str(5000 + i)] = HttpError("PATCH failed: HTTP 500", status=500)
    lines, log = logs()
    s = run_release(t, config(writes=True, max_releases=10), NOW, log)
    assert (len(t.patches()), s.failed, s.deferred) == (20, 20, 10)
    reasons = {x.get("reason") for x in lines if x["event"] == "release_deferred"}
    assert reasons == {"refusal_limit"}


def test_ipads_enrolled_in_the_same_minute_go_in_numeric_jamf_id_order():
    t = FakeJamf([aged("1000", 20), aged("999", 20)])
    run_release(t, config(writes=True), NOW, logs()[1])
    assert patched_ids(t) == ["999", "1000"]


# Send history


class FakeHistory:
    """In-memory History: records every write, and can fail its loads or its writes."""

    def __init__(
        self,
        rows=None,
        *,
        fail_load=False,
        fail_record=False,
        seen=None,
        last_run=None,
        tracked=(),
        fail_state=False,
        fail_save=(),
        settled=False,
        marks=None,
        fail_notified=False,
        other_shape=None,
    ):
        self.rows = dict(rows or {})
        # By kind of row ("send", "seen", "mark"), the iPads whose own row of that kind is
        # stored in another shape than the job writes.
        self.other_shape = {k: set(v) for k, v in (other_shape or {}).items()}
        self.fail_load = fail_load
        self.fail_record = fail_record
        self.recorded = []
        self.seen = dict(seen or {})
        self.last_run = last_run
        self.tracked = tuple(tracked)
        self.fail_state = fail_state
        self.fail_save = set(fail_save)  # names of the state writes that fail
        self.state_loads = []  # the ids each load_state call asked for
        self.saved = []  # every state write that succeeded, in order
        # Seeded with one enrollment and its statuses per iPad; kept by family, as the store.
        self.marks = {d: by_family(*mark) for d, mark in (marks or {}).items()}
        self.fail_notified = fail_notified
        self.notified_loads = []  # the ids each load_notified call asked for
        self.settled = settled

    def settle(self, t):
        """Add, once, the row the last good run would have left for each iPad of t that has
        none: its enrollment time accepted, seen held, read with its setup finished, and its
        management command count taken as t has them."""
        self.settled = False
        for dev_id, dev in {**t.outside, **t.members}.items():
            enrolled = dev["general"].get("lastEnrolledDate")
            if dev_id not in self.seen and isinstance(enrolled, str) and self.last_run:
                at = self.last_run
                count = str(t.commands.get(dev_id, COMMANDS)[0])
                done = t.configured.get(dev_id, enrolled_of(dev) + CONFIGURED_AFTER)
                self.seen[dev_id] = SeenRecord(
                    enrolled[:19] + "Z",
                    "",
                    "",
                    "",
                    at,
                    "",
                    "" if done is None else iso(done),
                    "",
                    count,
                    "",
                    "" if done is None else iso(done + rel_const("SETTLE_AFTER_SETUP")),
                )

    def load(self, device_ids):
        if self.fail_load:
            raise HistoryError("ProvisionedThroughputExceededException")
        unread = self._unread("send", device_ids)
        return SendRows(
            {d: self.rows[d] for d in device_ids if d in self.rows and d not in unread}, unread
        )

    def _unread(self, kind, device_ids):
        return frozenset(self.other_shape.get(kind, set()) & set(device_ids))

    def load_state(self, device_ids):
        self.state_loads.append(list(device_ids))
        if self.fail_state:
            raise HistoryError("InternalServerError")
        unread = self._unread("seen", device_ids)
        seen = {d: self.seen[d] for d in device_ids if d in self.seen and d not in unread}
        return RunState(seen, self.last_run, self.tracked, unread)

    def _save(self, name, *what):
        if name in self.fail_save:
            raise HistoryError("AccessDeniedException")
        self.saved.append((name, *what))

    def save_seen(self, device_id, record):
        self._save("save_seen", device_id, record)
        self.seen[device_id] = record

    def save_tracked(self, items):
        self._save("save_tracked", tuple(items))
        self.tracked = tuple(items)

    def save_last_run(self, at):
        self._save("save_last_run", at)
        self.last_run = at

    def load_notified(self, device_ids):
        self.notified_loads.append(list(device_ids))
        if self.fail_notified:
            raise HistoryError("ProvisionedThroughputExceededException")
        unread = self._unread("mark", device_ids)
        marks = {d: self.marks[d] for d in device_ids if d in self.marks and d not in unread}
        return Notified(marks, {}, {}, unread)

    def mark_notified(self, device_id, mark, at):
        self.marks[device_id] = {f: (key, frozenset(said)) for f, (key, said) in mark.items()}

    def save_singles(self, sent, lists):
        pass

    def record(self, device_id, enrolled, outcome, at, previous):
        if self.fail_record:
            raise HistoryError("AccessDeniedException")
        new = next_record(previous, enrolled, outcome, at)
        self.rows[device_id] = new
        self.recorded.append((device_id, outcome))
        return new


def enrolled_at(minutes_before_now):
    return (NOW - timedelta(minutes=minutes_before_now)).strftime("%Y-%m-%dT%H:%M:%SZ")


def after_outage(rows=None, **kw):
    """A history whose last good run started six hours before NOW and saw every iPad Jamf has
    held, accepted its enrollment time and read its setup finished (run_release below adds
    those rows): the tests of send order, send rows and overdue statuses are about iPads whose
    enrollment and setup are not in question."""
    return FakeHistory(rows, **{"last_run": enrolled_at(360), "settled": True, **kw})


def run_release(t, cfg, now, log, **kw):
    """The job's run_release. A history made with settled=True first gets, for each iPad of t
    with no seen row, the row its last good run would have left (FakeHistory.settle)."""
    h = kw.get("history")
    if isinstance(h, FakeHistory) and h.settled and isinstance(t, FakeJamf):
        h.settle(t)
    return job_run_release(t, cfg, now, log, **kw)


def sent_before(minutes_before_now, sends, outcome="sent", accepted=None):
    at = (NOW - timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
    if accepted is None:
        accepted = 0 if outcome == "refused" else sends
    return SendRecord(enrolled_at(minutes_before_now), sends, at, at, outcome, accepted)


def test_ten_ipads_jamf_takes_but_never_applies_go_behind_a_new_cart():
    # The known limit this closes: ten older iPads already sent three times stay held, and a new
    # cart of twelve behind them still gets ten writes this run.
    stuck = [aged(str(5000 + i), 60) for i in range(10)]
    cart = [aged(str(6000 + i), 12) for i in range(12)]
    t = FakeJamf(stuck + cart)
    h = after_outage({str(5000 + i): sent_before(60, 3) for i in range(10)})
    run_release(t, config(writes=True), NOW, logs()[1], history=h)
    assert patched_ids(t) == [str(6000 + i) for i in range(10)]


def test_twenty_ipads_jamf_refuses_go_behind_a_new_cart():
    refused = [aged(str(5000 + i), 60) for i in range(25)]
    cart = [aged(str(6000 + i), 12) for i in range(10)]
    t = FakeJamf(refused + cart)
    for m in refused:
        t.patch_errors[m["mobileDeviceId"]] = HttpError("PATCH failed: HTTP 422", status=422)
    h = after_outage({str(5000 + i): sent_before(60, 1, "refused") for i in range(25)})
    s = run_release(t, config(writes=True), NOW, logs()[1], history=h)
    assert [i for i in patched_ids(t) if i.startswith("6")] == [str(6000 + i) for i in range(10)]
    assert s.released == 10


def test_fewer_sends_go_first_then_the_longest_waiting():
    t = FakeJamf([aged("5001", 50), aged("5002", 40), aged("5003", 20), aged("5004", 30)])
    h = after_outage({"5001": sent_before(50, 2), "5002": sent_before(40, 1)})
    run_release(t, config(writes=True), NOW, logs()[1], history=h)
    assert patched_ids(t) == ["5004", "5003", "5002", "5001"]


def test_sends_for_an_earlier_enrollment_do_not_count():
    t = FakeJamf([aged("5001", 50), aged("5002", 20)])
    h = after_outage({"5001": sent_before(500, 9)})
    run_release(t, config(writes=True, max_releases=1), NOW, logs()[1], history=h)
    assert patched_ids(t) == ["5001"]
    assert h.rows["5001"].sends == 1


def test_every_write_jamf_saw_is_recorded_with_how_it_ended():
    t = FakeJamf([aged(i, 20) for i in ("5001", "5002", "5003", "5004", "5005")])
    t.patch_errors["5002"] = HttpError("PATCH failed: HTTP 422", status=422)
    t.ignore_patch.add("5003")
    t.patch_errors["5004"] = HttpError("PATCH timed out", no_reply=True)
    t.patch_errors["5005"] = HttpError("token", status=503, token_failure=True)
    h = after_outage()
    run_release(t, config(writes=True), NOW, logs()[1], history=h)
    assert h.recorded == [
        ("5001", "released"),
        ("5002", "refused"),
        ("5003", "mismatch"),
        ("5004", "sent"),
    ]


def test_a_write_never_sent_is_not_recorded():
    t = FakeJamf([aged("5001", 20), aged("5002", 20)])
    h = after_outage()
    run_release(t, config(writes=True, max_releases=1), NOW, logs()[1], history=h)
    assert h.recorded == [("5001", "released")]


def test_a_preview_orders_by_history_and_records_nothing():
    t = FakeJamf([aged("5001", 50), aged("5002", 20)])
    h = after_outage({"5001": sent_before(50, 4)})
    lines, log = logs()
    run_release(t, config(max_releases=1), NOW, log, history=h)
    assert {"event": "would_release", "device_id": "5002", "minutes_since_enrolled": 20} in lines
    assert h.recorded == []


def test_an_unreadable_history_releases_nothing_and_is_reported():
    t = FakeJamf([aged("5001", 20), aged("5002", 50)])
    h = after_outage(fail_load=True)
    lines, log = logs()
    s = run_release(t, config(writes=True), NOW, log, history=h)
    # Without its rows the run can't tell which enrollment times it has accepted or released.
    assert patched_ids(t) == []
    assert [(x["device_id"], x["reason"]) for x in lines if x["event"] == "release_deferred"] == [
        ("5002", "state_unavailable"),
        ("5001", "state_unavailable"),
    ]
    assert s.history_failed == 1
    assert {
        "event": "history_unavailable",
        "step": "load",
        "error": "ProvisionedThroughputExceededException",
    } in lines
    assert s.counts()["HistoryFailed"] == 1


def test_a_history_write_failure_never_stops_a_release():
    t = FakeJamf([aged("5001", 20), aged("5002", 20)])
    h = after_outage(fail_record=True)
    lines, log = logs()
    s = run_release(t, config(writes=True), NOW, log, history=h)
    # The first failed write stops history writes for the rest of the run (see the next tests).
    assert (s.released, s.history_failed) == (2, 1)
    assert {
        "event": "history_unavailable",
        "step": "record",
        "error": "AccessDeniedException",
        "device_id": "5001",
    } in lines


def overdue_status(lines, dev):
    (line,) = [x for x in lines if x["event"] == "overdue_status" and x["device_id"] == dev]
    return line


@pytest.mark.parametrize(
    ("setup", "status", "sends"),
    [
        ("released_now", "released_now", 1),
        ("not_sent", "not_sent", 0),
        ("sent_once", "sent_waiting", 1),
        ("sent_third", "sent_not_applied", 3),
        ("refused", "refused_retrying", 1),
        ("refused_third", "refused", 3),
        ("mismatch", "read_back_mismatch", 1),
        ("group_lag", "group_catching_up", 1),
        ("in_group", "released_still_in_group", 0),
        ("not_shared", "not_shared_ipad", 0),
    ],
)
def test_each_overdue_ipad_gets_a_status_at_the_end_of_the_run(setup, status, sends):
    late = aged("5512", 45)
    blocker = [aged(str(6000 + i), 90) for i in range(10)]
    members, rows = [late], {}
    if setup == "not_sent":
        members += blocker
    elif setup == "sent_third":
        rows["5512"] = sent_before(45, 2)
    elif setup == "group_lag":
        late = device("5512", enrolled=enrolled_at(45), value=[RELEASED])
        members = [late]
        rows["5512"] = sent_before(45, 1, "released")
    elif setup == "in_group":
        members = [device("5512", enrolled=enrolled_at(45), value=[RELEASED])]
    elif setup == "not_shared":
        members = [device("5512", enrolled=enrolled_at(45), shared=False)]
    t = FakeJamf(members)
    if setup == "sent_once" or setup == "sent_third":
        t.patch_errors["5512"] = HttpError("PATCH timed out", no_reply=True)
    if setup == "refused_third":
        rows["5512"] = sent_before(45, 2, "refused")
    if setup in ("refused", "refused_third"):
        t.patch_errors["5512"] = HttpError("PATCH failed: HTTP 422", status=422)
    if setup == "mismatch":
        t.ignore_patch.add("5512")
    lines, log = logs()
    run_release(
        t,
        config(writes=True, overdue_after=timedelta(minutes=40)),
        NOW,
        log,
        history=after_outage(rows),
    )
    line = overdue_status(lines, "5512")
    assert (line["status"], line["sends"]) == (status, sends)
    assert set(line) == {
        "job",
        "event",
        "device_id",
        "status",
        "sends",
        "first_sent",
        "last_sent",
        "run",
    } - {"job"}
    assert line["run"] == "2026-11-18T20:00:00Z"
    assert lines.index(line) > max(i for i, x in enumerate(lines) if x["event"] != "overdue_status")


def test_without_a_history_the_overdue_status_is_unknown_for_unsent_ipads():
    t = FakeJamf([aged("5512", 45)] + [aged(str(6000 + i), 90) for i in range(10)])
    lines, log = logs()
    run_release(t, config(writes=True), NOW, log, history=after_outage(fail_load=True))
    assert overdue_status(lines, "5512")["status"] == "unknown"


def test_without_a_history_a_released_ipad_still_held_needs_a_person():
    # The job never writes a Released iPad again, so only a person can tell a lagging group
    # from a stuck one.
    at = (NOW - timedelta(minutes=45)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    t = FakeJamf([device("5512", enrolled=at, value="Released")])
    lines, log = logs()
    s = run_release(t, config(writes=True), NOW, log, history=after_outage(fail_load=True))
    assert patched_ids(t) == []
    assert overdue_status(lines, "5512")["status"] == "released_unknown"
    assert s.counts()["NeedsPerson"] == 1


def test_a_failed_history_read_writes_no_rows_so_stored_counts_survive():
    # A write with no row read first would store sends=1 over the real count.
    t = FakeJamf([aged("5001", 60), aged("5002", 20)])
    t.ignore_patch.add("5001")
    h = after_outage({"5001": sent_before(60, 4)}, fail_load=True)
    lines, log = logs()
    run_release(t, config(writes=True), NOW, log, history=h)
    assert patched_ids(t) == []
    assert h.recorded == []
    assert h.rows["5001"].sends == 4
    status = [x for x in lines if x.get("event") == "overdue_status"]
    assert [x["status"] for x in status] == ["unknown"]


def test_after_one_failed_history_write_the_run_writes_no_more_rows():
    t = FakeJamf([aged(i, 20) for i in ("5001", "5002", "5003")])

    class FailsOnce(FakeHistory):
        def record(self, device_id, *a):
            if device_id == "5001":
                raise HistoryError("InternalServerError")
            return super().record(device_id, *a)

    h = FailsOnce(last_run=enrolled_at(360), settled=True)
    lines, log = logs()
    s = run_release(t, config(writes=True), NOW, log, history=h)
    assert s.released == 3
    assert h.recorded == []
    assert s.history_failed == 1
    assert [x["step"] for x in lines if x.get("event") == "history_unavailable"] == ["record"]


# The history write after a device's Jamf calls


class TimedHistory(FakeHistory):
    """FakeHistory that, like DynamoHistory, refuses a call with less than CALL_SECONDS left
    before the run deadline."""

    def __init__(self, clock, rows=None, **kw):
        super().__init__(rows, **kw)
        self.clock = clock
        self.refused_for_time = 0

    def _budget(self):
        if RUN_DEADLINE_SECONDS - self.clock() < CALL_SECONDS:
            self.refused_for_time += 1
            raise HistoryError("out_of_time")

    def load(self, device_ids):
        self._budget()
        return super().load(device_ids)

    def record(self, *a):
        self._budget()
        return super().record(*a)

    def load_state(self, device_ids):
        self._budget()
        return super().load_state(device_ids)

    def _save(self, name, *what):
        self._budget()
        super()._save(name, *what)


def test_a_device_started_at_the_last_moment_still_has_time_to_record_its_send():
    # The device starts with exactly its reserve left before Jamf work must stop, and its four
    # waits use all of it: its history write still has a full call budget.
    t = FakeJamf([device("5512")])
    clock = [0.0]
    real = t.__call__

    def slow(method, path, body=None, **kw):
        reply = real(method, path, body, **kw)
        if "/mobile-devices/detail" in path and not is_read_back(method, path):
            clock[0] = JAMF_DEADLINE_SECONDS - DEVICE_RESERVE_SECONDS
        elif method == "PATCH" or is_read_back(method, path):
            clock[0] += DEVICE_RESERVE_SECONDS / 2
        return reply

    h = TimedHistory(lambda: clock[0], last_run=enrolled_at(360))
    h.settle(t)
    s = run_release(slow, config(writes=True), NOW, logs()[1], clock=lambda: clock[0], history=h)
    assert s.attempted == 1
    assert h.recorded == [("5512", "released")]
    assert (h.refused_for_time, s.history_failed) == (0, 0)


def test_a_read_back_cut_off_by_the_jamf_deadline_still_records_the_send():
    # The Jamf client stops at its deadline, which leaves the history write its budget.
    t = FakeJamf([device("5512")])
    clock = [0.0]
    real = t.__call__

    def late(method, path, body=None, **kw):
        if is_read_back(method, path):
            clock[0] = JAMF_DEADLINE_SECONDS
            raise HttpError("GET not sent: run deadline reached", deadline_reached=True)
        return real(method, path, body, **kw)

    h = TimedHistory(lambda: clock[0], last_run=enrolled_at(360))
    h.settle(t)
    s = run_release(late, config(writes=True), NOW, logs()[1], clock=lambda: clock[0], history=h)
    assert (s.sent, s.history_failed) == (1, 0)
    assert h.recorded == [("5512", "sent")]


def test_jamf_work_stops_early_enough_for_one_history_call_and_the_metrics_line():
    assert JAMF_DEADLINE_SECONDS + CALL_SECONDS < RUN_DEADLINE_SECONDS
    assert JAMF_DEADLINE_SECONDS >= 4 * TIMEOUT_SECONDS + DEVICE_RESERVE_SECONDS


def test_ipads_sent_after_a_failed_history_write_show_this_runs_send_in_the_overdue_email():
    # The table was read, so this run's sends are known even though their rows were not
    # written: none of these iPads is "not sent yet".
    ids = ("5001", "5002", "5003")
    t = FakeJamf([aged(i, 45) for i in ids])
    for i in ids:
        t.patch_errors[i] = HttpError("PATCH timed out", no_reply=True)

    class FailsOnce(FakeHistory):
        def record(self, device_id, *a):
            if device_id == "5001":
                raise HistoryError("InternalServerError")
            return super().record(device_id, *a)

    h = FailsOnce({"5002": sent_before(45, 1)}, last_run=enrolled_at(360), settled=True)
    lines, log = logs()
    s = run_release(
        t, config(writes=True, overdue_after=timedelta(minutes=40)), NOW, log, history=h
    )
    assert (s.sent, s.history_failed) == (3, 1)
    assert h.recorded == []
    got = {i: (overdue_status(lines, i)["status"], overdue_status(lines, i)["sends"]) for i in ids}
    assert got == {
        "5001": ("sent_waiting", 1),
        "5002": ("sent_waiting", 2),
        "5003": ("sent_waiting", 1),
    }


# Every overdue status against every state it can be given


def test_every_overdue_status_is_true_for_every_member_history_and_read_state():
    from itertools import product

    from jamf_automations.alerting.forwarder import SENT_STATUSES, STATUS_TEXT
    from jamf_automations.shared_ipad_release import release as rel

    enrolled = NOW - timedelta(minutes=45)
    e = enrolled.strftime("%Y-%m-%dT%H:%M:%SZ")

    def at(minutes):
        return (NOW - timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")

    records = [None] + [
        SendRecord(e, sends, at(30), at(ago), outcome, accepted)
        for sends, ago, outcome, accepted in product(
            (1, 2, 3, 9),
            (1, 9, 11, 15, 16, 17, 30),
            ("sent", "refused", "mismatch", "released"),
            (0, 1, 3),
        )
        if accepted <= sends and (outcome == "refused" or accepted >= 1)
    ]
    for shared, released_now, value, record, known in product(
        (True, False, None), (True, False), ((RELEASED,), (), ("Held",)), records, (True, False)
    ):
        if record is not None and not known:
            continue  # nothing is recorded without a good read
        m = rel.Member("5512", shared, enrolled, value)
        status = rel.overdue_status(m, record, released_now, known, NOW)
        case = (shared, released_now, value, record, known, status)
        assert status in STATUS_TEXT, case
        # With writes off, only an iPad the job would still send or wait on, and whose value is
        # not already Released, says writes are off; every other status stays as it is.
        off = rel._with_writes(status, False, m)
        assert rel._with_writes(status, True, m) == status, case
        if value == (RELEASED,) or status not in {
            "not_sent",
            "sent_waiting",
            "sent_not_applied",
            "refused_retrying",
            "unknown",
        }:
            assert off == status, case
        else:
            assert off == "writes_off", case
        if shared is not True:
            assert status == "not_shared_ipad", case
            continue
        if released_now:
            assert status == "released_now", case
            continue
        if not known:
            assert status == ("released_unknown" if value == (RELEASED,) else "unknown"), case
        if status in SENT_STATUSES:
            assert record is not None and record.sends >= 1, case
        if status == "sent_not_applied":
            # Jamf took at least this many writes; refused ones don't count.
            assert record.accepted >= rel.NOT_APPLIED_AFTER_SENDS, case
        if status == "not_sent":
            assert known and record is None and value != (RELEASED,), case
        if status == "group_catching_up":
            assert value == (RELEASED,) and record is not None, case
            assert (
                NOW - datetime.strptime(record.last_sent, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
                <= rel.GROUP_LAG
            ), case
        if status == "released_still_in_group":
            assert value == (RELEASED,) and known, case
        if status in ("refused", "refused_retrying"):
            refusals = record.sends - record.accepted
            assert record.last_outcome == "refused", case
            assert (refusals >= rel.NOT_APPLIED_AFTER_SENDS) == (status == "refused"), case


def test_two_refusals_then_one_write_jamf_took_is_still_waiting_not_unapplied():
    t = FakeJamf([aged("5512", 45)])
    t.patch_errors["5512"] = HttpError("PATCH timed out", no_reply=True)
    h = after_outage({"5512": sent_before(45, 2, "refused")})
    lines, log = logs()
    run_release(t, config(writes=True, overdue_after=timedelta(minutes=40)), NOW, log, history=h)
    line = overdue_status(lines, "5512")
    assert (line["status"], line["sends"]) == ("sent_waiting", 3)
    assert (h.rows["5512"].sends, h.rows["5512"].accepted) == (3, 1)


def test_with_writes_off_an_unreleased_overdue_ipad_says_nothing_is_releasing_it():
    # "Stop releases" turns writes off while runs keep alarming: nobody will send these.
    t = FakeJamf([aged("5001", 45), aged("5002", 45)])
    h = after_outage({"5002": sent_before(45, 1)})
    lines, log = logs()
    run_release(t, config(writes=False, overdue_after=timedelta(minutes=40)), NOW, log, history=h)
    assert [overdue_status(lines, d)["status"] for d in ("5001", "5002")] == ["writes_off"] * 2


@pytest.mark.parametrize(
    ("runs_later", "late_by", "status"),
    [
        (1, 0.4, "group_catching_up"),
        (3, 0.0, "group_catching_up"),
        (3, 0.4, "group_catching_up"),
        (3, 30.0, "group_catching_up"),
        (4, 0.0, "released_still_in_group"),
    ],
)
def test_the_group_gets_three_runs_to_catch_up_after_the_send(runs_later, late_by, status):
    # The send is recorded as its run's start, cut to whole seconds; a later run starts 5 minutes
    # per run after it, plus the fraction of a second and any start-up delay.
    from jamf_automations.shared_ipad_release import release as rel

    sending_run = datetime(2026, 11, 18, 21, 0, 0, 400000, tzinfo=UTC)
    sent = rel._iso(sending_run)
    now = sending_run + timedelta(minutes=5 * runs_later, seconds=late_by)
    rec = SendRecord(enrolled_at(45), 1, sent, sent, "released", 1)
    m = rel.Member("5512", True, now - timedelta(minutes=45), (RELEASED,))
    assert rel.overdue_status(m, rec, False, True, now) == status


def needs_person_lines(lines):
    from jamf_automations.shared_ipad_release import release as rel

    return sum(
        1
        for line in lines
        if line.get("event") == "overdue_status" and line["status"] in rel.NEEDS_PERSON
    )


def test_needs_person_counts_the_overdue_ipads_whose_status_needs_a_person():
    # Writes off: both overdue iPads wait on a send nobody will make.
    t = FakeJamf([aged("5001", 45), aged("5002", 45), aged("5003", 5)])
    lines, log = logs()
    s = run_release(
        t,
        config(writes=False, overdue_after=timedelta(minutes=40)),
        NOW,
        log,
        history=after_outage({}),
    )
    assert s.counts()["NeedsPerson"] == needs_person_lines(lines) == 2


def test_needs_person_is_zero_while_every_overdue_ipad_waits_on_the_job():
    t = FakeJamf([aged("5001", 45)])
    lines, log = logs()
    s = run_release(
        t,
        config(writes=True, overdue_after=timedelta(minutes=40)),
        NOW,
        log,
        history=after_outage({}),
    )
    assert needs_person_lines(lines) == 0
    assert [overdue_status(lines, "5001")["status"]] == ["released_now"]
    assert s.counts()["NeedsPerson"] == 0


def test_needs_person_counts_a_stuck_ipad_with_writes_on():
    # Jamf takes the write but the value doesn't stick: read back wrong, a person must act.
    t = FakeJamf([aged("5001", 60), aged("5002", 45)])
    t.ignore_patch = {"5001"}
    lines, log = logs()
    s = run_release(
        t,
        config(writes=True, overdue_after=timedelta(minutes=40)),
        NOW,
        log,
        history=after_outage({}),
    )
    assert overdue_status(lines, "5001")["status"] == "read_back_mismatch"
    assert overdue_status(lines, "5002")["status"] == "released_now"
    assert s.counts()["NeedsPerson"] == 1


def test_unknown_is_not_in_needs_person():
    # The job still sends them and the errors alarm reports the failed read.
    from jamf_automations.shared_ipad_release import release as rel

    assert "unknown" not in rel.NEEDS_PERSON


def test_the_notify_counts_come_last():
    assert COUNT_NAMES[-3:] == ("NeedsPerson", "NeedsPersonNotified", "NotifyFailed")


def test_the_run_lists_each_overdue_ipad_that_needs_a_person_with_what_the_email_names():
    t = FakeJamf([aged("5001", 60), aged("5002", 45), aged("5003", 20)])
    t.ignore_patch = {"5001"}
    _lines, log = logs()
    s = run_release(
        t,
        config(writes=True, overdue_after=timedelta(minutes=40)),
        NOW,
        log,
        history=after_outage({}),
    )
    assert [n["device_id"] for n in s.needing] == ["5001"]
    n = s.needing[0]
    assert n["status"] == "read_back_mismatch"
    assert n["enrolled"] == enrolled_at(60)
    assert n["minutes_since_enrolled"] == 60
    assert n["serial"] == "TESTSERIAL01" and n["asset_tag"] == "10000000000001"
    assert n["sends"] == 1 and n["first_sent"] == n["last_sent"] == "2026-11-18T20:00:00Z"
    assert set(n) == {
        "device_id",
        "status",
        "enrolled",
        "minutes_since_enrolled",
        "serial",
        "asset_tag",
        "sends",
        "first_sent",
        "last_sent",
    }


def test_a_held_ipad_with_no_enrollment_time_is_listed_as_needing_a_person():
    # It is never due and never overdue, so without this nothing would ever name it.
    t = FakeJamf([device("5001", enrolled=None), aged("5002", 15)])
    _lines, log = logs()
    s = run_release(t, config(writes=True), NOW, log, history=after_outage({}))
    assert [(n["device_id"], n["status"], n["enrolled"]) for n in s.needing] == [
        ("5001", "no_enrolled_date", None)
    ]


def test_the_needing_list_is_built_even_when_writes_are_off():
    t = FakeJamf([aged("5001", 60)])
    _lines, log = logs()
    s = run_release(
        t,
        config(writes=False, overdue_after=timedelta(minutes=40)),
        NOW,
        log,
        history=after_outage({}),
    )
    assert [(n["device_id"], n["status"]) for n in s.needing] == [("5001", "writes_off")]


def test_only_a_held_shared_ipad_not_yet_released_is_listed_for_a_missing_enrollment_time():
    t = FakeJamf(
        [
            device("5001", enrolled=None, value=["Released"]),
            device("5002", enrolled=None, shared=False),
            device("5003", enrolled=None),
        ]
    )
    _lines, log = logs()
    s = run_release(t, config(writes=True), NOW, log, history=after_outage({}))
    assert [(n["device_id"], n["status"]) for n in s.needing] == [("5003", "no_enrolled_date")]


# Enrollment freshness: the job releases only on an enrollment time it saw happen


def held(dev_id, enrolled, value=None, **setup):
    """A held device with this enrollment time (a datetime), whole seconds as Jamf sends them.

    setup is device()'s awaiting.
    """
    return device(
        dev_id, enrolled=enrolled.strftime("%Y-%m-%dT%H:%M:%S.000Z"), value=value, **setup
    )


def iso(when):
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


def marks(enrolled, count="40"):
    """The last two fields of an accepted iPad's row: no void acceptance, and FakeJamf's
    command count. enrolled is not used."""
    return ("", count)


def live(**kw):
    """The suggested settings: writes on, release at 10 minutes, overdue at 40."""
    return config(**{"writes": True, "overdue_after": timedelta(minutes=40), **kw})


def setup_lines(lines):
    """The ids deferred because Jamf does not show their setup finished a run ago."""
    return [
        x["device_id"]
        for x in lines
        if x["event"] == "release_deferred" and x["reason"] == "setup_not_finished"
    ]


def waiting_lines(lines):
    return [
        x["device_id"]
        for x in lines
        if x["event"] == "release_deferred" and x["reason"] == "enrollment_not_complete"
    ]


def test_an_ipad_held_with_a_six_day_old_enrollment_waits_then_goes_ten_minutes_after_a_new_one():
    # An erased iPad came back into the hold group with a blank value while Jamf
    # still reported the enrollment time of its last setup, six days before.
    stale = NOW - timedelta(days=6)
    t = FakeJamf([held("5001", stale)])
    h = FakeHistory(last_run=iso(NOW - timedelta(minutes=5)))
    lines, log = logs()
    s = run_release(t, live(), NOW, log, history=h)
    assert t.patches() == []
    assert (s.held_seen, s.due, s.not_yet_due, s.overdue, s.attempted) == (1, 0, 0, 0, 0)
    assert s.counts()["EnrollmentNotComplete"] == 1
    assert {
        "event": "release_deferred",
        "device_id": "5001",
        "reason": "enrollment_not_complete",
    } in lines
    assert not [x for x in lines if x["event"] in ("overdue", "overdue_status", "release_sent")]
    assert s.needing == []
    # Setup finishes at NOW + 5 minutes. The runs at that minute and five minutes later see the
    # new time and wait for the release time; the run ten minutes after it releases.
    fresh = NOW + timedelta(minutes=5)
    t.members["5001"] = held("5001", fresh)
    for minutes in (5, 10):
        lines, log = logs()
        s = run_release(t, live(), NOW + timedelta(minutes=minutes), log, history=h)
        assert t.patches() == []
        assert (s.not_yet_due, s.counts()["EnrollmentNotComplete"]) == (1, 0)
        assert waiting_lines(lines) == []
    lines, log = logs()
    s = run_release(t, live(), NOW + timedelta(minutes=15), log, history=h)
    assert patched_ids(t) == ["5001"]
    assert (s.due, s.released, s.overdue) == (1, 1, 0)
    assert {"event": "released", "device_id": "5001"} in lines


def minutes_ago(minutes, seconds=0):
    return NOW - timedelta(minutes=minutes, seconds=seconds)


def test_an_enrollment_during_an_outage_is_accepted_and_released():
    # No good run for an hour: an iPad that finished setup 30 minutes ago did so since the job
    # last looked, so its time is accepted.
    t = FakeJamf([held("5001", minutes_ago(30))])
    h = FakeHistory(last_run=iso(minutes_ago(60)))
    lines, log = logs()
    s = run_release(t, live(), NOW, log, history=h)
    # Its history, read on this run at its turn, shows its setup finished: released.
    assert (h.seen["5001"].enrolled, setup_lines(lines)) == (iso(minutes_ago(30)), [])
    assert (patched_ids(t), s.released, s.counts()["EnrollmentNotComplete"]) == (["5001"], 1, 0)
    assert t.history_reads() == ["5001"]


def test_the_first_run_ever_accepts_only_a_recent_enrollment():
    # No last run stored: the job looks back FIRST_RUN_LOOKBACK and no further.
    t = FakeJamf([held("5001", minutes_ago(12)), held("5002", minutes_ago(30))])
    h = FakeHistory()
    lines, log = logs()
    s = run_release(t, live(), NOW, log, history=h)
    assert (patched_ids(t), setup_lines(lines), waiting_lines(lines)) == (["5001"], [], ["5002"])
    assert (s.due, s.released, s.counts()["EnrollmentNotComplete"]) == (1, 1, 1)
    s, lines = run_at(t, h, 5)
    assert (patched_ids(t), waiting_lines(lines)) == (["5001"], ["5002"])


@pytest.mark.parametrize(
    ("last_run", "enrolled", "accepted"),
    [
        # Exactly the last good run less ACCEPT_MARGIN is accepted; one second older waits.
        (minutes_ago(5), minutes_ago(10), True),
        (minutes_ago(5), minutes_ago(10, 1), False),
        (minutes_ago(60), minutes_ago(65), True),
        (minutes_ago(60), minutes_ago(65, 1), False),
        # No last run: FIRST_RUN_LOOKBACK before this run, less the same margin.
        (None, minutes_ago(20), True),
        (None, minutes_ago(20, 1), False),
    ],
)
def test_an_enrollment_time_is_accepted_from_the_last_good_run_less_the_margin(
    last_run, enrolled, accepted
):
    assert (rel_const("ACCEPT_MARGIN"), rel_const("FIRST_RUN_LOOKBACK")) == (
        timedelta(minutes=5),
        timedelta(minutes=15),
    )
    t = FakeJamf([held("5001", enrolled)])
    h = FakeHistory(last_run=iso(last_run) if last_run else None)
    lines, log = logs()
    s = run_release(t, live(), NOW, log, history=h)
    assert waiting_lines(lines) == ([] if accepted else ["5001"])
    assert s.counts()["EnrollmentNotComplete"] == (0 if accepted else 1)
    assert h.seen["5001"].enrolled == (iso(enrolled) if accepted else "")
    # Released on this run, for an accepted time only.
    assert (patched_ids(t), setup_lines(lines)) == (["5001"] if accepted else [], [])


def rel_const(name):
    from jamf_automations.shared_ipad_release import release as rel

    return getattr(rel, name)


def test_a_last_run_time_the_job_can_not_read_counts_as_no_last_run():
    t = FakeJamf([held("5001", minutes_ago(12)), held("5002", minutes_ago(30))])
    h = FakeHistory(last_run="yesterday")
    lines, log = logs()
    run_release(t, live(), NOW, log, history=h)
    assert (patched_ids(t), setup_lines(lines), waiting_lines(lines)) == (["5001"], [], ["5002"])


def accepted(enrolled, held_seen=None):
    """The stored record of an iPad whose enrollment time (ISO) an earlier run accepted and
    which the run five minutes before NOW (the last good run in these tests) saw held, with its
    setup read finished when FakeJamf dates it and its command count taken (marks)."""
    at = held_seen or iso(minutes_ago(5))
    rec = SeenRecord(enrolled, "", "", "", at, "", configured(enrolled), *marks(enrolled))
    return rec._replace(ready_at=settled(enrolled))


def read_on(rec, when=None):
    """rec as stored once the run at this time (NOW unless given) read the iPad's
    management history at its turn."""
    return rec._replace(read_at=iso(when or NOW))


def configured(enrolled):
    """When FakeJamf dates the DeviceConfigured of an iPad with this enrollment time (ISO)."""
    return iso(datetime.strptime(enrolled, "%Y-%m-%dT%H:%M:%SZ") + CONFIGURED_AFTER)


def settled(enrolled):
    """From when an iPad with this enrollment time (ISO) can be released, as a read of the
    setup FakeJamf dates stores it: SETTLE_AFTER_SETUP after its DeviceConfigured."""
    done = datetime.strptime(configured(enrolled), "%Y-%m-%dT%H:%M:%SZ")
    return iso(done + rel_const("SETTLE_AFTER_SETUP"))


def ms(when):
    """A time as Jamf gives a management command's: epoch milliseconds."""
    return int((when - datetime(1970, 1, 1, tzinfo=UTC)).total_seconds() * 1000)


def ready(**kw):
    """A history whose last good run, five minutes before NOW, saw every iPad Jamf has, accepted
    its enrollment time and read its setup finished (run_release adds those rows, once)."""
    return FakeHistory(**{"last_run": iso(minutes_ago(5)), "settled": True, **kw})


def test_an_enrollment_time_already_accepted_stays_accepted_however_old():
    # Accepted on an earlier run and held at every run since (Jamf has not applied the write):
    # it is due and overdue by its enrollment time, as before.
    enrolled = minutes_ago(180)
    t = FakeJamf([held("5001", enrolled)])
    h = FakeHistory(seen={"5001": accepted(iso(enrolled))}, last_run=iso(minutes_ago(5)))
    lines, log = logs()
    s = run_release(t, live(), NOW, log, history=h)
    assert patched_ids(t) == ["5001"]
    assert (s.due, s.overdue, s.counts()["EnrollmentNotComplete"]) == (1, 1, 0)
    assert [x["minutes_since_enrolled"] for x in lines if x["event"] == "overdue"] == [180]
    # The run stores that it saw the iPad held, once, and nothing else about it changed.
    assert [x for x in h.saved if x[0] == "save_seen" and x[2].released_for == ""] == [
        ("save_seen", "5001", read_on(accepted(iso(enrolled), iso(NOW))))
    ]


def test_accepting_stores_the_enrollment_time_and_ends_the_wait():
    was = iso(minutes_ago(9000))
    since, last = iso(minutes_ago(20)), iso(minutes_ago(5))
    t = FakeJamf([held("5001", minutes_ago(3)), held("5002", minutes_ago(2))])
    h = FakeHistory(
        seen={"5001": SeenRecord(was, was, since, last), "5002": SeenRecord("", "", since, last)},
        last_run=iso(minutes_ago(5)),
    )
    s = run_release(t, live(), NOW, logs()[1], history=h)
    # Both accepted on this run. No history is read before an iPad's turn to be sent.
    first, second = iso(minutes_ago(3)), iso(minutes_ago(2))
    assert h.seen == {
        "5001": SeenRecord(first, was, "", "", iso(NOW)),
        "5002": SeenRecord(second, "", "", "", iso(NOW)),
    }
    assert (s.not_yet_due, s.counts()["EnrollmentNotComplete"]) == (2, 0)
    assert t.history_reads() == []


def test_an_ipad_held_again_with_the_enrollment_time_it_was_released_for_waits():
    # Erased after its release: Jamf clears the value before the new setup finishes, so the iPad
    # is held with the time the job already released it for. Recent or not, that time is used up.
    enrolled = iso(minutes_ago(12))
    t = FakeJamf([held("5001", minutes_ago(12))])
    h = FakeHistory(seen={"5001": SeenRecord(enrolled, enrolled, "", "")})
    lines, log = logs()
    s = run_release(t, live(), NOW, log, history=h)
    assert t.patches() == []
    assert waiting_lines(lines) == ["5001"]
    assert (s.due, s.overdue, s.counts()["EnrollmentNotComplete"]) == (0, 0, 1)
    assert h.seen["5001"] == SeenRecord(enrolled, enrolled, iso(NOW), iso(NOW), iso(NOW))


def stale_ipad():
    return FakeJamf([held("5001", minutes_ago(9000))])


def test_a_wait_starts_at_the_run_that_first_sees_it_and_each_run_stamps_it():
    h = FakeHistory(last_run=iso(minutes_ago(5)))
    run_release(stale_ipad(), live(), NOW, logs()[1], history=h)
    assert h.seen["5001"] == SeenRecord("", "", iso(NOW), iso(NOW), iso(NOW))
    later = NOW + timedelta(minutes=5)
    run_release(stale_ipad(), live(), later, logs()[1], history=h)
    assert h.seen["5001"] == SeenRecord("", "", iso(NOW), iso(later), iso(later))


@pytest.mark.parametrize(
    ("last_seen", "since"),
    [
        (minutes_ago(15), minutes_ago(60)),  # exactly WAIT_GAP: the same wait
        (minutes_ago(15, 1), NOW),  # longer: the iPad left and came back, a wait of its own
        (minutes_ago(600), NOW),
    ],
)
def test_a_wait_last_seen_more_than_the_gap_ago_starts_over(last_seen, since):
    assert rel_const("WAIT_GAP") == timedelta(minutes=15)
    h = FakeHistory(
        seen={"5001": SeenRecord("", "", iso(minutes_ago(60)), iso(last_seen))},
        last_run=iso(minutes_ago(5)),
    )
    s = run_release(stale_ipad(), live(), NOW, logs()[1], history=h)
    assert h.seen["5001"] == SeenRecord("", "", iso(since), iso(NOW), iso(NOW))
    assert len(s.needing) == (1 if since != NOW else 0)


@pytest.mark.parametrize("field", ["waiting_since", "waiting_seen"])
def test_a_wait_with_a_time_the_job_can_not_read_starts_over(field):
    record = SeenRecord("", "", iso(minutes_ago(60)), iso(minutes_ago(5)))._replace(**{field: "x"})
    h = FakeHistory(seen={"5001": record}, last_run=iso(minutes_ago(5)))
    run_release(stale_ipad(), live(), NOW, logs()[1], history=h)
    assert h.seen["5001"] == SeenRecord("", "", iso(NOW), iso(NOW), iso(NOW))


@pytest.mark.parametrize(("waited", "needs"), [(39, 0), (40, 1), (55, 1)])
def test_an_ipad_that_waits_as_long_as_the_overdue_time_needs_a_person(waited, needs):
    h = FakeHistory(
        seen={"5001": SeenRecord("", "", iso(minutes_ago(waited)), iso(minutes_ago(5)))},
        last_run=iso(minutes_ago(5)),
    )
    lines, log = logs()
    s = run_release(stale_ipad(), live(), NOW, log, history=h)
    assert (s.counts()["NeedsPerson"], s.overdue, s.counts()["Overdue"]) == (needs, 0, 0)
    assert "held_without_enrollment" in rel_const("NEEDS_PERSON")
    expected = {
        "device_id": "5001",
        "status": "held_without_enrollment",
        # The wait, not the enrollment: the email shows how long it has waited.
        "enrolled": iso(minutes_ago(waited)),
        # Its mark is kept under the enrollment Jamf shows, accepted or not: that stays
        # the same while the iPad waits for a new one, however often the wait starts over.
        "told_for": iso(minutes_ago(9000)),
        "minutes_since_enrolled": waited,
        "serial": "TESTSERIAL01",
        "asset_tag": "10000000000001",
        "sends": 0,
        "first_sent": None,
        "last_sent": None,
    }
    assert s.needing == ([expected] if needs else [])
    assert_no_device_details(lines)


def test_a_waiting_ipad_is_emailed_exactly_once_per_wait():
    from jamf_automations.shared_ipad_release.notify import notify

    h = FakeHistory(last_run=iso(minutes_ago(5)))
    published = []

    def run_at(minutes):
        at = NOW + timedelta(minutes=minutes)
        s = run_release(stale_ipad(), live(), at, logs()[1], history=h)
        notify(s.needing, h, published.append, iso(at), logs()[1], time_left=lambda: 999.0)
        return s

    for minutes in range(0, 40, 5):
        assert run_at(minutes).needing == []
    assert published == []
    for minutes in (40, 45, 50):
        assert [n["status"] for n in run_at(minutes).needing] == ["held_without_enrollment"]
    assert len(published) == 1
    # No run sees it waiting for longer than WAIT_GAP (the job did not run, or the iPad left
    # the hold group and came back): a wait of its own, timed from its start. Jamf shows the
    # enrollment it showed before, so the person told of the first wait is not told again.
    for minutes in range(70, 110, 5):
        assert run_at(minutes).needing == []
    again = run_at(110).needing
    assert [(n["enrolled"], n["told_for"]) for n in again] == [
        (iso(NOW + timedelta(minutes=70)), iso(minutes_ago(9000)))
    ]
    assert len(published) == 1


def test_a_waiting_ipad_is_none_of_due_not_yet_due_overdue_or_skipped():
    t = FakeJamf([held("5001", minutes_ago(9000)), held("5002", minutes_ago(3))])
    h = FakeHistory(last_run=iso(minutes_ago(5)))
    s = run_release(t, live(), NOW, logs()[1], history=h)
    c = s.counts()
    assert (c["HeldSeen"], c["EnrollmentNotComplete"], c["NotYetDue"]) == (2, 1, 1)
    assert (c["Due"], c["Overdue"], c["Skipped"], c["Deferred"]) == (0, 0, 0, 0)
    names = COUNT_NAMES
    assert (
        names.index("HistoryFailed")
        < names.index("EnrollmentNotComplete")
        < names.index("ReleasedEarly")
        < names.index("NeedsPerson")
    )


def test_without_a_store_a_run_releases_by_the_enrollment_time_alone():
    # run_release(history=None) is for callers with no store; the handler never runs live so.
    t = FakeJamf([held("5001", minutes_ago(9000))])
    s = run_release(t, live(), NOW, logs()[1])
    assert patched_ids(t) == ["5001"]
    assert (s.released, s.overdue, s.counts()["EnrollmentNotComplete"]) == (1, 1, 0)


# Fail closed: no state, no release


@pytest.mark.parametrize(
    ("failing", "step", "error", "state_loads"),
    [
        ({"fail_state": True}, "load_state", "InternalServerError", 1),
        ({"fail_load": True}, "load", "ProvisionedThroughputExceededException", 0),
    ],
)
@pytest.mark.parametrize("writes", [True, False])
def test_a_run_that_can_not_read_its_state_releases_nothing(
    failing, step, error, state_loads, writes
):
    enrolled = iso(minutes_ago(20))
    t = FakeJamf([held("5001", minutes_ago(20)), held("5002", minutes_ago(45))])
    h = FakeHistory(
        seen={"5001": SeenRecord(enrolled, "", "", "")}, last_run=iso(minutes_ago(5)), **failing
    )
    lines, log = logs()
    s = run_release(t, live(writes=writes), NOW, log, history=h)
    assert t.patches() == []
    assert (s.due, s.deferred, s.attempted, s.would_release) == (2, 2, 0, 0)
    assert (s.history_failed, s.counts()["HistoryFailed"]) == (1, 1)
    assert [x for x in lines if x["event"] == "release_deferred"] == [
        {"event": "release_deferred", "device_id": d, "reason": "state_unavailable"}
        for d in ("5002", "5001")
    ]
    assert [x for x in lines if x["event"] == "history_unavailable"] == [
        {"event": "history_unavailable", "step": step, "error": error}
    ]
    # Nothing is written over rows the run could not read, and the last good run stays put.
    assert (h.saved, h.recorded, h.last_run) == ([], [], iso(minutes_ago(5)))
    assert len(h.state_loads) == state_loads


# State writes and the last good run


def test_a_good_run_stores_its_start_as_the_last_good_run():
    for members in ([], [held("5001", minutes_ago(3))]):
        for writes in (True, False):
            h = FakeHistory(last_run=iso(minutes_ago(5)))
            at = NOW.replace(microsecond=400000)
            run_release(FakeJamf(members), live(writes=writes), at, logs()[1], history=h)
            assert h.last_run == iso(NOW)
            assert h.saved[-1] == ("save_last_run", iso(NOW))


@pytest.mark.parametrize("failing", ["save_seen", "save_last_run"])
def test_a_failed_state_write_keeps_the_last_good_run_so_the_next_run_accepts_the_same_time(
    failing,
):
    # An outage: the last good run was an hour ago and the iPad enrolled 30 minutes ago. The
    # run that accepts its time can't store what it saw. It goes by what it saw all the same
    # and sends the write, which Jamf takes and does not apply.
    t = FakeJamf([held("5001", minutes_ago(30))])
    t.ignore_patch.add("5001")
    was = iso(minutes_ago(60))
    h = FakeHistory(last_run=was, fail_save={failing})
    lines, log = logs()
    s = run_release(t, live(), NOW, log, history=h)
    assert (patched_ids(t), s.history_failed, h.last_run) == (["5001"], 1, was)
    assert [x["step"] for x in lines if x["event"] == "history_unavailable"] == [failing]
    # The next run looks back to the same last good run, so it accepts the time again (or
    # finds it accepted and seen held since that run) and sends again.
    h.fail_save = set()
    for minutes in (5, 10):
        s, lines = run_at(t, h, minutes)
        assert (waiting_lines(lines), setup_lines(lines), s.history_failed) == ([], [], 0)
        assert patched_ids(t) == ["5001"] * (minutes // 5 + 1), minutes
    assert h.last_run == iso(NOW + timedelta(minutes=10))


@pytest.mark.parametrize("failing", ["save_seen", "save_tracked", "save_last_run", "record"])
def test_a_failed_state_write_on_a_releasing_run_keeps_the_last_good_run_and_the_acceptance(
    failing,
):
    # Jamf takes the write without answering, so the iPad is still held on the next run.
    t = FakeJamf([held("5001", minutes_ago(30))])
    t.patch_errors["5001"] = HttpError("PATCH timed out", no_reply=True)
    was = iso(minutes_ago(5))
    h = ready(fail_save={failing}, fail_record=failing == "record")
    lines, log = logs()
    s = run_release(t, live(), NOW, log, history=h)
    # The decision stands: the release went out.
    assert (patched_ids(t), s.sent, s.history_failed) == (["5001"], 1, 1)
    assert [x["step"] for x in lines if x["event"] == "history_unavailable"] == [failing]
    assert h.last_run == was
    # No state write is tried after the one that failed.
    order = ["save_seen", "record", "save_tracked", "save_last_run"]
    assert [x[0] for x in h.saved] == [n for n in order[: order.index(failing)] if n != "record"]
    # The next run still counts the acceptance: the last good run saw the iPad held.
    h.fail_save, h.fail_record = set(), False
    later = NOW + timedelta(minutes=5)
    s = run_release(t, live(), later, logs()[1], history=h)
    assert (patched_ids(t), s.sent, s.history_failed) == (["5001", "5001"], 1, 0)
    assert h.last_run == iso(later)


def test_a_preview_keeps_the_state_and_sends_nothing():
    was = iso(minutes_ago(9000))
    t = FakeJamf(
        [held("5001", minutes_ago(12)), held("5002", minutes_ago(9000)), held("5003", NOW)]
    )
    last = iso(minutes_ago(5))
    h = FakeHistory(
        last_run=last,
        seen={"5001": accepted(iso(minutes_ago(12))), "5003": SeenRecord(was, was, "", "")},
    )
    lines, log = logs()
    s = run_release(t, config(overdue_after=timedelta(minutes=40)), NOW, log, history=h)
    assert t.patches() == []
    assert (s.would_release, s.not_yet_due, s.counts()["EnrollmentNotComplete"]) == (1, 1, 1)
    assert [x["device_id"] for x in lines if x["event"] == "would_release"] == ["5001"]
    due = iso(minutes_ago(12))
    assert h.seen == {
        "5001": read_on(accepted(due, iso(NOW))),
        "5002": SeenRecord("", "", iso(NOW), iso(NOW), iso(NOW)),
        # Accepted by this run, and not yet due: its history is not read.
        "5003": SeenRecord(iso(NOW), was, "", "", iso(NOW)),
    }
    assert t.history_reads() == ["5001"]
    assert (h.last_run, h.tracked, h.recorded) == (iso(NOW), (), [])


# Confirm, track and verify: every send is checked again after it has landed


def in_reads(t):
    """The filters of the several-ids detail reads, in order."""
    filters = [parse_qs(urlsplit(c[1]).query).get("filter", [""])[0] for c in t.calls]
    return [f for f in filters if f.startswith("mobileDeviceId=in=")]


def test_a_release_read_back_is_stored_as_the_time_the_ipad_was_released_for():
    enrolled = iso(minutes_ago(12))
    t = FakeJamf([held("5001", minutes_ago(12))])
    h = ready()
    s = run_release(t, live(), NOW, logs()[1], history=h)
    assert s.released == 1
    assert h.seen["5001"] == read_on(accepted(enrolled, iso(NOW)))._replace(released_for=enrolled)


@pytest.mark.parametrize("outcome", ["sent", "mismatch", "refused"])
def test_a_write_not_read_back_released_is_not_stored_as_released(outcome):
    enrolled = iso(minutes_ago(12))
    t = FakeJamf([held("5001", minutes_ago(12))])
    if outcome == "sent":
        t.patch_errors["5001"] = HttpError("PATCH timed out", no_reply=True)
    elif outcome == "refused":
        t.patch_errors["5001"] = HttpError("PATCH failed: HTTP 422", status=422)
    else:
        t.ignore_patch.add("5001")
    h = ready()
    run_release(t, live(), NOW, logs()[1], history=h)
    assert h.recorded == [("5001", outcome)]
    assert h.seen["5001"] == read_on(accepted(enrolled, iso(NOW)))


def test_a_held_member_reading_released_is_stored_as_released_for_its_enrollment_time():
    # The hold group has not caught up with the value yet, or a person set it by hand.
    new, old = iso(minutes_ago(12)), iso(minutes_ago(9000))
    since, last = iso(minutes_ago(20)), iso(minutes_ago(5))
    t = FakeJamf(
        [
            held("5001", minutes_ago(12), value=[RELEASED]),
            held("5002", minutes_ago(9000), value=[RELEASED]),
            held("5003", minutes_ago(12), value=[RELEASED]),
        ]
    )
    h = FakeHistory(
        last_run=iso(minutes_ago(5)),
        seen={"5001": SeenRecord(new, "", "", ""), "5002": SeenRecord("", "", since, last)},
    )
    s = run_release(t, live(), NOW, logs()[1], history=h)
    assert (s.already_released, t.patches()) == (3, [])
    assert h.seen == {
        "5001": SeenRecord(new, new, "", ""),
        "5002": SeenRecord("", old, "", ""),
        "5003": SeenRecord("", new, "", ""),
    }
    # The next run finds them stored and writes none of them again.
    h.saved.clear()
    run_release(t, live(), NOW + timedelta(minutes=5), logs()[1], history=h)
    assert [x for x in h.saved if x[0] == "save_seen"] == []


def test_every_write_jamf_took_is_tracked_with_its_run_s_time_and_a_refused_one_is_not():
    enrolled = enrolled_at(12)
    t = FakeJamf([aged(i, 12) for i in ("5001", "5002", "5003", "5004")])
    t.patch_errors["5002"] = HttpError("PATCH failed: HTTP 422", status=422)
    t.ignore_patch.add("5003")
    t.patch_errors["5004"] = HttpError("PATCH timed out", no_reply=True)
    h = ready()
    run_release(t, live(), NOW.replace(microsecond=400000), logs()[1], history=h)
    assert h.recorded == [
        ("5001", "released"),
        ("5002", "refused"),
        ("5003", "mismatch"),
        ("5004", "sent"),
    ]
    assert h.tracked == (
        Tracked("5001", enrolled, iso(NOW)),
        Tracked("5003", enrolled, iso(NOW)),
        Tracked("5004", enrolled, iso(NOW)),
    )
    # None of them is read again in the run that sent it: its write may not have landed.
    assert in_reads(t) == []


def test_tracked_sends_drop_after_track_for_and_a_later_send_takes_an_earlier_one_s_place():
    assert rel_const("TRACK_FOR") == timedelta(minutes=30)
    old, newer = iso(minutes_ago(600)), iso(minutes_ago(22))
    t = FakeJamf([held("5003", minutes_ago(12))])
    t.patch_errors["5003"] = HttpError("PATCH timed out", no_reply=True)
    h = ready(
        tracked=(
            Tracked("5001", old, iso(minutes_ago(30))),  # exactly TRACK_FOR ago: kept
            Tracked("5002", old, iso(minutes_ago(30, 1))),  # a second older: dropped
            Tracked("5003", old, iso(minutes_ago(25))),  # sent again this run
            Tracked("5004", old, "soon"),  # a time the job can't read: dropped
            Tracked("5005", newer, iso(minutes_ago(10))),  # the later of two sends to 5005: kept
            Tracked("5005", old, iso(minutes_ago(20))),
            Tracked("5006", old, iso(minutes_ago(20))),
            Tracked("5006", newer, iso(minutes_ago(10))),  # the later one, listed second: kept
        ),
    )
    run_release(t, live(), NOW, logs()[1], history=h)
    assert sorted(h.tracked) == [
        Tracked("5001", old, iso(minutes_ago(30))),
        Tracked("5003", iso(minutes_ago(12)), iso(NOW)),
        Tracked("5005", newer, iso(minutes_ago(10))),
        Tracked("5006", newer, iso(minutes_ago(10))),
    ]


def test_the_tracked_list_is_written_only_when_it_changed():
    old = iso(minutes_ago(600))
    kept = (Tracked("5001", old, iso(minutes_ago(10))),)
    h = FakeHistory(last_run=iso(minutes_ago(5)), tracked=kept)
    run_release(FakeJamf([]), live(), NOW, logs()[1], history=h)
    assert [x[0] for x in h.saved] == ["save_last_run"]
    assert h.tracked == kept


@pytest.mark.parametrize("device_id", ["5001);x", "50 01", "", "\u0665\u0660\u0660\u0661"])
def test_a_tracked_id_that_is_not_ascii_digits_never_reaches_a_jamf_filter(device_id):
    h = FakeHistory(
        last_run=iso(minutes_ago(5)),
        tracked=(Tracked(device_id, iso(minutes_ago(20)), iso(minutes_ago(5))),),
    )
    t = FakeJamf([])
    run_release(t, live(), NOW, logs()[1], history=h)
    assert in_reads(t) == []
    assert h.tracked == ()
    assert h.state_loads == [[]]


def test_tracked_ipads_outside_the_hold_group_are_read_in_one_query_after_the_sends():
    enrolled = iso(minutes_ago(20))
    t = FakeJamf(
        [
            held("5003", minutes_ago(20)),  # still held: sent again this run
            held("5004", minutes_ago(20), value=[RELEASED]),  # the hold group is catching up
        ],
        outside=[held("5001", minutes_ago(20), value=[RELEASED])],
    )
    h = FakeHistory(
        last_run=iso(minutes_ago(5)),
        seen={"5003": accepted(enrolled)},
        tracked=(
            Tracked("5001", enrolled, iso(minutes_ago(5))),
            Tracked("5002", enrolled, iso(minutes_ago(10))),
            Tracked("5003", enrolled, iso(minutes_ago(5))),
            Tracked("5004", enrolled, iso(minutes_ago(5))),
        ),
    )
    lines, log = logs()
    s = run_release(t, live(), NOW, log, history=h)
    # One query, oldest send first, for the two the group read did not return.
    assert in_reads(t) == ["mobileDeviceId=in=(5002,5001)"]
    index = [c[1] for c in t.calls].index(next(c[1] for c in t.calls if "%3Din%3D" in c[1]))
    assert index > max(i for i, c in enumerate(t.calls) if c[0] == "PATCH")
    q = parse_qs(urlsplit(t.calls[index][1]).query)
    assert q["section"] == ["GENERAL", "EXTENSION_ATTRIBUTES", "HARDWARE"]
    assert (q["page"], q["page-size"]) == (["0"], ["100"])
    # It waits the default time, like a hold-group page; only the write and its read-back
    # wait the short time.
    assert t.timeouts == [("PATCH", WRITE_TIMEOUT_SECONDS), ("GET", WRITE_TIMEOUT_SECONDS)]
    assert (s.released, s.counts()["ReleasedEarly"], s.aborted) == (1, 0, False)
    assert_no_device_details(lines)


@pytest.mark.parametrize("tracked_ids", [(), ("5001",), ("5001", "5002")])
def test_no_tracked_read_is_made_when_every_tracked_ipad_is_held_or_was_just_sent(tracked_ids):
    enrolled = iso(minutes_ago(20))
    t = FakeJamf([held("5001", minutes_ago(20)), held("5002", minutes_ago(3))])
    h = FakeHistory(
        last_run=iso(minutes_ago(5)),
        seen={"5001": accepted(enrolled)},
        tracked=tuple(Tracked(d, enrolled, iso(minutes_ago(5))) for d in tracked_ids),
    )
    s = run_release(t, live(), NOW, logs()[1], history=h)
    assert (s.released, in_reads(t)) == (1, [])
    # With nothing tracked outside the hold group the state is read once.
    assert h.state_loads == [["5001", "5002"]]


def test_a_tracked_release_that_landed_for_its_enrollment_is_confirmed_once():
    enrolled = iso(minutes_ago(20))
    kept = (
        Tracked("5001", enrolled, iso(minutes_ago(5))),
        Tracked("5002", enrolled, iso(minutes_ago(5))),
    )
    t = FakeJamf(
        [],
        outside=[
            held("5001", minutes_ago(20), value=[RELEASED]),
            held("5002", minutes_ago(20), value=[RELEASED]),
        ],
    )
    h = FakeHistory(
        last_run=iso(minutes_ago(5)), seen={"5001": SeenRecord(enrolled, "", "", "")}, tracked=kept
    )
    lines, log = logs()
    s = run_release(t, live(), NOW, log, history=h)
    assert h.seen == {
        "5001": SeenRecord(enrolled, enrolled, "", ""),
        "5002": SeenRecord("", enrolled, "", ""),
    }
    assert (s.counts()["ReleasedEarly"], s.counts()["NeedsPerson"], s.needing) == (0, 0, [])
    assert not [x for x in lines if x["event"] == "released_early"]
    # It stays tracked for the rest of TRACK_FOR; the next run reads its row and writes nothing.
    assert h.tracked == kept
    assert h.state_loads == [[], ["5001", "5002"]]
    h.saved.clear()
    run_release(t, live(), NOW + timedelta(minutes=5), logs()[1], history=h)
    assert [x[0] for x in h.saved] == ["save_last_run"]


@pytest.mark.parametrize(
    ("new_enrollment", "early"),
    [
        (minutes_ago(3), True),  # setup finished after the send
        (minutes_ago(14, 59), True),  # a second short of release_after before the send
        (minutes_ago(15), False),  # exactly release_after before the send: a full hold
        (minutes_ago(25), False),
    ],
)
def test_a_release_that_landed_after_a_later_enrollment_finished_is_released_during_setup(
    new_enrollment, early
):
    sent_for, sent_at = iso(minutes_ago(600)), iso(minutes_ago(5))
    t = FakeJamf([], outside=[held("5001", new_enrollment, value=[RELEASED])])
    h = FakeHistory(last_run=iso(minutes_ago(5)), tracked=(Tracked("5001", sent_for, sent_at),))
    lines, log = logs()
    s = run_release(t, live(), NOW, log, history=h)
    assert "released_during_setup" in rel_const("NEEDS_PERSON")
    flagged = [x for x in lines if x["event"] == "released_early"]
    if not early:
        assert (flagged, s.needing, s.counts()["ReleasedEarly"]) == ([], [], 0)
        assert s.counts()["NeedsPerson"] == 0
        return
    assert flagged == [
        {
            "event": "released_early",
            "device_id": "5001",
            "enrolled": iso(new_enrollment),
            "sent_at": sent_at,
            "serial": "TESTSERIAL01",
            "asset_tag": "10000000000001",
        }
    ]
    assert (s.counts()["ReleasedEarly"], s.counts()["NeedsPerson"]) == (1, 1)
    assert s.needing == [
        {
            "device_id": "5001",
            "status": "released_during_setup",
            # The later enrollment: one email for each enrollment released into.
            "enrolled": iso(new_enrollment),
            "minutes_since_enrolled": int((NOW - new_enrollment).total_seconds() // 60),
            "serial": "TESTSERIAL01",
            "asset_tag": "10000000000001",
            "sends": 1,
            "first_sent": sent_at,
            "last_sent": sent_at,
        }
    ]
    # The iPad is released for the enrollment it now has, and reported for it.
    landed = iso(new_enrollment)
    assert [x for x in h.saved if x[0] == "save_seen"] == [
        ("save_seen", "5001", SeenRecord("", landed, "", "", "", landed))
    ]
    assert s.overdue == 0 and not s.aborted
    assert_no_device_details(lines)


def test_a_tracked_release_with_the_enrollment_time_unchanged_is_not_flagged():
    # Sent a second after the enrollment time (never so in a real run): with its setup
    # finished before the send, only a later enrollment makes a release early, whatever the
    # times.
    enrolled = minutes_ago(5)
    t = FakeJamf([], outside=[held("5001", enrolled, value=[RELEASED])])
    t.configured["5001"] = enrolled
    kept = (Tracked("5001", iso(enrolled), iso(minutes_ago(4, 59))),)
    h = FakeHistory(last_run=iso(minutes_ago(5)), tracked=kept)
    _lines, log = logs()
    s = run_release(t, live(), NOW, log, history=h)
    assert (s.counts()["ReleasedEarly"], s.needing) == (0, [])
    assert h.seen["5001"].released_for == iso(enrolled)


@pytest.mark.parametrize(
    ("serial", "asset_tag"), [("bad serial!", "12a4"), (None, None), ("Cart 3 iPad 12", "x" * 30)]
)
def test_a_released_early_line_logs_null_for_a_serial_or_asset_tag_of_the_wrong_shape(
    serial, asset_tag
):
    early = device(
        "5001", enrolled=iso(minutes_ago(3)), value=[RELEASED], serial=serial, asset_tag=asset_tag
    )
    h = FakeHistory(
        last_run=iso(minutes_ago(5)),
        tracked=(Tracked("5001", iso(minutes_ago(600)), iso(minutes_ago(5))),),
    )
    lines, log = logs()
    s = run_release(FakeJamf([], outside=[early]), live(), NOW, log, history=h)
    (line,) = [x for x in lines if x["event"] == "released_early"]
    assert (line["serial"], line["asset_tag"]) == (None, None)
    assert (s.needing[0]["serial"], s.needing[0]["asset_tag"]) == (None, None)
    assert set(line) == {"event", "device_id", "enrolled", "sent_at", "serial", "asset_tag"}


def test_a_tracked_ipad_still_in_the_hold_group_is_checked_from_the_group_read():
    sent_for, sent_at = iso(minutes_ago(600)), iso(minutes_ago(5))
    t = FakeJamf(
        [
            held("5001", minutes_ago(3), value=[RELEASED]),  # released into a later enrollment
            held("5002", minutes_ago(3)),  # held again with a blank value: the hold is working
        ]
    )
    h = FakeHistory(
        last_run=iso(minutes_ago(5)),
        tracked=(Tracked("5001", sent_for, sent_at), Tracked("5002", sent_for, sent_at)),
    )
    lines, log = logs()
    s = run_release(t, live(), NOW, log, history=h)
    assert in_reads(t) == []
    assert [x["device_id"] for x in lines if x["event"] == "released_early"] == ["5001"]
    assert [(n["device_id"], n["status"]) for n in s.needing] == [("5001", "released_during_setup")]
    assert (s.counts()["ReleasedEarly"], s.already_released, s.not_yet_due) == (1, 1, 1)


def test_a_tracked_ipad_jamf_no_longer_returns_is_ignored():
    kept = (Tracked("5001", iso(minutes_ago(20)), iso(minutes_ago(5))),)
    t = FakeJamf([])
    h = FakeHistory(last_run=iso(minutes_ago(5)), tracked=kept)
    _lines, log = logs()
    s = run_release(t, live(), NOW, log, history=h)
    assert in_reads(t) == ["mobileDeviceId=in=(5001)"]
    assert (s.counts()["ReleasedEarly"], s.needing, s.aborted, s.history_failed) == (
        0,
        [],
        False,
        0,
    )
    assert (h.tracked, h.last_run) == (kept, iso(NOW))
    assert [x for x in h.saved if x[0] == "save_seen"] == []


def test_tracked_records_of_the_wrong_shape_or_not_asked_for_are_ignored():
    kept = (Tracked("5001", iso(minutes_ago(600)), iso(minutes_ago(5))),)
    t = FakeJamf([])
    real = t.__call__
    junk = [
        "x",
        7,
        None,
        {"mobileDeviceId": "50 01"},
        {"mobileDeviceId": "5001", "general": "x", "extensionAttributes": "x"},
        held("5009", minutes_ago(3), value=[RELEASED]),
    ]

    def odd(method, path, body=None, **kw):
        if "%3Din%3D" in path:
            return {"totalCount": len(junk), "results": junk}
        return real(method, path, body, **kw)

    h = FakeHistory(last_run=iso(minutes_ago(5)), tracked=kept)
    lines, log = logs()
    s = run_release(odd, live(), NOW, log, history=h)
    assert (s.counts()["ReleasedEarly"], s.needing, s.aborted) == (0, [], False)
    assert not [x for x in lines if x["event"] == "released_early"]


@pytest.mark.parametrize(
    ("reply", "reason", "error"),
    [
        (HttpError("GET failed: HTTP 503", status=503), "http_503", HttpError),
        (HttpError("GET failed: TimeoutError", no_reply=True), "no_response", HttpError),
        (None, "unreadable", JamfError),  # a 404, or an empty body
        (["x"], "unreadable", JamfError),
        ({"results": "x"}, "unreadable", JamfError),
    ],
)
def test_a_tracked_read_that_fails_stops_the_run_as_a_jamf_failure_and_keeps_its_counts(
    reply, reason, error
):
    # The check that every send landed where it should is part of the run: a run that could
    # not make it reports as not completed, so the errors alarm says so.
    kept = (Tracked("5001", iso(minutes_ago(20)), iso(minutes_ago(5))),)
    t = FakeJamf([held("5002", minutes_ago(12))])
    real = t.__call__

    def broken(method, path, body=None, **kw):
        if "%3Din%3D" in path:
            if isinstance(reply, Exception):
                raise reply
            return reply
        return real(method, path, body, **kw)

    h = ready(tracked=kept)
    h.settle(t)
    lines, log = logs()
    s = run_release(broken, live(), NOW, log, history=h)
    assert (s.released, s.aborted) == (1, True)
    assert isinstance(s.abort_error, error)
    assert {"event": "tracked_check_failed", "reason": reason} in lines
    # The sends stay tracked for the next run, and the run still counts as one that looked.
    assert h.tracked == (*kept, Tracked("5002", iso(minutes_ago(12)), iso(NOW)))
    assert h.last_run == iso(NOW)


def test_a_tracked_read_that_does_not_fit_the_jamf_deadline_is_left_for_the_next_run():
    kept = (Tracked("5001", iso(minutes_ago(20)), iso(minutes_ago(5))),)
    t = FakeJamf([], outside=[held("5001", minutes_ago(3), value=[RELEASED])])
    clock = [0.0]
    real = t.__call__

    def late(method, path, body=None, **kw):
        reply = real(method, path, body, **kw)
        if "/mobile-devices/detail" in path:
            clock[0] = JAMF_DEADLINE_SECONDS - TIMEOUT_SECONDS + 1
        return reply

    h = FakeHistory(last_run=iso(minutes_ago(5)), tracked=kept)
    lines, log = logs()
    s = run_release(late, live(), NOW, log, clock=lambda: clock[0], history=h)
    assert in_reads(t) == []
    assert {"event": "tracked_check_skipped", "reason": "out_of_time", "count": 1} in lines
    assert (s.aborted, s.counts()["ReleasedEarly"], h.tracked) == (False, 0, kept)


def test_a_tracked_read_cut_off_by_the_client_s_deadline_is_left_for_the_next_run():
    kept = (Tracked("5001", iso(minutes_ago(20)), iso(minutes_ago(5))),)
    t = FakeJamf([])
    real = t.__call__

    def cut(method, path, body=None, **kw):
        if "%3Din%3D" in path:
            raise HttpError("GET not sent: deadline reached", deadline_reached=True)
        return real(method, path, body, **kw)

    h = FakeHistory(last_run=iso(minutes_ago(5)), tracked=kept)
    lines, log = logs()
    s = run_release(cut, live(), NOW, log, history=h)
    assert {"event": "tracked_check_skipped", "reason": "out_of_time", "count": 1} in lines
    assert (s.aborted, h.tracked) == (False, kept)


def test_no_tracked_read_follows_a_jamf_wide_failure_in_the_same_run():
    kept = (Tracked("5001", iso(minutes_ago(20)), iso(minutes_ago(5))),)
    t = FakeJamf([held("5002", minutes_ago(12))])
    t.patch_errors["5002"] = HttpError("PATCH failed: HTTP 503", status=503)
    h = ready(tracked=kept)
    s = run_release(t, live(), NOW, logs()[1], history=h)
    assert (s.aborted, in_reads(t), h.tracked) == (True, [], kept)


def test_a_preview_checks_tracked_sends_too():
    # Writes turned off within TRACK_FOR of a send: the send is still checked.
    kept = (Tracked("5001", iso(minutes_ago(600)), iso(minutes_ago(5))),)
    t = FakeJamf([], outside=[held("5001", minutes_ago(3), value=[RELEASED])])
    h = FakeHistory(last_run=iso(minutes_ago(5)), tracked=kept)
    s = run_release(t, live(writes=False), NOW, logs()[1], history=h)
    assert [(n["device_id"], n["status"]) for n in s.needing] == [("5001", "released_during_setup")]
    assert t.patches() == []


def test_a_failed_state_read_for_tracked_ipads_releases_nothing():
    enrolled = iso(minutes_ago(20))
    t = FakeJamf([held("5002", minutes_ago(20))])

    class FailsOnTheSecondRead(FakeHistory):
        def load_state(self, device_ids):
            state = super().load_state(device_ids)
            if len(self.state_loads) == 2:
                raise HistoryError("InternalServerError")
            return state

    h = FailsOnTheSecondRead(
        last_run=iso(minutes_ago(5)),
        seen={"5002": SeenRecord(enrolled, "", "", "")},
        tracked=(Tracked("5001", enrolled, iso(minutes_ago(5))),),
    )
    lines, log = logs()
    s = run_release(t, live(), NOW, log, history=h)
    assert (t.patches(), s.deferred, s.history_failed, h.saved) == ([], 1, 1, [])
    assert {
        "event": "release_deferred",
        "device_id": "5002",
        "reason": "state_unavailable",
    } in lines
    assert in_reads(t) == []


# Two setup sequences, run by run


def run_at(t, h, minutes, **kw):
    lines, log = logs()
    s = run_release(t, live(**kw), NOW + timedelta(minutes=minutes), log, history=h)
    return s, lines


def test_an_ipad_erased_again_after_its_release_is_held_through_setup_and_never_flagged():
    first = NOW - timedelta(minutes=12)
    t = FakeJamf([held("5001", first)])
    h = ready()
    s, _ = run_at(t, h, 0)
    assert s.released == 1
    # Erased at +3. Jamf clears the value before the new setup finishes, so the iPad is back
    # in the hold group at +5 with the enrollment time it was released for.
    t.members["5001"] = held("5001", first)
    s, lines = run_at(t, h, 5)
    assert (waiting_lines(lines), s.overdue, s.counts()["ReleasedEarly"]) == (["5001"], 0, 0)
    # Setup finishes at +8; Jamf clears the value again and the time changes.
    second = NOW + timedelta(minutes=8)
    t.members["5001"] = held("5001", second)
    for minutes in (10, 15):
        s, lines = run_at(t, h, minutes)
        assert (s.not_yet_due, waiting_lines(lines), len(t.patches())) == (1, [], 1)
        assert s.counts()["ReleasedEarly"] == 0
    s, _ = run_at(t, h, 20)
    assert (s.released, len(t.patches())) == (1, 2)
    assert h.tracked == (Tracked("5001", iso(second), iso(NOW + timedelta(minutes=20))),)
    # It leaves the hold group; the runs that follow check it and find nothing wrong.
    t.outside["5001"] = t.members.pop("5001")
    t.order.remove("5001")
    for minutes in (25, 30, 55):
        s, lines = run_at(t, h, minutes)
        assert (s.counts()["ReleasedEarly"], s.needing, s.held_seen) == (0, [], 0)
    sent = NOW + timedelta(minutes=20)
    assert h.seen["5001"] == read_on(accepted(iso(second), iso(sent)), sent)._replace(
        released_for=iso(second)
    )
    assert h.tracked == ()


def test_an_enrollment_that_finishes_while_a_release_write_is_in_flight_is_flagged_next_run():
    first = NOW - timedelta(minutes=12)
    t = FakeJamf([held("5001", first)])
    t.patch_errors["5001"] = HttpError("PATCH timed out", no_reply=True)
    h = ready()
    s, _ = run_at(t, h, 0)
    assert (s.sent, h.tracked) == (1, (Tracked("5001", iso(first), iso(NOW)),))
    # The iPad had been erased: its new setup finishes at +1 and the write lands at +3, so it
    # is Released and out of the hold group with apps installing during setup.
    second = NOW + timedelta(minutes=1)
    t.outside["5001"] = held("5001", second, value=[RELEASED])
    del t.members["5001"]
    t.order.remove("5001")
    s, lines = run_at(t, h, 5)
    assert [x for x in lines if x["event"] == "released_early"] == [
        {
            "event": "released_early",
            "device_id": "5001",
            "enrolled": iso(second),
            "sent_at": iso(NOW),
            "serial": "TESTSERIAL01",
            "asset_tag": "10000000000001",
        }
    ]
    assert [(n["status"], n["enrolled"], n["minutes_since_enrolled"]) for n in s.needing] == [
        ("released_during_setup", iso(second), 4)
    ]


def test_every_held_ipad_is_counted_exactly_once():
    old = iso(minutes_ago(9000))
    t = FakeJamf(
        [
            held("5001", minutes_ago(12)),  # due
            held("5002", minutes_ago(3)),  # not yet due
            held("5003", minutes_ago(9000)),  # waiting for an enrollment
            held("5004", minutes_ago(12), value=[RELEASED]),  # skipped
            device("5005", enrolled=None),  # skipped
            device("5006", shared=False),  # skipped
            held("5007", minutes_ago(50)),  # due and overdue
            held("5008", minutes_ago(9000)),  # accepted on an earlier run: due and overdue
            held("5009", minutes_ago(50), awaiting=True),  # still in setup
        ]
    )
    was = {i: minutes_ago(m) for i, m in (("5001", 12), ("5007", 50), ("5009", 50))}
    h = FakeHistory(
        last_run=iso(minutes_ago(5)),
        seen={"5008": accepted(old)} | {i: accepted(iso(e)) for i, e in was.items()},
    )
    s = run_release(t, live(writes=False), NOW, logs()[1], history=h)
    assert (s.due, s.not_yet_due, s.skipped, s.enrollment_not_complete) == (3, 1, 3, 1)
    assert s.setup_not_finished == 1
    assert (
        s.held_seen
        == s.due + s.not_yet_due + s.skipped + s.enrollment_not_complete + s.setup_not_finished
        == 9
    )
    assert s.overdue == 2


@pytest.mark.parametrize("last_run", ["0001-01-01T00:00:00Z", "9999-12-31T23:59:59Z", None])
@pytest.mark.parametrize("enrolled", ["0001-01-01T00:00:00.000Z", "9999-12-31T23:59:59.999Z"])
def test_a_time_at_either_end_of_the_calendar_never_stops_a_run(last_run, enrolled):
    stored = enrolled[:19] + "Z"
    t = FakeJamf(
        [device("5001", enrolled=enrolled), device("5002", enrolled=enrolled, value=[RELEASED])],
        outside=[device("5003", enrolled=enrolled, value=[RELEASED])],
    )
    h = FakeHistory(
        last_run=last_run,
        tracked=(Tracked("5003", iso(minutes_ago(600)), iso(minutes_ago(5))),),
    )
    s = run_release(t, live(), NOW, logs()[1], history=h)
    assert (s.held_seen, s.aborted, s.history_failed) == (2, False, 0)
    assert h.last_run == iso(NOW)
    assert h.seen["5002"] == SeenRecord("", stored, "", "")
    # A release can only be early for an enrollment that came after it.
    assert s.counts()["ReleasedEarly"] == (1 if enrolled.startswith("9999") else 0)


def test_times_are_written_with_a_four_digit_year():
    # The store takes a time only in this shape, and some platforms write year 1 as "1".
    from jamf_automations.shared_ipad_release import release as rel

    assert rel._iso(datetime(1, 1, 1, tzinfo=UTC)) == "0001-01-01T00:00:00Z"
    assert rel._iso(datetime(987, 6, 5, 4, 3, 2, 999999, tzinfo=UTC)) == "0987-06-05T04:03:02Z"
    assert rel._parse_iso("0001-01-01T00:00:00Z") == datetime(1, 1, 1, tzinfo=UTC)


# An acceptance holds only while every good run sees the iPad held


def hold(t, dev):
    """Put dev in the hold group, as Jamf does when its release value is blank."""
    dev_id = dev["mobileDeviceId"]
    t.outside.pop(dev_id, None)
    if dev_id not in t.members:
        t.order.append(dev_id)
    t.members[dev_id] = dev


def leave(t, dev):
    """Take dev out of the hold group; Jamf still has it."""
    dev_id = dev["mobileDeviceId"]
    if t.members.pop(dev_id, None) is not None:
        t.order.remove(dev_id)
    t.outside[dev_id] = dev


WEEKS = 30 * 24 * 60  # minutes; a seen row lasts 90 days


def test_each_run_stamps_a_held_ipad_that_is_not_released_and_no_other():
    t = FakeJamf(
        [
            held("5001", minutes_ago(3)),  # accepted, not yet due
            held("5002", minutes_ago(9000)),  # waiting
            held("5003", minutes_ago(3), value=[RELEASED]),
            device("5004", shared=False),
            device("5005", enrolled=None),
        ]
    )
    h = FakeHistory(last_run=iso(minutes_ago(5)))
    for minutes in (0, 5):
        run_at(t, h, minutes, writes=False)
        at = iso(NOW + timedelta(minutes=minutes))
        new = iso(minutes_ago(3))
        assert h.seen == {
            "5001": SeenRecord(new, "", "", "", at),
            "5002": SeenRecord("", "", iso(NOW), at, at, ""),
            "5003": SeenRecord("", iso(minutes_ago(3)), "", "", "", ""),
        }


def test_an_accepted_ipad_released_by_hand_and_erased_weeks_later_waits_for_its_enrollment():
    first = minutes_ago(8)
    t = FakeJamf([held("5001", first)])
    h = FakeHistory(last_run=iso(minutes_ago(5)))
    s, _ = run_at(t, h, 0)
    assert (s.not_yet_due, h.seen["5001"]) == (1, SeenRecord(iso(first), "", "", "", iso(NOW)))
    # A person sets the value to Released at +1. The iPad leaves the hold group before any run
    # reads it Released, so the job never stores a release for this enrollment time.
    leave(t, held("5001", first, value=[RELEASED]))
    s, _ = run_at(t, h, 5)
    assert (s.held_seen, t.patches(), h.seen["5001"].released_for) == (0, [], "")
    # Weeks later it is erased. Jamf clears the value and puts it back in the hold group while
    # it still reports the enrollment time the job once accepted.
    run_at(t, h, WEEKS - 5)
    hold(t, held("5001", first))
    for minutes in (WEEKS, WEEKS + 5, WEEKS + 10):
        s, lines = run_at(t, h, minutes)
        assert (waiting_lines(lines), t.patches()) == (["5001"], []), minutes
        assert (s.due, s.overdue, s.not_yet_due) == (0, 0, 0)
        assert h.seen["5001"].enrolled == ""
    # Setup finishes at +12: the time changes, and the release goes 10 minutes after it.
    second = NOW + timedelta(minutes=WEEKS + 12)
    hold(t, held("5001", second))
    for minutes in (WEEKS + 15, WEEKS + 20):
        s, lines = run_at(t, h, minutes)
        assert (s.not_yet_due, waiting_lines(lines), t.patches()) == (1, [], [])
    s, _ = run_at(t, h, WEEKS + 25)
    assert (s.released, patched_ids(t)) == (1, ["5001"])


def test_a_write_that_landed_while_the_job_was_not_running_never_releases_a_later_erase():
    first = minutes_ago(12)
    t = FakeJamf([held("5001", first)])
    t.patch_errors["5001"] = HttpError("PATCH timed out", no_reply=True)
    h = ready()
    s, _ = run_at(t, h, 0)
    assert (s.sent, h.tracked) == (1, (Tracked("5001", iso(first), iso(NOW)),))
    assert h.seen["5001"] == read_on(accepted(iso(first), iso(NOW)))
    # The write lands at +3 and the iPad leaves the hold group. The job does not run again for
    # 45 minutes, so the send is older than TRACK_FOR and is dropped without a check: no run
    # ever reads this iPad Released.
    leave(t, held("5001", first, value=[RELEASED]))
    s, lines = run_at(t, h, 45)
    assert (h.tracked, in_reads(t), h.seen["5001"].released_for) == ((), [], "")
    assert (s.held_seen, len(t.patches())) == (0, 1)
    # Weeks later it is erased and is back in the hold group, value blank, same time.
    run_at(t, h, WEEKS - 5)
    hold(t, held("5001", first))
    for minutes in (WEEKS, WEEKS + 5):
        s, lines = run_at(t, h, minutes)
        assert (waiting_lines(lines), len(t.patches())) == (["5001"], 1), minutes
        assert (s.due, s.overdue, s.counts()["ReleasedEarly"]) == (0, 0, 0)


def released_during_setup():
    """An iPad whose release, sent at NOW with no reply, landed after its next setup finished
    at +1, and the run at +5 that reports it. Returns the fakes and that enrollment time."""
    first = minutes_ago(12)
    t = FakeJamf([held("5001", first)])
    t.patch_errors["5001"] = HttpError("PATCH timed out", no_reply=True)
    h = ready()
    run_at(t, h, 0)
    second = NOW + timedelta(minutes=1)
    leave(t, held("5001", second, value=[RELEASED]))
    s, lines = run_at(t, h, 5)
    assert [x["enrolled"] for x in lines if x["event"] == "released_early"] == [iso(second)]
    assert (s.counts()["ReleasedEarly"], s.counts()["NeedsPerson"]) == (1, 1)
    return t, h, second


def test_an_ipad_released_during_setup_and_erased_again_waits_for_the_next_enrollment():
    t, h, second = released_during_setup()
    # The release is stored for the enrollment it landed on.
    first = iso(minutes_ago(12))
    assert h.seen["5001"] == read_on(accepted(first, iso(NOW)))._replace(
        released_for=iso(second), early_for=iso(second)
    )
    # The email says erase it and set it up again. Erased at +6: back in the hold group at +8
    # with a blank value and the time of the setup it was released into, five minutes old.
    hold(t, held("5001", second))
    for minutes in (10, 15):
        s, lines = run_at(t, h, minutes)
        assert (waiting_lines(lines), len(t.patches())) == (["5001"], 1), minutes
        assert (s.due, s.not_yet_due, s.counts()["ReleasedEarly"]) == (0, 0, 0)
    # The third setup finishes at +17 and is released 10 minutes later.
    third = NOW + timedelta(minutes=17)
    hold(t, held("5001", third))
    del t.patch_errors["5001"]
    for minutes in (20, 25):
        s, lines = run_at(t, h, minutes)
        assert (s.not_yet_due, waiting_lines(lines), len(t.patches())) == (1, [], 1)
    s, _ = run_at(t, h, 30)
    assert (s.released, len(t.patches()), s.counts()["ReleasedEarly"]) == (1, 2, 0)


def test_a_release_during_setup_is_reported_once_for_its_enrollment():
    t, h, second = released_during_setup()
    # The send stays tracked for TRACK_FOR and the iPad keeps reading Released with that time.
    for minutes in (10, 15, 30):
        saved = len(h.saved)
        s, lines = run_at(t, h, minutes)
        assert [x for x in lines if x["event"] == "released_early"] == [], minutes
        assert (s.counts()["ReleasedEarly"], s.counts()["NeedsPerson"]) == (0, 0)
        assert [x[0] for x in h.saved[saved:]] == ["save_last_run"]
        # It stays listed for the email, which goes out once (next test).
        assert [(n["device_id"], n["status"], n["enrolled"]) for n in s.needing] == [
            ("5001", "released_during_setup", iso(second))
        ]
    assert h.seen["5001"].early_for == iso(second)
    # Once the send is no longer tracked nothing lists the iPad.
    s, _ = run_at(t, h, 35)
    assert (s.needing, h.tracked) == ([], ())


def test_the_email_for_a_release_during_setup_goes_out_once_even_when_its_first_run_can_not_send():
    import json

    from jamf_automations.shared_ipad_release.notify import notify

    # The run at +5 reported the iPad but its email did not go out (the topic refused it, or
    # the run had more emails than it sends at once), so nothing marks it as emailed.
    t, h, second = released_during_setup()
    assert h.marks == {}
    emails = []
    for minutes in (10, 15, 20):
        s, _ = run_at(t, h, minutes)
        notify(
            s.needing,
            h,
            lambda message: emails.append(json.loads(message)),
            iso(NOW + timedelta(minutes=minutes)),
            logs()[1],
            time_left=lambda: 100.0,
        )
    assert [(m["device_id"], m["status"], m["enrolled"]) for m in emails] == [
        ("5001", "released_during_setup", iso(second))
    ]


@pytest.mark.parametrize(
    ("reported_for", "reports"),
    [("", 1), (iso(NOW - timedelta(days=9)), 1), (iso(NOW - timedelta(minutes=4)), 0)],
)
def test_a_release_during_setup_is_reported_for_each_enrollment_it_lands_on(reported_for, reports):
    sent_for, sent_at, now_enrolled = iso(minutes_ago(600)), iso(minutes_ago(5)), minutes_ago(4)
    t = FakeJamf([], outside=[held("5001", now_enrolled, value=[RELEASED])])
    h = FakeHistory(
        last_run=iso(minutes_ago(5)),
        tracked=(Tracked("5001", sent_for, sent_at),),
        seen={"5001": SeenRecord(sent_for, reported_for, "", "", sent_at, reported_for)},
    )
    lines, log = logs()
    s = run_release(t, live(), NOW, log, history=h)
    assert len([x for x in lines if x["event"] == "released_early"]) == reports
    assert (s.counts()["ReleasedEarly"], s.counts()["NeedsPerson"]) == (reports, reports)
    assert [n["enrolled"] for n in s.needing] == [iso(now_enrolled)]
    assert h.seen["5001"] == SeenRecord(
        sent_for, iso(now_enrolled), "", "", sent_at, iso(now_enrolled)
    )


def test_a_held_ipad_a_failed_run_did_not_see_keeps_its_acceptance():
    first = minutes_ago(8)
    t = FakeJamf([held("5001", first)])
    h = FakeHistory(last_run=iso(minutes_ago(5)))
    s, _ = run_at(t, h, 0)
    assert (s.not_yet_due, h.last_run) == (1, iso(NOW))
    # The run at +5 can't read its state: it writes nothing and is not a good run.
    h.fail_state = True
    s, lines = run_at(t, h, 5)
    assert (s.history_failed, t.patches(), h.last_run) == (1, [], iso(NOW))
    assert h.seen["5001"].held_seen == iso(NOW)
    # At +10 the time is older than the job looks back, so only the stored acceptance, seen
    # held at the last good run, lets the release go.
    h.fail_state = False
    s, lines = run_at(t, h, 10)
    assert (s.released, patched_ids(t), waiting_lines(lines)) == (1, ["5001"], [])


def test_an_ipad_absent_from_the_hold_group_for_one_good_run_loses_its_acceptance():
    first = minutes_ago(8)
    t = FakeJamf([held("5001", first)])
    h = FakeHistory(last_run=iso(minutes_ago(5)))
    s, _ = run_at(t, h, 0)
    assert (s.not_yet_due, h.seen["5001"].enrolled) == (1, iso(first))
    leave(t, held("5001", first, value=[RELEASED]))
    s, _ = run_at(t, h, 5)
    assert (s.held_seen, h.last_run) == (0, iso(NOW + timedelta(minutes=5)))
    hold(t, held("5001", first))
    # Held again with the same time: the acceptance is gone, and being seen held on these
    # runs does not bring it back.
    for minutes in (10, 15, 20):
        s, lines = run_at(t, h, minutes)
        assert (waiting_lines(lines), t.patches()) == (["5001"], []), minutes
        at = iso(NOW + timedelta(minutes=minutes))
        assert h.seen["5001"] == SeenRecord("", "", iso(NOW + timedelta(minutes=10)), at, at)


@pytest.mark.parametrize(
    ("held_seen", "last_run", "kept"),
    [
        (iso(minutes_ago(5)), iso(minutes_ago(5)), True),  # seen held at the last good run
        (iso(minutes_ago(2)), iso(minutes_ago(5)), True),  # and since (a run whose writes failed)
        (iso(minutes_ago(5, 1)), iso(minutes_ago(5)), False),  # one second before it
        (iso(minutes_ago(10)), iso(minutes_ago(5)), False),
        ("", iso(minutes_ago(5)), False),
        (iso(minutes_ago(5)), None, False),  # no good run on record: nothing stored counts
        (iso(minutes_ago(5)), "yesterday", False),
    ],
)
def test_a_stored_acceptance_counts_only_when_the_last_good_run_saw_the_ipad_held(
    held_seen, last_run, kept
):
    enrolled = minutes_ago(180)
    t = FakeJamf([held("5001", enrolled)])
    done = configured(iso(enrolled))
    h = FakeHistory(
        last_run=last_run,
        seen={
            "5001": SeenRecord(
                iso(enrolled), "", "", "", held_seen, "", done, *marks(iso(enrolled))
            )
        },
    )
    lines, log = logs()
    s = run_release(t, live(), NOW, log, history=h)
    assert (patched_ids(t), waiting_lines(lines)) == ((["5001"], []) if kept else ([], ["5001"]))
    assert s.overdue == (1 if kept else 0)
    got = h.seen["5001"]
    assert (got.enrolled, got.configured_at) == ((iso(enrolled), done) if kept else ("", ""))
    # An acceptance that no longer counts loses its history mark with it.
    assert (got.void_for, got.history_mark) == (marks(iso(enrolled)) if kept else ("", ""))


# Setup must be finished, as the run that sends reads it, before a release


def measured_at(clock):
    """A time in the sample setups' hour from its minutes and seconds ("31:01")."""
    minute, second = (int(x) for x in clock.split(":"))
    return datetime(2026, 12, 9, 1, minute, second, tzinfo=UTC)


# Two sample setups as Jamf shows them (read every 10 s) beside each iPad's own log: when
# Setup Assistant ended on the iPad (ended) and when Jamf first showed awaitingConfiguration
# false (shown), about 3 minutes later; for the first, also when setup started and its
# enrollment time. The other times sit at the ends of the typical gaps: the
# enrollment time about 20 s after setup starts, and awaitingConfiguration true 30 to 60 s
# after it.
SETUPS = {
    "first": {
        "start": "29:16",
        "enrolled": "29:33",
        "awaiting": "30:08",
        "ended": "31:01",
        "shown": "34:04",
    },
    "second": {
        "start": "29:50",
        "enrolled": "30:10",
        "awaiting": "31:10",
        "ended": "31:52",
        "shown": "35:09",
    },
}


def as_jamf_shows(times, at, earlier):
    """The iPad's record at one moment of its setup; None before the setup starts."""
    if at < times["start"]:
        return None
    return held(
        "5001",
        times["enrolled"] if at >= times["enrolled"] else earlier,
        awaiting=times["awaiting"] <= at < times["shown"],
    )


@pytest.mark.parametrize("name", sorted(SETUPS))
@pytest.mark.parametrize("phase", range(0, 300, 10))
def test_a_measured_setup_is_released_on_the_first_run_ten_minutes_after_it_enrolled(name, phase):
    times = {k: measured_at(v) for k, v in SETUPS[name].items()}
    earlier = times["start"] - timedelta(days=6)
    runs = [measured_at("25:00") + timedelta(seconds=phase + 300 * n) for n in range(8)]
    # By then Jamf shows the setup finished, and its end is more than SETTLE_AFTER_SETUP old.
    due = times["enrolled"] + timedelta(minutes=10)
    release = next(r for r in runs if r >= due)
    t = FakeJamf([])
    h = FakeHistory(last_run=iso(runs[0] - timedelta(minutes=5)))
    for at in runs:
        dev = as_jamf_shows(times, at, earlier)
        if dev is not None and at <= release:
            hold(t, dev)
        # The management history is emptied when setup starts and fills after the enrollment;
        # its DeviceConfigured completes when Setup Assistant ends.
        t.commands["5001"] = (30, 0) if at >= times["enrolled"] else (1, 0)
        t.configured["5001"] = times["ended"] if at >= times["ended"] else None
        lines, log = logs()
        s = run_release(t, live(), at, log, history=h)
        why = (at, s.counts())
        assert patched_ids(t) == (["5001"] if at >= release else []), why
        assert s.released == (1 if at == release else 0), why
        if dev is None:
            assert s.held_seen == 0, why
        elif at < times["enrolled"]:
            assert (waiting_lines(lines), setup_lines(lines)) == (["5001"], []), why
        elif at < due:
            assert (s.not_yet_due, waiting_lines(lines), setup_lines(lines)) == (1, [], []), why
        assert (s.overdue, s.needing) == (0, []), why
    # One history read, by the run that sent the write; the reads after it check where the
    # write landed.
    assert t.history_reads()[0] == "5001" and len(t.history_reads()) == len(
        [r for r in runs if r >= release]
    )
    # Ten minutes after enrolling is 8 minutes or more after setup ended on the iPad, and 5
    # or more after Jamf showed it finished.
    assert release - times["ended"] >= timedelta(minutes=8)
    assert release - times["shown"] >= timedelta(minutes=5)


def test_an_ipad_left_in_setup_is_never_released_or_overdue_and_needs_a_person_after_the_wait():
    # Enrolled 3 minutes before NOW and left at a Setup Assistant screen for an hour.
    enrolled = minutes_ago(3)
    t = FakeJamf([held("5001", enrolled, awaiting=True)])
    h = FakeHistory(last_run=iso(minutes_ago(5)))
    for minutes in range(0, 60, 5):
        s, lines = run_at(t, h, minutes)
        assert (t.patches(), s.overdue, s.due, h.seen["5001"].configured_at) == ([], 0, 0, "")
        assert not [x for x in lines if x["event"] == "overdue"]
        assert t.history_reads() == []
        if minutes < 10:
            assert (s.not_yet_due, setup_lines(lines), s.setup_not_finished) == (1, [], 0)
            continue
        # From 10 minutes after enrolling it waits for its setup, 30 minutes after too.
        assert (s.not_yet_due, setup_lines(lines)) == (0, ["5001"]), minutes
        assert (s.setup_not_finished, s.counts()["SetupNotFinished"]) == (1, 1)
        assert s.counts()["EnrollmentNotComplete"] == 0
        # The wait began at +10; overdue_after (40 minutes) later it needs a person.
        stuck = minutes >= 50
        assert [(n["status"], n["enrolled"], n["minutes_since_enrolled"]) for n in s.needing] == (
            [("held_without_enrollment", iso(NOW + timedelta(minutes=10)), minutes - 10)]
            if stuck
            else []
        )
        assert s.needs_person == (1 if stuck else 0)
    # Jamf stops reporting it in setup: the next run reads its history at its turn, finds
    # its setup finished and releases it.
    hold(t, held("5001", enrolled))
    s, lines = run_at(t, h, 60)
    assert (setup_lines(lines), patched_ids(t), s.released, s.needing) == ([], ["5001"], 1, [])
    assert (t.history_reads(), h.seen["5001"].waiting_since) == (["5001"], "")


def test_an_ipad_is_released_five_minutes_after_its_setup_ends_run_by_run():
    enrolled = iso(minutes_ago(12))
    last = iso(minutes_ago(5))
    t = FakeJamf([held("5001", minutes_ago(12), awaiting=True)])
    t.configured["5001"] = None
    # Accepted by the last run, which read it still in setup.
    row = SeenRecord(enrolled, "", "", "", last, "", "", *marks(enrolled, count=""))
    h = FakeHistory(last_run=last, seen={"5001": row})
    s, lines = run_at(t, h, 0)
    assert (setup_lines(lines), t.patches()) == (["5001"], [])
    # Jamf reports it awaiting configuration: it waits, and its history is not read.
    waiting = row._replace(waiting_since=iso(NOW), waiting_seen=iso(NOW), held_seen=iso(NOW))
    assert (h.seen["5001"], t.history_reads()) == (waiting, [])
    # Setup ends at +3 and Jamf stops reporting it awaiting. The run at +5 reads the history:
    # finished two minutes ago, so it is not released yet. Its wait for its setup is over,
    # and the time it can be released from is stored.
    done = NOW + timedelta(minutes=3)
    ready_from = iso(done + rel_const("SETTLE_AFTER_SETUP"))
    hold(t, held("5001", minutes_ago(12)))
    t.configured["5001"] = done
    at = iso(NOW + timedelta(minutes=5))
    s, lines = run_at(t, h, 5)
    assert (setup_lines(lines), t.patches(), s.setup_not_finished, s.due) == (["5001"], [], 1, 0)
    assert h.seen["5001"] == SeenRecord(
        enrolled, "", "", "", at, "", iso(done), *marks(enrolled), at, ready_from
    )
    assert t.history_reads() == ["5001"]
    # At +10 it finished seven minutes ago: read once more, then released.
    s, lines = run_at(t, h, 10)
    assert (patched_ids(t), s.released, s.setup_not_finished, setup_lines(lines)) == (
        ["5001"],
        1,
        0,
        [],
    )
    assert t.history_reads() == ["5001", "5001"]
    at = iso(NOW + timedelta(minutes=10))
    assert h.seen["5001"] == SeenRecord(
        enrolled, enrolled, "", "", at, "", iso(done), *marks(enrolled), at, ready_from
    )


@pytest.mark.parametrize(
    ("stored", "live_time", "released"),
    [
        # Nothing stored of its setup: this run's read alone decides.
        ("", minutes_ago(11), True),
        ("", minutes_ago(5), True),
        ("", minutes_ago(4, 59), False),
        ("", minutes_ago(-5), False),  # a time later than the run
        ("", None, False),  # no DeviceConfigured
        # And with an end of setup an earlier run stored, whatever it was.
        (iso(minutes_ago(11)), minutes_ago(11), True),
        (iso(minutes_ago(11)), minutes_ago(4, 59), False),
        (iso(minutes_ago(4, 59)), minutes_ago(4, 59), False),
        (iso(minutes_ago(4)), minutes_ago(5), True),
        ("soon", minutes_ago(11), True),  # a time the job can't read
    ],
)
def test_a_release_goes_when_this_runs_read_shows_the_setup_finished_five_minutes_ago(
    stored, live_time, released
):
    enrolled, last = iso(minutes_ago(12)), iso(minutes_ago(5))
    t = FakeJamf([held("5001", minutes_ago(12))])
    t.configured["5001"] = live_time
    h = FakeHistory(
        last_run=last,
        seen={"5001": SeenRecord(enrolled, "", "", "", last, "", stored, *marks(enrolled))},
    )
    lines, log = logs()
    s = run_release(t, live(), NOW, log, history=h)
    assert patched_ids(t) == (["5001"] if released else [])
    assert setup_lines(lines) == ([] if released else ["5001"])
    assert (s.setup_not_finished, s.due, s.deferred) == ((0, 1, 0) if released else (1, 0, 0))
    assert h.seen["5001"].configured_at == ("" if live_time is None else iso(live_time))
    # One read, on this run, whatever was stored.
    assert t.history_reads() == ["5001"]


@pytest.mark.parametrize(
    ("ago_ms", "released"), [(299_000, False), (299_999, False), (300_000, True), (300_001, True)]
)
def test_the_history_read_before_the_write_goes_by_the_time_setup_finished(ago_ms, released):
    # An earlier run stored the setup finished long ago. The history read now dates it later:
    # the release waits for SETTLE_AFTER_SETUP from the time read now, to the millisecond.
    # Short of it the iPad is not due and took no turn. Its setup is finished, so it has
    # no wait on record: the time it can be released from is stored in its place.
    enrolled = minutes_ago(12)
    t = FakeJamf([held("5001", enrolled)])
    done = NOW - timedelta(milliseconds=ago_ms)
    t.configured["5001"] = done
    h = FakeHistory(last_run=iso(minutes_ago(5)), seen={"5001": accepted(iso(enrolled))})
    lines, log = logs()
    s = run_release(t, live(), NOW, log, history=h)
    assert patched_ids(t) == (["5001"] if released else [])
    assert deferred_lines(lines, "setup_not_finished") == ([] if released else ["5001"])
    assert (s.due, s.deferred, s.setup_not_finished) == ((1, 0, 0) if released else (0, 0, 1))
    assert h.seen["5001"].configured_at == iso(done)
    assert h.seen["5001"].waiting_since == ""
    assert h.seen["5001"].ready_at == iso(done + rel_const("SETTLE_AFTER_SETUP"))


def test_an_ipad_whose_history_no_longer_shows_the_end_of_setup_it_showed_is_void_for_good():
    # An earlier run read its DeviceConfigured. A read that shows none since the enrollment
    # means its setup started again and emptied the history, however many commands it holds.
    enrolled = minutes_ago(12)
    t = FakeJamf([held("5001", enrolled)])
    t.configured["5001"] = None
    h = FakeHistory(last_run=iso(minutes_ago(5)), seen={"5001": accepted(iso(enrolled))})
    s, lines = run_at(t, h, 0)
    assert [x for x in lines if x["event"] == "setup_restarted"] == [
        {"event": "setup_restarted", "device_id": "5001", "signal": "history"}
    ]
    assert (t.patches(), waiting_lines(lines), setup_lines(lines)) == ([], ["5001"], [])
    assert (s.due, s.deferred, s.enrollment_not_complete) == (0, 0, 1)
    void = SeenRecord("", "", iso(NOW), iso(NOW), iso(NOW), "", "", iso(enrolled), "", iso(NOW))
    assert h.seen["5001"] == void
    # A DeviceConfigured with the same enrollment time does not bring the acceptance back.
    t.configured["5001"] = NOW + timedelta(minutes=1)
    for minutes in (5, 10, 15):
        s, lines = run_at(t, h, minutes)
        assert (t.patches(), waiting_lines(lines)) == ([], ["5001"]), minutes
        assert [x for x in lines if x["event"] == "setup_restarted"] == []
    assert t.history_reads() == ["5001"]
    # A new enrollment time is accepted like any other, and released once it is due.
    again = NOW + timedelta(minutes=17)
    hold(t, held("5001", again))
    del t.configured["5001"]
    s, lines = run_at(t, h, 20)
    assert (s.not_yet_due, waiting_lines(lines), h.seen["5001"].enrolled) == (1, [], iso(again))
    run_at(t, h, 25)
    s, _ = run_at(t, h, 30)
    assert (patched_ids(t), s.released) == (["5001"], 1)


def configured_reply(when, *, name="DeviceConfigured", others=40, at=None):
    """A history reply with one command of this name completed at this time (a datetime, or
    any value Jamf might send in its place) among others completed at another: unless told,
    twelve minutes before NOW, the enrollment time of the tests that use it."""
    stamp = ms(when) if isinstance(when, datetime) else when
    done = [{"name": "Settings", "date_time_completed_epoch": ms(at or minutes_ago(12))}] * others
    done.append({"name": name, "date_time_completed_epoch": stamp})
    return {"mobile_device_history": {"management_commands": {"completed": done}}}


@pytest.mark.parametrize(
    ("reply", "finished"),
    [
        (configured_reply(minutes_ago(11)), iso(minutes_ago(11))),
        # A millisecond after the enrollment time counts (the other commands are dated the
        # enrollment time itself); a millisecond before it does not.
        (configured_reply(minutes_ago(12) + timedelta(milliseconds=1)), iso(minutes_ago(12))),
        (configured_reply(minutes_ago(12) - timedelta(milliseconds=1)), ""),
        (configured_reply(minutes_ago(9000)), ""),  # an entry that stayed through the wipe
        (configured_reply(minutes_ago(11), name="DeviceConfigured "), ""),
        (configured_reply(minutes_ago(11), name="deviceconfigured"), ""),
        (configured_reply(minutes_ago(11), name="Device Configured"), ""),
        (configured_reply(minutes_ago(11), name=None), ""),
        (configured_reply(str(ms(minutes_ago(11)))), iso(minutes_ago(11))),  # digits as text
        (configured_reply(float(ms(minutes_ago(11)))), iso(minutes_ago(11))),
    ],
)
def test_setup_finished_is_a_device_configured_completed_since_the_enrollment(reply, finished):
    enrolled = minutes_ago(12)
    t = FakeJamf([held("5001", enrolled)])
    t.history_replies["5001"] = reply
    h = FakeHistory(last_run=iso(minutes_ago(5)), seen={"5001": accepted(iso(enrolled))})
    s = run_release(t, live(), NOW, logs()[1], history=h)
    assert h.seen["5001"].configured_at == finished
    assert (patched_ids(t), s.released) == ((["5001"], 1) if finished else ([], 0))


def test_the_newest_device_configured_since_the_enrollment_is_the_end_of_setup():
    enrolled = minutes_ago(12)
    t = FakeJamf([held("5001", enrolled)])
    reply = configured_reply(minutes_ago(11))
    done = reply["mobile_device_history"]["management_commands"]["completed"]
    for when in (minutes_ago(2), minutes_ago(7), minutes_ago(9000)):
        done.insert(0, {"name": "DeviceConfigured", "date_time_completed_epoch": ms(when)})
    t.history_replies["5001"] = reply
    h = FakeHistory(last_run=iso(minutes_ago(5)), seen={"5001": accepted(iso(enrolled))})
    s, lines = run_at(t, h, 0)
    assert (t.patches(), deferred_lines(lines, "setup_not_finished")) == ([], ["5001"])
    assert h.seen["5001"].configured_at == iso(minutes_ago(2))
    s, _ = run_at(t, h, 5)
    assert (patched_ids(t), s.released) == (["5001"], 1)


@pytest.mark.parametrize(
    "bad",
    ["nan", float("nan"), "inf", float("inf"), 1e30, 10**400, -1, True, None, "soon", [], {}],
    ids=str,
)
def test_a_command_time_that_is_not_a_time_never_stops_a_run_and_is_no_finished_setup(bad):
    enrolled = minutes_ago(12)
    t = FakeJamf([held("5001", enrolled), held("5002", enrolled)])
    reply = configured_reply(bad)
    odd = [{"name": "Settings", "date_time_completed_epoch": bad}, {"name": "Settings"}, "x", 7]
    reply["mobile_device_history"]["management_commands"]["completed"] += odd
    t.history_replies["5001"] = reply
    lines, log = logs()
    # No run has read an end of setup on this one.
    bare = SeenRecord(iso(enrolled), "", "", "", iso(minutes_ago(5)))
    h = ready(seen={"5001": bare})
    s = run_release(t, live(), NOW, log, history=h)
    assert (patched_ids(t), s.aborted) == (["5002"], False)
    assert (setup_lines(lines), s.setup_not_finished, s.due) == (["5001"], 1, 1)
    assert [x for x in lines if x["event"] == "setup_restarted"] == []
    assert [x for x in lines if x["event"] == "management_history_unread"] == []
    # Counted: the 40 commands with a time. The rest can't be placed after the enrollment.
    assert (h.seen["5001"].history_mark, h.seen["5001"].configured_at) == ("40", "")


@pytest.mark.parametrize(
    ("value", "when"),
    [
        (0, datetime(1970, 1, 1, tzinfo=UTC)),
        (1765243910361, datetime(2025, 12, 9, 1, 31, 50, 361000, tzinfo=UTC)),
        (1765243910361.0, datetime(2025, 12, 9, 1, 31, 50, 361000, tzinfo=UTC)),
        ("1765243910361", datetime(2025, 12, 9, 1, 31, 50, 361000, tzinfo=UTC)),
        (4_102_444_800_000, datetime(2100, 1, 1, tzinfo=UTC)),
        (4_102_444_800_001, None),
        (-1, None),
        (-0.001, None),
        (float("nan"), None),
        ("nan", None),
        (float("inf"), None),
        (float("-inf"), None),
        (1e30, None),
        (10**400, None),
        (True, None),
        (False, None),
        (None, None),
        ("", None),
        ("soon", None),
        ([1765243910361], None),
        ({"epoch": 1}, None),
    ],
    ids=str,
)
def test_a_command_time_is_epoch_milliseconds_or_no_time(value, when):
    assert command_time(value) == when


def test_what_was_read_for_one_enrollment_does_not_count_for_the_next():
    # An outage of an hour. Before it the iPad was accepted and read with its setup finished;
    # during it the iPad was erased and enrolled again, 30 minutes ago, and its setup has
    # not finished.
    first, second = minutes_ago(90), minutes_ago(30)
    last = iso(minutes_ago(60))
    t = FakeJamf([held("5001", second)])
    t.configured["5001"] = None
    h = FakeHistory(last_run=last, seen={"5001": accepted(iso(first), last)})
    s, lines = run_at(t, h, 0)
    # The end of setup stored for the first enrollment is not this one's: it waits for its
    # setup, and no setup is taken to have started again.
    assert (setup_lines(lines), waiting_lines(lines), t.patches()) == (["5001"], [], [])
    assert [x for x in lines if x["event"] == "setup_restarted"] == []
    assert h.seen["5001"] == SeenRecord(
        iso(second), "", iso(NOW), iso(NOW), iso(NOW), "", "", "", "40", iso(NOW)
    )
    del t.configured["5001"]
    s, _ = run_at(t, h, 5)
    assert (patched_ids(t), s.released) == (["5001"], 1)


@pytest.mark.parametrize(
    ("seconds", "waits"),
    [(599, False), (600, True), (601, True)],
)
def test_an_ipad_in_setup_waits_for_it_from_exactly_release_after(seconds, waits):
    enrolled = NOW - timedelta(seconds=seconds)
    t = FakeJamf([held("5001", enrolled, awaiting=True)])
    h = FakeHistory(last_run=iso(minutes_ago(5)), seen={"5001": accepted(iso(enrolled))})
    lines, log = logs()
    s = run_release(t, live(), NOW, log, history=h)
    assert (t.patches(), s.due) == ([], 0)
    assert (setup_lines(lines), s.setup_not_finished, s.not_yet_due) == (
        (["5001"], 1, 0) if waits else ([], 0, 1)
    )
    # Not yet due, it has no wait on record. Its history is not read while Jamf reports it
    # awaiting configuration, and what an earlier run read of it stays, but for the time it
    # could be released from: Jamf reports it in setup now.
    assert h.seen["5001"] == accepted(iso(enrolled), iso(NOW))._replace(
        waiting_since=iso(NOW) if waits else "",
        waiting_seen=iso(NOW) if waits else "",
        ready_at="",
    )
    assert t.history_reads() == []


def test_a_release_jamf_does_not_answer_ends_the_wait_for_its_setup():
    enrolled, last = iso(minutes_ago(30)), iso(minutes_ago(5))
    t = FakeJamf([held("5001", minutes_ago(30))])
    t.patch_errors["5001"] = HttpError("PATCH timed out", no_reply=True)
    # It waited for its setup from 20 minutes ago; the last run read it finished.
    waited = accepted(enrolled)._replace(waiting_since=iso(minutes_ago(20)), waiting_seen=last)
    h = FakeHistory(last_run=last, seen={"5001": waited})
    s = run_release(t, live(), NOW, logs()[1], history=h)
    assert (s.sent, s.needing) == (1, [])
    assert h.seen["5001"] == read_on(accepted(enrolled, iso(NOW)))


# What Jamf has shown as an iPad's attestation: SUCCESS on some, PENDING
# on about 35 of 96 and at every setup start, MDA_UNSUPPORTED_DUE_TO_HARDWARE on 7th generation
# iPads, some with no attempt time.
SECURITY = [
    {"attestationStatus": "SUCCESS", "lastAttestationAttemptDate": "2026-11-18T19:48:05.000Z"},
    {"attestationStatus": "PENDING", "lastAttestationAttemptDate": None},
    {"attestationStatus": "PENDING", "lastAttestationAttemptDate": "2026-11-18T19:58:30.000Z"},
    {"attestationStatus": "MDA_UNSUPPORTED_DUE_TO_HARDWARE"},
    {"attestationStatus": "CERTIFICATE_INVALID", "lastAttestationAttemptDate": None},
    "x",
    None,
    ABSENT,
]


@pytest.mark.parametrize("before", SECURITY, ids=str)
@pytest.mark.parametrize("now", SECURITY[:5], ids=str)
def test_the_attestation_says_nothing_of_a_setup_and_a_change_of_it_voids_nothing(before, now):
    # A status that moves while an iPad is held is not a setup start: Jamf attempts an
    # attestation again on its own. The job does not ask for the section, and does not go by
    # it when Jamf sends it.
    def shown(security):
        dev = held("5001", minutes_ago(8))
        if security is not ABSENT:
            dev["security"] = security
        return dev

    t = FakeJamf([shown(before)])
    h = FakeHistory(last_run=iso(minutes_ago(5)))
    s, lines = run_at(t, h, 0)
    assert (s.not_yet_due, h.seen["5001"].enrolled) == (1, iso(minutes_ago(8)))
    hold(t, shown(now))
    s, lines = run_at(t, h, 5)
    assert (patched_ids(t), s.released, s.needing) == (["5001"], 1, [])
    assert [x for x in lines if x["event"] == "setup_restarted"] == []
    assert waiting_lines(lines) == []
    sections = {v for c in t.calls for v in parse_qs(urlsplit(c[1]).query).get("section", [])}
    assert sections == {"GENERAL", "EXTENSION_ATTRIBUTES", "HARDWARE"}


# Setup progress: awaitingConfiguration counts only when Jamf reports it


@pytest.mark.parametrize("awaiting", [ABSENT, None, "false", 0, "true"])
def test_an_ipad_jamf_reports_no_setup_progress_for_is_released_by_its_device_configured(awaiting):
    # Fleet read: awaitingConfiguration is null on recent enrollments running
    # iPadOS 18 and on every old enrollment. Its history shows the end of setup all the same.
    enrolled = minutes_ago(3)
    t = FakeJamf([held("5001", enrolled, awaiting=awaiting)])
    t.commands["5001"] = (63, 3)
    h = FakeHistory(last_run=iso(minutes_ago(5)))
    for minutes in (0, 5):
        s, lines = run_at(t, h, minutes)
        assert (t.patches(), s.not_yet_due, setup_lines(lines)) == ([], 1, []), minutes
    assert t.history_reads() == []
    s, lines = run_at(t, h, 10)
    assert (patched_ids(t), s.released, s.setup_not_finished) == (["5001"], 1, 0)
    assert t.history_reads() == ["5001"]
    # A release like any other: no mark on its line, and no count of its own.
    assert [x for x in lines if x["event"] == "released"] == [
        {"event": "released", "device_id": "5001"}
    ]
    assert "SetupUnreported" not in s.counts()
    assert h.seen["5001"] == SeenRecord(
        iso(enrolled),
        iso(enrolled),
        "",
        "",
        iso(NOW + timedelta(minutes=10)),
        "",
        configured(iso(enrolled)),
        "",
        "63",
        iso(NOW + timedelta(minutes=10)),
        settled(iso(enrolled)),
    )
    assert_no_device_details(lines)


@pytest.mark.parametrize(("seconds", "due"), [(599, False), (600, True)])
@pytest.mark.parametrize("awaiting", [None, False])
def test_the_ten_minute_rule_holds_for_an_ipad_whose_setup_finished_long_ago(
    awaiting, seconds, due
):
    enrolled = NOW - timedelta(seconds=seconds)
    t = FakeJamf([held("5001", enrolled, awaiting=awaiting)])
    h = FakeHistory(last_run=iso(minutes_ago(5)), seen={"5001": accepted(iso(enrolled))})
    s = run_release(t, live(), NOW, logs()[1], history=h)
    assert (patched_ids(t), s.due, s.not_yet_due) == ((["5001"], 1, 0) if due else ([], 0, 1))


def test_a_preview_reads_the_histories_a_live_run_would_and_sends_nothing():
    enrolled = minutes_ago(12)
    ids = ["5001", "5002", "5003", "5004"]
    t = FakeJamf([held(d, enrolled, awaiting=None if d == "5002" else False) for d in ids])
    h = ready()
    h.settle(t)
    t.configured["5003"] = minutes_ago(1)  # finished later than an earlier run read
    t.commands["5004"] = (0, 0)  # emptied: a setup started again
    lines, log = logs()
    s = run_release(t, live(writes=False), NOW, log, history=h)
    assert [x for x in lines if x["event"] == "would_release"] == [
        {"event": "would_release", "device_id": "5001", "minutes_since_enrolled": 12},
        {"event": "would_release", "device_id": "5002", "minutes_since_enrolled": 12},
    ]
    # The two the reads did not clear wait, as on a live run: not due, not deferred.
    assert [(x["device_id"], x["reason"]) for x in lines if x["event"] == "release_deferred"] == [
        ("5003", "setup_not_finished"),
        ("5004", "enrollment_not_complete"),
    ]
    assert [x["device_id"] for x in lines if x["event"] == "setup_restarted"] == ["5004"]
    assert (s.would_release, s.deferred, s.due, t.patches()) == (2, 0, 2, [])
    assert (s.setup_not_finished, s.enrollment_not_complete) == (1, 1)
    assert (t.history_reads(), h.seen["5004"].void_for) == (ids, iso(enrolled))


def test_a_preview_stops_its_history_reads_at_a_refused_sign_in():
    error = HttpError("GET failed: HTTP 403", status=403)
    t = FakeJamf([held(d, minutes_ago(12)) for d in ("5001", "5002")])
    t.history_errors["5001"] = error
    lines, log = logs()
    s = run_release(t, live(writes=False), NOW, log, history=ready())
    assert (t.history_reads(), s.would_release, s.aborted, s.abort_error) == (
        ["5001"],
        0,
        True,
        error,
    )
    assert (deferred_lines(lines, "state_unavailable"), deferred_lines(lines, "run_aborted")) == (
        ["5001"],
        ["5002"],
    )


def test_an_ipad_reported_in_setup_waits_however_it_reads_otherwise():
    enrolled = minutes_ago(12)
    t = FakeJamf([held("5001", enrolled, awaiting=True)])
    row = SeenRecord(iso(enrolled), "", "", "", iso(minutes_ago(5)), "", "", "40")
    h = FakeHistory(last_run=iso(minutes_ago(5)), seen={"5001": row})
    lines, log = logs()
    s = run_release(t, live(), NOW, log, history=h)
    assert (t.patches(), setup_lines(lines), waiting_lines(lines)) == ([], ["5001"], [])
    assert (s.setup_not_finished, s.due, s.overdue, t.history_reads()) == (1, 0, 0, [])
    assert h.seen["5001"] == row._replace(
        waiting_since=iso(NOW), waiting_seen=iso(NOW), held_seen=iso(NOW)
    )
    assert_no_device_details(lines)


def test_an_ipad_with_no_device_configured_waits_and_a_person_is_told_after_the_wait():
    # A 7th generation iPad on iPadOS 18 whose setup never finishes: Jamf reports no setup
    # progress for it, and its history never shows a DeviceConfigured.
    enrolled = minutes_ago(3)
    t = FakeJamf([seventh_gen("5001", enrolled)])
    t.configured["5001"] = None
    h = FakeHistory(last_run=iso(minutes_ago(5)))
    for minutes in range(0, 60, 5):
        s, lines = run_at(t, h, minutes)
        assert (t.patches(), s.overdue, s.due, h.seen["5001"].configured_at) == ([], 0, 0, "")
        assert not [x for x in lines if x["event"] in ("overdue", "overdue_status")]
        # Read on every run from its ten minutes on, once: there is no other way to learn
        # that its setup finished.
        assert len(t.history_reads()) == max(0, minutes // 5 - 1)
        if minutes < 10:
            assert (s.not_yet_due, setup_lines(lines)) == (1, [])
            continue
        assert (setup_lines(lines), s.setup_not_finished, s.not_yet_due) == (["5001"], 1, 0)
        stuck = minutes >= 50
        assert [(n["status"], n["enrolled"], n["minutes_since_enrolled"]) for n in s.needing] == (
            [("held_without_enrollment", iso(NOW + timedelta(minutes=10)), minutes - 10)]
            if stuck
            else []
        )
        assert_no_device_details(lines)


def test_awaiting_configuration_is_read_as_jamf_sends_it():
    devs = [
        device("5001", awaiting=True),
        device("5002"),
        device("5003", awaiting="true"),
        device("5004", awaiting=None),
        device("5005", awaiting=ABSENT),
        device("5006", awaiting=1),
    ]
    devs[1]["security"] = {"attestationStatus": "PENDING"}
    got = held_members(FakeJamf(devs), "4321", EA_ID, EA)
    # A boolean as Jamf wrote it; any other shape is no reading.
    assert [m.awaiting_configuration for m in got] == [True, False, None, None, None, None]
    assert not hasattr(got[1], "setup_mark")


def test_the_setup_count_comes_before_the_person_counts():
    assert COUNT_NAMES[-4:] == (
        "SetupNotFinished",
        "NeedsPerson",
        "NeedsPersonNotified",
        "NotifyFailed",
    )
    assert "SetupUnreported" not in COUNT_NAMES
    assert "SetupUnreported" not in Summary().counts()


SENT = minutes_ago(5)


@pytest.mark.parametrize(
    ("mark", "commands", "finished", "early"),
    [
        # Its setup finished before the send, and nothing since: confirmed.
        ("66", (70, 3), minutes_ago(15), False),
        ("66", (66, 0), minutes_ago(15), False),
        ("66", (70, 0), SENT, False),  # at the send's own second: not after it
        # A DeviceConfigured completed after the send: a setup ended on a Released iPad.
        ("66", (70, 0), SENT + timedelta(seconds=1), True),
        ("66", (70, 0), SENT + timedelta(milliseconds=1), True),
        ("66", (12, 0), minutes_ago(1), True),
        ("", (12, 0), minutes_ago(1), True),  # needs no stored count
        # No DeviceConfigured since the enrollment and fewer commands than counted: a setup
        # started again and emptied the history (measured: 63 to 0, 28 to 1).
        ("66", (0, 0), None, True),
        ("66", (1, 0), None, True),
        ("66", (65, 9), None, True),
        ("66", (66, 0), None, False),  # no fewer
        ("66", (80, 0), None, False),
        ("", (0, 0), None, False),  # no count stored: nothing to fall from
        # Fewer commands with its DeviceConfigured still there is no setup start.
        ("66", (10, 0), minutes_ago(15), False),
    ],
)
def test_a_tracked_release_is_judged_by_its_management_history(mark, commands, finished, early):
    # The enrollment time is the one the release was sent for: only the history tells.
    enrolled = minutes_ago(20)
    t = FakeJamf([], outside=[held("5001", enrolled, value=[RELEASED])])
    t.commands["5001"] = commands
    t.configured["5001"] = finished
    t.old["5001"] = 5
    sent = accepted(iso(enrolled), iso(SENT))._replace(history_mark=mark)
    h = FakeHistory(
        last_run=iso(minutes_ago(5)),
        seen={"5001": sent},
        tracked=(Tracked("5001", iso(enrolled), iso(SENT)),),
    )
    lines, log = logs()
    s = run_release(t, live(), NOW, log, history=h)
    flagged = [x for x in lines if x["event"] == "released_early"]
    counts = (s.counts()["ReleasedEarly"], s.counts()["NeedsPerson"])
    assert t.history_reads() == ["5001"]
    assert [x for x in lines if x["event"] == "setup_restarted"] == []
    if not early:
        assert (flagged, s.needing, counts) == ([], [], (0, 0))
        # Confirmed; what was stored of its acceptance stays as it was.
        assert h.seen["5001"] == sent._replace(released_for=iso(enrolled))
        return
    assert flagged == [
        {
            "event": "released_early",
            "device_id": "5001",
            "enrolled": iso(enrolled),
            "sent_at": iso(SENT),
            "serial": "TESTSERIAL01",
            "asset_tag": "10000000000001",
        }
    ]
    assert counts == (1, 1)
    assert [(n["status"], n["enrolled"], n["last_sent"]) for n in s.needing] == [
        ("released_during_setup", iso(enrolled), iso(SENT))
    ]
    assert h.seen["5001"] == sent._replace(released_for=iso(enrolled), early_for=iso(enrolled))
    assert_no_device_details(lines)


@pytest.mark.parametrize(
    "row",
    [
        None,  # no row: the send was never stored as accepted
        SeenRecord("2026-11-17T08:00:00Z", "", "", "", "", "", "", "66"),
    ],
)
def test_a_tracked_release_with_no_count_for_its_enrollment_is_not_flagged_for_a_low_count(row):
    enrolled = minutes_ago(20)
    pending = held("5001", enrolled, value=[RELEASED])
    t = FakeJamf([], outside=[pending])
    t.commands["5001"] = (0, 0)
    h = FakeHistory(
        last_run=iso(minutes_ago(5)),
        seen={"5001": row} if row else {},
        tracked=(Tracked("5001", iso(enrolled), iso(SENT)),),
    )
    lines, log = logs()
    s = run_release(t, live(), NOW, log, history=h)
    assert ([x for x in lines if x["event"] == "released_early"], s.needing) == ([], [])
    assert (h.seen["5001"].released_for, t.history_reads()) == (iso(enrolled), ["5001"])


def test_a_tracked_release_is_counted_from_the_enrollment_time_it_was_sent_for():
    # Commands dated before the enrollment are not this setup's: with the others gone and no
    # DeviceConfigured since, the count fell however many of those the list still holds.
    enrolled = minutes_ago(20)
    t = FakeJamf([], outside=[held("5001", enrolled, value=[RELEASED])])
    t.commands["5001"], t.configured["5001"], t.old["5001"] = (3, 0), None, 500
    h = FakeHistory(
        last_run=iso(minutes_ago(5)),
        seen={"5001": accepted(iso(enrolled), iso(SENT))},
        tracked=(Tracked("5001", iso(enrolled), iso(SENT)),),
    )
    _, lines = run_at(t, h, 0)
    assert [x["device_id"] for x in lines if x["event"] == "released_early"] == ["5001"]


@pytest.mark.parametrize(
    ("error", "stops"),
    [
        (HttpError("GET failed: HTTP 404", status=404), False),
        (HttpError("GET failed: HTTP 500", status=500), False),
        (HttpError("GET failed: HTTP 503", status=503), False),
        (HttpError("GET failed: HTTP 401", status=401), True),
        (HttpError("GET failed: HTTP 403", status=403), True),
    ],
)
def test_a_tracked_release_whose_history_can_not_be_read_is_checked_again_next_run(error, stops):
    enrolled = minutes_ago(20)
    devs = [held(d, enrolled, value=[RELEASED]) for d in ("5001", "5002")]
    t = FakeJamf([], outside=devs)
    h = ready(tracked=tuple(Tracked(d, iso(enrolled), iso(SENT)) for d in ("5001", "5002")))
    h.settle(t)
    t.commands["5001"] = (0, 0)
    t.history_errors["5002"] = error
    lines, log = logs()
    s = run_release(t, live(), NOW, log, history=h)
    unread = [x for x in lines if x["event"] == "management_history_unread"]
    assert unread == [
        {
            "event": "management_history_unread",
            "device_id": "5002",
            "reason": f"http_{error.status}",
        }
    ]
    # Sends of one run are read newest first, then by id downward; a refused sign-in stops
    # the reads and fails the run.
    assert t.history_reads() == (["5002"] if stops else ["5002", "5001"])
    assert (s.aborted, s.abort_error) == ((True, error) if stops else (False, None))
    assert [x["device_id"] for x in lines if x["event"] == "released_early"] == (
        [] if stops else ["5001"]
    )
    assert len(h.tracked) == 2
    assert_no_device_details(lines)


def test_a_release_flagged_while_a_setup_starts_is_reported_once_as_the_enrollment_time_changes():
    first = minutes_ago(20)
    pending = held("5001", first, value=[RELEASED])
    t = FakeJamf([], outside=[pending])
    t.commands["5001"] = (0, 0)  # the setup start emptied its history
    h = FakeHistory(
        last_run=iso(minutes_ago(5)),
        seen={"5001": accepted(iso(first))},
        tracked=(Tracked("5001", iso(first), iso(SENT)),),
    )
    s, lines = run_at(t, h, 0)
    assert [x["enrolled"] for x in lines if x["event"] == "released_early"] == [iso(first)]
    # The new enrollment time shows 20 s later, and its commands after it. The iPad still
    # reads Released: the same send, already reported, now with the time it landed on.
    t.commands["5001"] = (30, 0)
    second = NOW + timedelta(seconds=20)
    leave(t, held("5001", second, value=[RELEASED]))
    for minutes in (5, 10):
        s, lines = run_at(t, h, minutes)
        assert not [x for x in lines if x["event"] == "released_early"]
        assert (s.counts()["ReleasedEarly"], s.counts()["NeedsPerson"]) == (0, 0)
        # Still listed under the time it was reported for, so no second email goes out.
        assert [(n["status"], n["enrolled"]) for n in s.needing] == [
            ("released_during_setup", iso(first))
        ]
        assert h.seen["5001"] == accepted(iso(first))._replace(
            released_for=iso(second), early_for=iso(first)
        )


# The management history: emptied when a setup starts, on every model


def marked(enrolled, count):
    """The row of an iPad accepted and seen held by the last run, its setup read finished
    when FakeJamf dates it, and this many management commands counted."""
    last = iso(minutes_ago(5))
    rec = SeenRecord(enrolled, "", "", "", last, "", configured(enrolled), "", count)
    return rec._replace(ready_at=settled(enrolled))


def seventh_gen(dev_id, enrolled):
    """An iPad as Jamf shows a 7th generation one on iPadOS 18: no setup progress
    reported."""
    return held(dev_id, enrolled, awaiting=None)


def deferred_lines(lines, reason):
    return [
        x["device_id"] for x in lines if x["event"] == "release_deferred" and x["reason"] == reason
    ]


@pytest.mark.parametrize(
    ("commands", "restarted"),
    [((0, 0), True), ((1, 0), True), ((65, 0), True), ((65, 9), True), ((66, 0), False)],
)
def test_an_ipad_erased_again_is_told_by_its_management_history(commands, restarted):
    # At setup start an iPad's history can drop from dozens of completed commands (and a few
    # failed ones) to none.
    enrolled = minutes_ago(12)
    t = FakeJamf([seventh_gen("5001", enrolled), seventh_gen("5002", enrolled)])
    t.commands["5001"] = commands
    h = FakeHistory(
        last_run=iso(minutes_ago(5)),
        seen={"5001": marked(iso(enrolled), "66"), "5002": marked(iso(enrolled), "40")},
    )
    lines, log = logs()
    s = run_release(t, live(), NOW, log, history=h)
    assert t.history_reads() == ["5001", "5002"]
    restarts = [x for x in lines if x["event"] == "setup_restarted"]
    if not restarted:
        assert (patched_ids(t), restarts, s.released, s.deferred) == (["5001", "5002"], [], 2, 0)
        return
    # The other iPad is released; this one waits for an enrollment from here on: it is not
    # due, and took no turn.
    assert (patched_ids(t), s.due, s.released, s.deferred) == (["5002"], 1, 1, 0)
    assert restarts == [{"event": "setup_restarted", "device_id": "5001", "signal": "history"}]
    assert (waiting_lines(lines), s.enrollment_not_complete) == (["5001"], 1)
    void = SeenRecord("", "", iso(NOW), iso(NOW), iso(NOW), "", "", iso(enrolled), "", iso(NOW))
    assert h.seen["5001"] == void
    assert_no_device_details(lines)
    # Its history fills again; the acceptance stays void, and no history is read for it
    # (the released iPad's is, to check where its release landed).
    t.commands["5001"] = (70, 0)
    leave(t, t.members["5002"])
    for minutes in range(5, 45, 5):
        s, lines = run_at(t, h, minutes)
        assert (patched_ids(t), waiting_lines(lines), s.due) == (["5002"], ["5001"], 0)
        assert t.history_reads().count("5001") == 1
        assert [(n["status"], n["enrolled"]) for n in s.needing] == (
            [("held_without_enrollment", iso(NOW))] if minutes == 40 else []
        )


@pytest.mark.parametrize(
    ("stored", "commands", "outcome"),
    [
        # A setup start leaves 0 or 1 command (five iPads); a count taken just
        # after an enrollment can be as low, and then tells nothing. With the count still
        # that low the iPad may be at a setup start: it is not released, and not made void.
        ("", (0, 0), "setup_not_finished"),
        ("", (1, 0), "setup_not_finished"),
        ("0", (0, 0), "setup_not_finished"),
        ("0", (1, 0), "setup_not_finished"),
        ("1", (1, 0), "setup_not_finished"),
        ("1", (1, 5), "setup_not_finished"),
        ("1", (0, 0), "enrollment_not_complete"),
        ("1", (0, 3), "enrollment_not_complete"),
        ("2", (1, 0), "enrollment_not_complete"),
        # More than a setup start leaves, and fewer than a setup's own before its
        # DeviceConfigured (FakeJamf dates every other command before it).
        ("", (2, 0), "setup_not_finished"),
        ("2", (10, 0), "setup_not_finished"),
        ("", (11, 0), None),
        ("0", (11, 0), None),
        ("1", (11, 1), None),
        ("0", (28, 2), None),
        ("11", (11, 0), None),
    ],
)
def test_an_ipad_with_the_command_count_a_setup_start_leaves_is_not_released(
    stored, commands, outcome
):
    enrolled = minutes_ago(12)
    t = FakeJamf([seventh_gen("5001", enrolled)])
    t.commands["5001"] = commands
    # A count of none was taken with no DeviceConfigured to read.
    seen_done = "" if stored in ("", "0") else configured(iso(enrolled))
    row = marked(iso(enrolled), stored)._replace(configured_at=seen_done)
    row = row._replace(ready_at=row.ready_at if seen_done else "")
    h = FakeHistory(last_run=iso(minutes_ago(5)), seen={"5001": row})
    lines, log = logs()
    s = run_release(t, live(), NOW, log, history=h)
    assert t.history_reads() == ["5001"]
    if outcome is None:
        assert (patched_ids(t), s.released, s.deferred) == (["5001"], 1, 0)
        assert h.seen["5001"].history_mark == str(commands[0])
        return
    assert (t.patches(), s.due, s.deferred, s.attempted) == ([], 0, 0, 0)
    assert deferred_lines(lines, outcome) == ["5001"]
    restarts = [x for x in lines if x["event"] == "setup_restarted"]
    if outcome == "setup_not_finished":
        # Still accepted, with what the history shows of its setup: the one command is its
        # DeviceConfigured, and no command is no finished setup.
        done = configured(iso(enrolled)) if commands[0] else ""
        assert (restarts, s.setup_not_finished, h.seen["5001"]) == (
            [],
            1,
            row._replace(
                waiting_since=iso(NOW),
                waiting_seen=iso(NOW),
                held_seen=iso(NOW),
                configured_at=done,
                history_mark=str(commands[0]),
                read_at=iso(NOW),
                ready_at="",
            ),
        )
        # Released by the run that reads its history filled.
        t.commands["5001"] = (24, 0)
        s, _ = run_at(t, h, 5)
        assert (patched_ids(t), s.released) == (["5001"], 1)
    else:
        assert len(restarts) == 1 and h.seen["5001"].void_for == iso(enrolled)
        assert s.enrollment_not_complete == 1


def test_a_release_stores_the_command_count_it_read():
    enrolled = minutes_ago(12)
    t = FakeJamf([seventh_gen("5001", enrolled)])
    t.commands["5001"] = (80, 4)
    h = FakeHistory(last_run=iso(minutes_ago(5)), seen={"5001": marked(iso(enrolled), "66")})
    s = run_release(t, live(), NOW, logs()[1], history=h)
    assert (patched_ids(t), s.released) == (["5001"], 1)
    assert h.seen["5001"] == marked(iso(enrolled), "80")._replace(
        released_for=iso(enrolled), held_seen=iso(NOW), read_at=iso(NOW)
    )


def test_the_history_is_read_once_on_the_run_that_releases_just_before_the_write():
    enrolled = minutes_ago(3)
    t = FakeJamf([held("5001", enrolled)])
    h = FakeHistory(last_run=iso(minutes_ago(5)))
    for minutes in (0, 5):
        s, _ = run_at(t, h, minutes)
        # Accepted and not yet due: nothing is read, and nothing is counted.
        assert (s.not_yet_due, t.history_reads(), h.seen["5001"].history_mark) == (1, [], "")
    t.calls.clear()
    s, _ = run_at(t, h, 10)
    assert (s.released, t.history_reads()) == (1, ["5001"])
    # Read just before the write goes out, with no call between them.
    kinds = [(c[0], c[1].split("?")[0].rsplit("/", 1)[0]) for c in t.calls]
    read = kinds.index(("GET", "/JSSResource/mobiledevicehistory/id/5001/subset"))
    assert kinds[read + 1] == ("PATCH", "/api/v2/mobile-devices")
    assert h.seen["5001"] == SeenRecord(
        iso(enrolled),
        iso(enrolled),
        "",
        "",
        iso(NOW + timedelta(minutes=10)),
        "",
        configured(iso(enrolled)),
        *marks(iso(enrolled)),
        iso(NOW + timedelta(minutes=10)),
        settled(iso(enrolled)),
    )


def test_an_ipad_due_with_nothing_stored_of_its_history_is_released_on_this_runs_read():
    # No earlier run has to have read its history: one read, on the run that sends.
    enrolled = minutes_ago(12)
    t = FakeJamf([held("5001", enrolled)])
    row = SeenRecord(iso(enrolled), "", "", "", iso(minutes_ago(5)))
    h = FakeHistory(last_run=iso(minutes_ago(5)), seen={"5001": row})
    s, lines = run_at(t, h, 0)
    assert (patched_ids(t), s.due, s.released, s.deferred) == (["5001"], 1, 1, 0)
    assert [x for x in lines if x["event"] == "release_deferred"] == []
    assert (h.seen["5001"].history_mark, t.history_reads()) == ("40", ["5001"])
    assert h.seen["5001"].configured_at == configured(iso(enrolled))


def test_a_new_acceptance_never_keeps_the_count_of_the_enrollment_before():
    # Accepted and counted before an outage; erased and set up again during it. Twelve
    # commands since the new enrollment are not fewer than the 66 of the one before.
    first, second = minutes_ago(90), minutes_ago(30)
    last = iso(minutes_ago(60))
    t = FakeJamf([held("5001", second)])
    t.commands["5001"] = (12, 0)
    row = accepted(iso(first), last)._replace(history_mark="66")
    h = FakeHistory(last_run=last, seen={"5001": row})
    s, lines = run_at(t, h, 0)
    assert [x for x in lines if x["event"] == "setup_restarted"] == []
    assert (patched_ids(t), s.released, h.seen["5001"].history_mark) == (["5001"], 1, "12")


@pytest.mark.parametrize(
    ("error", "reason", "stops"),
    [
        (HttpError("GET failed: HTTP 404", status=404), "http_404", False),
        (HttpError("GET failed: HTTP 500", status=500), "http_500", False),
        (HttpError("GET failed: HTTP 400", status=400), "http_400", False),
        (HttpError("GET failed: HTTP 502", status=502), "http_502", False),
        (HttpError("GET failed: HTTP 503", status=503), "http_503", False),
        (HttpError("GET failed: HTTP 429", status=429), "http_429", False),
        (HttpError("GET failed: no response"), "no_response", False),
        (HttpError("GET timed out", no_reply=True), "no_response", False),
        (HttpError("GET failed: HTTP 401", status=401), "http_401", True),
        (HttpError("GET failed: HTTP 403", status=403), "http_403", True),
        (HttpError("token failed", status=400, token_failure=True), "token_failed", True),
        (HttpError("token failed", status=500, token_failure=True), "token_failed", True),
    ],
)
def test_a_history_read_that_fails_defers_the_release_as_state_unavailable(error, reason, stops):
    enrolled = minutes_ago(12)
    t = FakeJamf([held(d, enrolled) for d in ("5001", "5002")])
    t.history_errors["5001"] = error
    lines, log = logs()
    s = run_release(t, live(), NOW, log, history=ready())
    assert deferred_lines(lines, "state_unavailable") == ["5001"]
    assert [x for x in lines if x["event"] == "management_history_unread"] == [
        {"event": "management_history_unread", "device_id": "5001", "reason": reason}
    ]
    assert "5001" not in patched_ids(t)
    if stops:
        # Jamf refused the sign-in, which no later call gets past: the run sends nothing
        # more and fails, like a write Jamf refuses for every iPad.
        assert (t.patches(), s.aborted, s.abort_error) == ([], True, error)
        assert (deferred_lines(lines, "run_aborted"), s.deferred, s.due) == (["5002"], 2, 2)
    else:
        assert (patched_ids(t), s.aborted, s.abort_error) == (["5002"], False, None)
        assert (s.released, s.deferred, s.due, s.attempted) == (1, 1, 2, 1)
    assert_no_device_details(lines)


@pytest.mark.parametrize(
    "reply",
    [
        None,
        [],
        "<mobile_device_history/>",
        {},
        {"mobile_device_history": None},
        {"mobile_device_history": {"management_commands": []}},
        {"mobile_device_history": {"management_commands": {"completed": "63", "failed": []}}},
        {"mobile_device_history": {"management_commands": {"completed": [], "failed": 3}}},
        {"mobile_device_history": {"management_commands": {"completed": [], "failed": {"a": 1}}}},
    ],
)
def test_a_history_reply_of_another_shape_defers_the_release(reply):
    enrolled = minutes_ago(12)
    t = FakeJamf([held("5001", enrolled)])
    t.history_replies["5001"] = reply
    lines, log = logs()
    s = run_release(t, live(), NOW, log, history=ready())
    assert (t.patches(), deferred_lines(lines, "state_unavailable"), s.aborted) == (
        [],
        ["5001"],
        False,
    )
    assert [x for x in lines if x["event"] == "management_history_unread"] == [
        {"event": "management_history_unread", "device_id": "5001", "reason": "unreadable"}
    ]


@pytest.mark.parametrize(
    ("reply", "count"),
    [
        ({"mobile_device_history": {"management_commands": {}}}, "0"),
        ({"mobile_device_history": {"management_commands": {"completed": None}}}, "0"),
        (command_lists(2, 1, pending=9, at=NOW), "2"),
        (command_lists(0, 7, pending=3, at=NOW), "0"),
        (command_lists(1_500_000, 0, pending=0, at=NOW), "999999"),
    ],
)
def test_the_command_count_is_the_completed_commands_alone(reply, count):
    # Failed commands leave the list with no setup start: one of five went on a 7th generation
    # iPad 22 minutes after it enrolled. Completed ones went only at setup starts.
    enrolled = minutes_ago(12)
    t = FakeJamf([held("5001", enrolled)])
    t.history_replies["5001"] = reply
    row = SeenRecord(iso(enrolled), "", "", "", iso(minutes_ago(5)))
    h = FakeHistory(last_run=iso(minutes_ago(5)), seen={"5001": row})
    run_at(t, h, 0)
    # None of these replies holds a DeviceConfigured: counted, and not released.
    assert (h.seen["5001"].history_mark, t.patches()) == (count, [])


def test_a_management_history_is_read_only_for_a_jamf_id_of_digits():
    t = FakeJamf([])
    for bad in ("", "5001/../5002", "50 01", "\u0665\u0660\u0660\u0661", "5001\n"):
        with pytest.raises(ValueError, match="device id must be digits"):
            read_command_lists(t, bad)
    assert t.calls == []


def test_a_history_read_stopped_by_the_run_deadline_defers_that_ipad_and_the_rest():
    # The client stops a call that would pass the run's deadline: nothing was learned about
    # the iPad, and nothing is wrong with Jamf.
    enrolled = minutes_ago(12)
    t = FakeJamf([held(d, enrolled) for d in ("5001", "5002")])
    t.history_errors["5001"] = HttpError("GET stopped: run deadline", deadline_reached=True)
    lines, log = logs()
    s = run_release(t, live(), NOW, log, history=ready())
    assert (t.patches(), s.aborted, s.abort_error) == ([], False, None)
    assert deferred_lines(lines, "out_of_time") == ["5001", "5002"]
    assert [x for x in lines if x["event"] == "management_history_unread"] == []
    # The run is out of time: the next iPad's history is not asked for.
    assert (t.history_reads(), s.deferred, s.attempted) == (["5001"], 2, 0)


def test_a_void_enrollment_time_is_not_accepted_again_by_a_run_seconds_later():
    # Runs can come seconds apart (a retried invocation). The time made void is still inside
    # the window a run accepts, and Jamf still shows it while the new setup goes on.
    enrolled = minutes_ago(3)
    t = FakeJamf([held("5001", enrolled)])
    t.configured["5001"] = None  # the history was emptied
    last = iso(minutes_ago(1))
    h = FakeHistory(last_run=last, seen={"5001": accepted(iso(enrolled), last)})
    soon = {"release_after": timedelta(minutes=2)}
    _, lines = run_at(t, h, 0, **soon)
    assert [x["signal"] for x in lines if x["event"] == "setup_restarted"] == ["history"]
    assert (h.seen["5001"].enrolled, h.seen["5001"].void_for) == ("", iso(enrolled))
    del t.configured["5001"]
    for minutes in (1, 2):
        _, lines = run_at(t, h, minutes, **soon)
        assert waiting_lines(lines) == ["5001"]
        assert [x for x in lines if x["event"] == "setup_restarted"] == []
        assert (h.seen["5001"].enrolled, h.seen["5001"].void_for) == ("", iso(enrolled))
    assert (t.patches(), t.history_reads()) == ([], ["5001"])


def test_a_release_reported_for_its_emptied_history_stays_reported_when_the_history_refills():
    # Released, then erased again and left at a setup screen: the same enrollment time and
    # one command left.
    enrolled = minutes_ago(20)
    released = held("5001", enrolled, value=[RELEASED], awaiting=None)
    t = FakeJamf([], outside=[released])
    t.commands["5001"], t.configured["5001"] = (1, 0), None
    h = FakeHistory(
        last_run=iso(minutes_ago(5)),
        seen={"5001": marked(iso(enrolled), "66")},
        tracked=(Tracked("5001", iso(enrolled), iso(SENT)),),
    )
    s, lines = run_at(t, h, 0)
    assert [x["device_id"] for x in lines if x["event"] == "released_early"] == ["5001"]
    reported = marked(iso(enrolled), "66")._replace(
        released_for=iso(enrolled), early_for=iso(enrolled)
    )
    assert h.seen["5001"] == reported
    # Whatever its history holds on the runs after, it is the send already reported: listed
    # for its email again, not reported twice, and not confirmed as a plain release.
    t.commands["5001"], t.configured["5001"] = (70, 0), NOW + timedelta(minutes=2)
    for minutes in (5, 10):
        s, lines = run_at(t, h, minutes)
        assert [x for x in lines if x["event"] == "released_early"] == []
        assert (s.counts()["ReleasedEarly"], s.counts()["NeedsPerson"]) == (0, 0)
        assert [(n["status"], n["enrolled"]) for n in s.needing] == [
            ("released_during_setup", iso(enrolled))
        ]
        assert h.seen["5001"] == reported
    # Already reported: its history is not read again.
    assert t.history_reads() == ["5001"]


def test_a_refused_write_gives_its_history_read_back_to_the_run():
    enrolled = minutes_ago(12)
    t = FakeJamf([held(str(5001 + n), enrolled) for n in range(4)])
    t.patch_errors["5001"] = HttpError("PATCH failed: HTTP 409", status=409)
    lines, log = logs()
    s = run_release(t, live(max_releases=2), NOW, log, history=ready())
    assert (patched_ids(t), s.released, s.failed) == (["5001", "5002", "5003"], 2, 1)
    assert t.history_reads() == ["5001", "5002", "5003"]
    assert deferred_lines(lines, "per_run_limit") == ["5004"]


def test_a_history_read_that_would_pass_the_jamf_deadline_is_not_started():
    enrolled = minutes_ago(12)
    t = FakeJamf([held("5001", enrolled), held("5002", minutes_ago(3))])
    clock = [0.0]

    def late(method, path, body=None, **kw):
        result = t(method, path, body, **kw)
        if "groupId" in path:
            clock[0] = JAMF_DEADLINE_SECONDS - TIMEOUT_SECONDS + 1
        return result

    h = ready()
    h.settle(t)
    h.seen["5002"] = h.seen["5002"]._replace(history_mark="")
    lines, log = logs()
    s = run_release(late, live(), NOW, log, clock=lambda: clock[0], history=h)
    assert (t.history_reads(), t.patches()) == ([], [])
    assert (deferred_lines(lines, "out_of_time"), s.deferred, s.aborted) == (["5001"], 1, False)
    assert h.seen["5002"].history_mark == ""


def test_a_slow_history_read_leaves_the_write_for_the_next_run():
    enrolled = minutes_ago(12)
    t = FakeJamf([held("5001", enrolled), held("5002", enrolled)])
    clock = [0.0]

    def slow(method, path, body=None, **kw):
        result = t(method, path, body, **kw)
        if path.startswith(HISTORY_PATH):
            clock[0] = JAMF_DEADLINE_SECONDS - DEVICE_RESERVE_SECONDS + 1
        return result

    h = ready()
    h.settle(t)
    lines, log = logs()
    s = run_release(slow, live(), NOW, log, clock=lambda: clock[0], history=h)
    assert (t.history_reads(), t.patches()) == (["5001"], [])
    assert (deferred_lines(lines, "out_of_time"), s.deferred, s.attempted) == (
        ["5001", "5002"],
        2,
        0,
    )


@pytest.mark.parametrize("stopped", ["after the read", "at the write"])
def test_an_ipad_read_ready_and_not_sent_for_lack_of_time_keeps_its_place(stopped):
    # Three iPads never sent, last read on the same earlier run, so the oldest enrollment
    # goes first. The run's time ends once 5001's read has shown it ready: before its write
    # is tried, or as the write is refused at the deadline.
    ids = ["5001", "5002", "5003"]
    t = FakeJamf([held(d, minutes_ago(14 - n)) for n, d in enumerate(ids)])
    earlier = iso(minutes_ago(10))
    h = ready()
    h.settle(t)
    for d in ids:
        h.seen[d] = h.seen[d]._replace(read_at=earlier)
    clock = [0.0]

    def slow(method, path, body=None, **kw):
        result = t(method, path, body, **kw)
        if stopped == "after the read" and path.startswith(HISTORY_PATH):
            clock[0] = JAMF_DEADLINE_SECONDS - DEVICE_RESERVE_SECONDS + 1
        return result

    if stopped == "at the write":
        t.patch_errors["5001"] = HttpError("PATCH not sent: run deadline", deadline_reached=True)
    lines, log = logs()
    s = run_release(slow, live(), NOW, log, clock=lambda: clock[0], history=h)
    assert (t.history_reads(), s.attempted, s.sent, s.released) == (["5001"], 0, 0, 0)
    assert len(t.patches()) == (1 if stopped == "at the write" else 0)
    assert deferred_lines(lines, "out_of_time") == ids
    # It was not sent, so its read does not put it behind the two the run never read: its
    # row keeps the read it had, and what this read showed of its setup.
    assert [h.seen[d].read_at for d in ids] == [earlier] * 3
    assert h.seen["5001"].configured_at != ""
    t.patch_errors.clear()
    t.calls.clear()
    run_at(t, h, 5)
    assert (t.history_reads(), patched_ids(t)) == (ids, ids)


def test_an_ipad_read_ready_and_sent_is_stored_as_read_on_that_run():
    t = FakeJamf([held("5001", minutes_ago(12))])
    h = ready()
    run_at(t, h, 0)
    assert (patched_ids(t), h.seen["5001"].read_at) == (["5001"], iso(NOW))


def test_a_run_with_no_store_reads_no_management_history_and_marks_nothing():
    t = FakeJamf([held("5001", minutes_ago(12), awaiting=None)])
    lines, log = logs()
    run_release(t, live(), NOW, log)
    assert (patched_ids(t), t.history_reads()) == (["5001"], [])
    assert [x for x in lines if x["event"] == "released"] == [
        {"event": "released", "device_id": "5001"}
    ]


# The count is of the commands completed since the accepted enrollment


@pytest.mark.parametrize("old_after", [0, 3, 900])
def test_a_command_older_than_the_enrollment_leaving_the_history_does_not_void(old_after):
    # One older entry can stay through the setup start, and Jamf keeps about 7 days of
    # history: the entry can leave the list between two runs.
    enrolled = minutes_ago(12)
    t = FakeJamf([held("5001", enrolled)])
    t.old["5001"] = 4
    t.configured["5001"] = minutes_ago(4)  # so this run reads it, and does not release it
    row = SeenRecord(iso(enrolled), "", "", "", iso(minutes_ago(5)))
    h = FakeHistory(last_run=iso(minutes_ago(5)), seen={"5001": row})
    _, lines = run_at(t, h, 0)
    # Counted without the four older ones.
    assert (h.seen["5001"].history_mark, setup_lines(lines)) == ("40", ["5001"])
    t.old["5001"] = old_after
    s, lines = run_at(t, h, 5)
    assert [x for x in lines if x["event"] == "setup_restarted"] == []
    assert (patched_ids(t), s.released, h.seen["5001"].history_mark) == (["5001"], 1, "40")


def test_fewer_commands_since_the_enrollment_voids_however_many_older_ones_there_are():
    enrolled = minutes_ago(12)
    t = FakeJamf([held("5001", enrolled)])
    t.commands["5001"], t.old["5001"] = (39, 0), 500
    h = FakeHistory(last_run=iso(minutes_ago(5)), seen={"5001": accepted(iso(enrolled))})
    _, lines = run_at(t, h, 0)
    assert [x for x in lines if x["event"] == "setup_restarted"] == [
        {"event": "setup_restarted", "device_id": "5001", "signal": "history"}
    ]
    assert (t.patches(), waiting_lines(lines)) == ([], ["5001"])
    assert h.seen["5001"].void_for == iso(enrolled)


def test_a_command_completed_at_the_enrollment_time_is_counted_and_one_before_is_not():
    enrolled = minutes_ago(12)
    t = FakeJamf([held("5001", enrolled)])
    at = [enrolled, enrolled - timedelta(milliseconds=1), enrolled + timedelta(days=1)]
    done = [{"name": "Settings", "date_time_completed_epoch": ms(x)} for x in at]
    t.history_replies["5001"] = {
        "mobile_device_history": {"management_commands": {"completed": done}}
    }
    row = SeenRecord(iso(enrolled), "", "", "", iso(minutes_ago(5)))
    h = FakeHistory(last_run=iso(minutes_ago(5)), seen={"5001": row})
    run_at(t, h, 0)
    assert h.seen["5001"].history_mark == "2"


# Reading ahead: the histories of accepted iPads no run has read finished


def test_a_setup_start_read_at_an_ipads_turn_voids_the_acceptance_and_keeps_its_wait():
    # No DeviceConfigured yet when its count was first taken; erased again before one came.
    enrolled = minutes_ago(12)
    t = FakeJamf([seventh_gen("5001", enrolled), seventh_gen("5002", enrolled)])
    t.commands["5001"], t.configured["5001"] = (2, 0), None
    t.configured["5002"] = None
    since = iso(minutes_ago(2))
    rows = {
        d: marked(iso(enrolled), "17")._replace(
            configured_at="", ready_at="", waiting_since=w, waiting_seen=w and iso(minutes_ago(5))
        )
        for d, w in (("5001", since), ("5002", ""))
    }
    h = FakeHistory(last_run=iso(minutes_ago(5)), seen=rows)
    s, lines = run_at(t, h, 0)
    assert [x for x in lines if x["event"] == "setup_restarted"] == [
        {"event": "setup_restarted", "device_id": "5001", "signal": "history"}
    ]
    # From this run it waits for an enrollment, on the wait it had; the other for its setup.
    assert (waiting_lines(lines), setup_lines(lines), t.patches()) == (["5001"], ["5002"], [])
    assert (s.enrollment_not_complete, s.setup_not_finished, s.due) == (1, 1, 0)
    void = SeenRecord("", "", since, iso(NOW), iso(NOW), "", "", iso(enrolled), "", iso(NOW))
    assert h.seen["5001"] == void
    # The other's count is no lower: stored, and it waits on for its setup.
    assert (h.seen["5002"].history_mark, h.seen["5002"].enrolled) == ("40", iso(enrolled))
    s, lines = run_at(t, h, 5)
    assert (waiting_lines(lines), setup_lines(lines)) == (["5001"], ["5002"])
    assert t.history_reads() == ["5001", "5002", "5002"]


def no_read_time(monkeypatch):
    """The run has no time for reads of iPads not known ready before its sends
    (READ_FIRST_SECONDS): they are read after them, in the order of the turns left."""
    from jamf_automations.shared_ipad_release import release as rel

    monkeypatch.setattr(rel, "READ_FIRST_SECONDS", 0)


def unsent_reads(t, sent):
    """The ids whose management history was read, in order, but for the tracked reads of
    the iPads in sent."""
    return [d for d in t.history_reads() if d not in sent]


def test_ipads_a_person_was_told_of_take_their_turn_last_and_keep_their_wait(monkeypatch):
    # Ten iPads whose setup never finished, and a run with no time to read them before its
    # sends. The cart, known ready, is sent first. Of the ten, the ones a person was told of
    # are read last, and the wait each had goes on.
    no_read_time(monkeypatch)
    stuck = [str(5001 + n) for n in range(10)]
    fresh = [str(5101 + n) for n in range(45)]
    enrolled = iso(minutes_ago(70))
    t = FakeJamf(
        [seventh_gen(d, minutes_ago(70)) for d in stuck] + [held(d, minutes_ago(12)) for d in fresh]
    )
    for d in stuck:
        t.configured[d] = None
    last = iso(minutes_ago(5))
    since = iso(minutes_ago(40))
    waited = marked(enrolled, "40")._replace(
        configured_at="", ready_at="", waiting_since=since, waiting_seen=last
    )
    # 5010 has waited as long as the others, but no message for it has gone out yet: what
    # counts is the stored mark, and without one it is not last.
    told = {d: (enrolled, frozenset({"held_without_enrollment"})) for d in stuck[:9]}
    h = ready(seen={d: waited for d in stuck}, marks=told)
    s, lines = run_at(t, h, 0)
    assert h.notified_loads == [stuck]
    assert t.history_reads() == [*fresh[:10], "5010", *stuck[:9]]
    assert (patched_ids(t), setup_lines(lines)) == (fresh[:10], ["5010", *stuck[:9]])
    assert deferred_lines(lines, "per_run_limit") == fresh[10:]
    # Each has waited overdue_after and is listed as needing a person (the mark keeps a
    # second email from going out). They were read waiting for their setup, so they are
    # not overdue, however long ago they enrolled.
    assert [n["device_id"] for n in s.needing] == ["5010", *stuck[:9]]
    assert {(n["status"], n["enrolled"], n["told_for"]) for n in s.needing} == {
        ("held_without_enrollment", since, enrolled)
    }
    assert (s.needs_person, s.setup_not_finished, s.due) == (10, 10, 45)
    assert (s.overdue, [x for x in lines if x["event"].startswith("overdue")]) == (0, [])
    assert [(h.seen[d].waiting_since, h.seen[d].waiting_seen) for d in stuck[:9]] == [
        (since, iso(NOW))
    ] * 9
    # Three more runs send the cart ten at a time, and read the ten after their sends.
    for minutes in (5, 10, 15):
        t.calls.clear()
        s, lines = run_at(t, h, minutes)
        assert unsent_reads(t, fresh[: minutes * 2]) == [
            *fresh[minutes * 2 : minutes * 2 + 10],
            "5010",
            *stuck[:9],
        ]
        assert sorted(n["device_id"] for n in s.needing) == stuck
    # So does the run with sends to spare: one read each and no send. They wait as before,
    # on the wait that began 40 minutes before the first run.
    t.calls.clear()
    s, lines = run_at(t, h, 20)
    assert unsent_reads(t, fresh[:40]) == [*fresh[40:], "5010", *stuck[:9]]
    assert (patched_ids(t)[-5:], setup_lines(lines)) == (fresh[40:], ["5010", *stuck[:9]])
    assert sorted((n["device_id"], n["enrolled"], n["status"]) for n in s.needing) == [
        (d, since, "held_without_enrollment") for d in stuck
    ]
    assert h.seen["5001"].waiting_since == since


def test_only_a_mark_for_this_enrollment_with_a_waiting_status_counts_as_told(monkeypatch):
    no_read_time(monkeypatch)
    ids = [str(5001 + n) for n in range(5)]
    enrolled = iso(minutes_ago(70))
    t = FakeJamf([seventh_gen(d, minutes_ago(70)) for d in ids] + [held("5006", minutes_ago(12))])
    for d in ids:
        t.configured[d] = None  # none is ready: every turn is a read and no send
    marks = {
        "5001": (enrolled, frozenset({"held_without_enrollment"})),
        "5002": (enrolled, frozenset({"history_unreadable", "sent_not_applied"})),
        # An earlier enrollment's, another kind of status, and none: nobody was told of
        # these as held and waiting in this enrollment.
        "5003": (iso(minutes_ago(900)), frozenset({"held_without_enrollment"})),
        "5004": (enrolled, frozenset({"sent_not_applied"})),
    }
    h = ready(
        seen={d: marked(enrolled, "40")._replace(configured_at="", ready_at="") for d in ids},
        marks=marks,
    )
    s, _ = run_at(t, h, 0)
    # Only the iPads enrolled overdue_after ago can have such a mark: 5006 is not asked for.
    assert h.notified_loads == [ids]
    # 5006, known ready, is read and sent first.
    assert t.history_reads() == ["5006", "5003", "5004", "5005", "5001", "5002"]
    assert (s.history_failed, patched_ids(t)) == (0, ["5006"])


def test_a_mark_counts_as_told_by_its_waiting_family_whatever_its_other_families_hold(
    monkeypatch,
):
    no_read_time(monkeypatch)
    ids = ["5001", "5002", "5003"]
    enrolled, earlier = iso(minutes_ago(70)), iso(minutes_ago(900))
    t = FakeJamf([seventh_gen(d, minutes_ago(70)) for d in ids])
    for d in ids:
        t.configured[d] = None
    h = ready(seen={d: marked(enrolled, "40")._replace(configured_at="", ready_at="") for d in ids})
    # Told of as waiting in this enrollment, and as released during setup in an earlier one.
    h.marks["5001"] = {
        "waiting": (enrolled, frozenset({"history_unreadable"})),
        "released_during_setup": (earlier, frozenset({"released_during_setup"})),
    }
    # Told of as waiting in an earlier enrollment only; another family has this one.
    h.marks["5002"] = {
        "waiting": (earlier, frozenset({"held_without_enrollment"})),
        "apps_missing": (enrolled, frozenset({"apps_missing"})),
    }
    run_at(t, h, 0)
    assert t.history_reads() == ["5002", "5003", "5001"]


def test_no_marks_are_read_when_no_due_ipad_is_enrolled_as_long_as_the_overdue_time():
    t = FakeJamf([held("5001", minutes_ago(39)), held("5002", minutes_ago(12))])
    h = ready()
    s, _ = run_at(t, h, 0)
    assert (h.notified_loads, s.released) == ([], 2)
    # A waiting iPad is not due, and one already Released has no turn to order.
    t = FakeJamf([held("5001", minutes_ago(9000)), held("5002", minutes_ago(45), value=[RELEASED])])
    h = FakeHistory(last_run=iso(minutes_ago(5)))
    s, lines = run_at(t, h, 0)
    assert (waiting_lines(lines), s.already_released, h.notified_loads) == (["5001"], 1, [])


def test_marks_that_can_not_be_read_leave_the_turns_as_if_nobody_was_told(monkeypatch):
    no_read_time(monkeypatch)
    ids = ["5001", "5002"]
    enrolled = iso(minutes_ago(70))
    t = FakeJamf([seventh_gen(d, minutes_ago(70)) for d in ids])
    told = {"5001": (enrolled, frozenset({"held_without_enrollment"}))}
    # Neither is known ready: no read of a finished setup is stored for them.
    unknown = {d: marked(enrolled, "40")._replace(ready_at="") for d in ids}
    h = ready(marks=told, fail_notified=True, seen=dict(unknown))
    s, lines = run_at(t, h, 0)
    assert (t.history_reads(), patched_ids(t), s.released) == (ids, ids, 2)
    # Counted like any read of the table that fails, so the run ends with an error.
    assert s.history_failed == 1
    assert [x for x in lines if x["event"] == "history_unavailable"] == [
        {
            "event": "history_unavailable",
            "step": "load_notified",
            "error": "ProvisionedThroughputExceededException",
        }
    ]
    # With the mark read, 5001 is last.
    t = FakeJamf([seventh_gen(d, minutes_ago(70)) for d in ids])
    run_at(t, ready(marks=told, seen=dict(unknown)), 0)
    assert t.history_reads() == ["5002", "5001"]


@pytest.mark.parametrize("awaiting", [True, None])
def test_a_wait_for_the_setup_of_an_accepted_enrollment_is_marked_under_that_enrollment(awaiting):
    # Jamf reports it in setup (True), or its history read at its turn shows no finished
    # setup (a model Jamf reports no setup for). The email gives the wait; the mark is kept
    # under the enrollment, the key an unreadable history of the same iPad is marked under.
    enrolled = minutes_ago(70)
    t = FakeJamf([held("5001", enrolled, awaiting=awaiting)])
    t.configured["5001"] = None
    since = iso(minutes_ago(45))
    row = accepted(iso(enrolled))._replace(
        configured_at="", ready_at="", waiting_since=since, waiting_seen=iso(minutes_ago(5))
    )
    h = FakeHistory(last_run=iso(minutes_ago(5)), seen={"5001": row})
    s, lines = run_at(t, h, 0)
    assert (setup_lines(lines), s.needs_person) == (["5001"], 1)
    assert s.needing == [
        {
            "device_id": "5001",
            "status": "held_without_enrollment",
            "enrolled": since,
            "told_for": iso(enrolled),
            "minutes_since_enrolled": 45,
            "serial": "TESTSERIAL01",
            "asset_tag": "10000000000001",
            "sends": 0,
            "first_sent": None,
            "last_sent": None,
        }
    ]


@pytest.mark.parametrize(("waited", "needs"), [(39, 0), (40, 1), (55, 1)])
def test_an_ipad_passed_by_needs_a_person_once_its_wait_is_as_long_as_the_overdue_time(
    waited, needs, monkeypatch
):
    # Reviewer scenario (test_passed_by_not_told): an iPad known ready takes the run's one
    # send, and the run, 100 seconds in, has no time left for a read that could send
    # nothing (LEARN_SECONDS). So this one, last read in setup, is passed by and its wait
    # goes on. It is listed as needing a person all the same.
    no_read_time(monkeypatch)
    enrolled, last = minutes_ago(70), iso(minutes_ago(5))
    since = iso(minutes_ago(waited))
    row = read_before(enrolled, last, waiting_since=since, waiting_seen=last, ready_at="")
    t = FakeJamf([held("5001", enrolled), held("5002", minutes_ago(12))])
    h = FakeHistory(last_run=last, seen={"5001": row})
    h.settle(t)
    lines, log = logs()
    s = run_release(t, live(max_releases=1), NOW, log, history=h, clock=lambda: 100.0, started=0.0)
    assert (deferred_lines(lines, "per_run_limit"), t.history_reads()) == (["5001"], ["5002"])
    assert (s.needs_person, s.counts()["NeedsPerson"], s.overdue) == (needs, needs, 0)
    expected = {
        "device_id": "5001",
        "status": "held_without_enrollment",
        "enrolled": since,
        "told_for": iso(enrolled),
        "minutes_since_enrolled": waited,
        "serial": "TESTSERIAL01",
        "asset_tag": "10000000000001",
        "sends": 0,
        "first_sent": None,
        "last_sent": None,
    }
    assert s.needing == ([expected] if needs else [])
    assert (h.seen["5001"].waiting_since, h.seen["5001"].waiting_seen) == (since, iso(NOW))


def test_a_long_waiting_ipad_whose_read_fails_is_listed_once_as_unreadable():
    enrolled = minutes_ago(70)
    row = accepted(iso(enrolled))._replace(
        waiting_since=iso(minutes_ago(45)), waiting_seen=iso(minutes_ago(5))
    )
    t = FakeJamf([held("5001", enrolled)])
    t.history_errors["5001"] = PER_DEVICE_500
    h = FakeHistory(last_run=iso(minutes_ago(5)), seen={"5001": row})
    s, _ = run_at(t, h, 0)
    # One entry, marked under the enrollment like the wait's own.
    assert [(n["status"], n["enrolled"]) for n in s.needing] == [
        ("history_unreadable", iso(enrolled))
    ]
    assert "told_for" not in s.needing[0]
    assert (s.needs_person, s.overdue) == (1, 1)


def test_a_run_reads_each_ipad_just_before_its_write_and_then_the_ipads_it_can_not_send():
    # A cart of 15 enrolled during an outage, all ready. The run sends ten, longest held
    # first, each after one read. The five whose send does not come are read too, so the
    # next run knows them ready: they wait for nothing and are told to nobody.
    ids = [str(5001 + n) for n in range(15)]
    t = FakeJamf([held(d, minutes_ago(30, -int(d[-2:]))) for d in reversed(ids)])
    h = FakeHistory(last_run=iso(minutes_ago(60)))
    s, lines = run_at(t, h, 0)
    assert (patched_ids(t), t.history_reads()) == (ids[:10], ids)
    # Each read is followed by that iPad's write and its read-back.
    after_group = [c[1].split("?")[0] for c in t.calls if "groupId" not in c[1]][1:]
    assert [p.rsplit("/", 1)[0] for p in after_group[:6]] == [
        "/JSSResource/mobiledevicehistory/id/5001/subset",
        "/api/v2/mobile-devices",
        "/api/v2/mobile-devices",
        "/JSSResource/mobiledevicehistory/id/5002/subset",
        "/api/v2/mobile-devices",
        "/api/v2/mobile-devices",
    ]
    assert deferred_lines(lines, "per_run_limit") == ids[10:]
    assert (s.due, s.released, s.deferred) == (15, 10, 5)
    assert (s.setup_not_finished, s.enrollment_not_complete, s.needing) == (0, 0, [])
    for d in ids[10:]:
        enrolled = iso(minutes_ago(30, -int(d[-2:])))
        assert h.seen[d] == SeenRecord(
            enrolled, "", "", "", iso(NOW), "", configured(enrolled), "", "40", iso(NOW)
        )._replace(ready_at=settled(enrolled)), d
    # The next run reads each again just before its write, and sends the five.
    t.calls.clear()
    s, lines = run_at(t, h, 5)
    assert (patched_ids(t), unsent_reads(t, ids[:10])) == (ids[10:], ids[10:])
    assert (s.released, s.deferred, s.needing) == (5, 0, [])


def test_ipads_sent_before_are_read_and_sent_again_only_after_every_ipad_never_sent():
    # Ten iPads whose writes Jamf takes and never applies, each sent three times, and a cart
    # of 12. The ten are held longest; their turns still come after the cart's, and none of
    # them is read on a run the cart fills.
    stuck = [str(5001 + n) for n in range(10)]
    cart = [str(5101 + n) for n in range(12)]
    old = minutes_ago(60)
    t = FakeJamf([held(d, old) for d in stuck] + [held(d, minutes_ago(12)) for d in cart])
    t.ignore_patch.update(stuck)
    sent = SendRecord(iso(old), 3, iso(minutes_ago(45)), iso(minutes_ago(5)), "mismatch", 3)
    h = ready(rows={d: sent for d in stuck})
    _, lines = run_at(t, h, 0)
    assert (patched_ids(t), t.history_reads()) == (cart[:10], cart[:10])
    assert deferred_lines(lines, "per_run_limit") == [*cart[10:], *stuck]
    # The rest of the cart, then eight of the ten in the turns left: each read, then sent.
    t.calls.clear()
    _, lines = run_at(t, h, 5)
    assert patched_ids(t) == [*cart[10:], *stuck[:8]]
    assert unsent_reads(t, cart[:10]) == [*cart[10:], *stuck[:8]]
    assert deferred_lines(lines, "per_run_limit") == stuck[8:]


def test_an_ipad_a_person_was_told_of_has_its_turn_before_every_ipad_sent_before():
    # Ten iPads whose writes never land fill every run's sends. An iPad that waited past
    # overdue_after for its setup, and has finished it since, is never sent: it goes before
    # them, or it would wait behind them for good.
    stuck = [str(5001 + n) for n in range(10)]
    old = minutes_ago(60)
    t = FakeJamf([held(d, old) for d in stuck] + [held("5100", minutes_ago(55))])
    t.ignore_patch.update(stuck)
    last = iso(minutes_ago(5))
    sent = SendRecord(iso(old), 3, iso(minutes_ago(45)), last, "mismatch", 3)
    waited = marked(iso(minutes_ago(55)), "40")._replace(
        configured_at="", ready_at="", waiting_since=iso(minutes_ago(45)), waiting_seen=last
    )
    h = ready(rows={d: sent for d in stuck}, seen={"5100": waited})
    _, lines = run_at(t, h, 0)
    assert (patched_ids(t), t.history_reads()[:2]) == (["5100", *stuck[:9]], ["5100", "5001"])
    assert deferred_lines(lines, "per_run_limit") == ["5010"]
    assert (h.seen["5100"].waiting_since, h.seen["5100"].released_for) == (
        "",
        iso(minutes_ago(55)),
    )


def test_an_ipad_sent_before_whose_setup_started_again_is_not_sent_again():
    # Jamf refused its write five minutes ago. Erased since, it sits in the hold group with
    # the enrollment time the job accepted, reported in no setup, its history emptied.
    enrolled = minutes_ago(30)
    t = FakeJamf([seventh_gen("5001", enrolled)])
    t.commands["5001"], t.configured["5001"] = (1, 0), None
    at = iso(minutes_ago(5))
    h = FakeHistory(
        {"5001": SendRecord(iso(enrolled), 1, at, at, "refused", 0)},
        last_run=at,
        seen={"5001": accepted(iso(enrolled))},
    )
    s, lines = run_at(t, h, 0)
    assert (t.patches(), t.history_reads(), waiting_lines(lines)) == ([], ["5001"], ["5001"])
    assert [x["signal"] for x in lines if x["event"] == "setup_restarted"] == ["history"]
    assert (h.seen["5001"].enrolled, h.seen["5001"].void_for) == ("", iso(enrolled))
    assert (s.due, s.attempted, s.enrollment_not_complete) == (0, 0, 1)


def test_an_ipad_its_read_does_not_clear_takes_no_turn():
    t = FakeJamf(
        [
            held("5001", minutes_ago(20)),
            held("5002", minutes_ago(15)),
            held("5003", minutes_ago(12)),
        ]
    )
    t.configured["5001"] = minutes_ago(1)
    lines, log = logs()
    s = run_release(t, live(max_releases=2), NOW, log, history=ready())
    assert t.history_reads() == ["5001", "5002", "5003"]
    assert (patched_ids(t), setup_lines(lines)) == (["5002", "5003"], ["5001"])
    assert (s.due, s.released, s.deferred, s.setup_not_finished) == (2, 2, 0, 1)


def test_an_ipad_put_to_wait_at_its_turn_is_neither_counted_nor_logged_overdue():
    # Both held 50 minutes after enrolling. One is released; the other's history shows no
    # end of setup, so it waits: waiting is not overdue.
    enrolled = minutes_ago(50)
    t = FakeJamf([held("5001", enrolled), held("5002", enrolled)])
    t.configured["5001"] = None
    last = iso(minutes_ago(5))
    rows = {d: SeenRecord(iso(enrolled), "", "", "", last) for d in ("5001", "5002")}
    h = FakeHistory(last_run=last, seen=rows)
    s, lines = run_at(t, h, 0)
    assert (patched_ids(t), setup_lines(lines)) == (["5002"], ["5001"])
    assert (s.overdue, s.counts()["Overdue"], s.due) == (1, 1, 1)
    events = [(x["event"], x["device_id"]) for x in lines if x["event"].startswith("overdue")]
    assert events == [("overdue", "5002"), ("overdue_status", "5002")]
    assert [x["status"] for x in lines if x["event"] == "overdue_status"] == ["released_now"]
    # The overdue lines close the run, after the sends.
    assert [x["event"] for x in lines][-3:] == ["released", "overdue", "overdue_status"]


@pytest.mark.parametrize(
    ("last_seen", "carried"),
    [
        (minutes_ago(5), True),
        (minutes_ago(15), True),  # WAIT_GAP, to the second
        (minutes_ago(15, 1), False),
        (None, False),
    ],
)
def test_a_due_ipad_whose_history_read_fails_keeps_the_wait_it_had(last_seen, carried):
    enrolled = minutes_ago(45)
    t = FakeJamf([held("5001", enrolled)])
    t.history_errors["5001"] = HttpError("GET failed: HTTP 404", status=404)
    since = iso(minutes_ago(20))
    row = SeenRecord(iso(enrolled), "", "", "", iso(minutes_ago(5)))
    if last_seen is not None:
        row = row._replace(waiting_since=since, waiting_seen=iso(last_seen))
    h = FakeHistory(last_run=iso(minutes_ago(5)), seen={"5001": row})
    s, lines = run_at(t, h, 0)
    assert (deferred_lines(lines, "state_unavailable"), s.due, s.deferred) == (["5001"], 1, 1)
    # A wait a run saw within WAIT_GAP goes on; an older one, or none, is left as it is.
    # Nothing is counted waiting. The read, failed, was made on this run.
    assert h.seen["5001"] == row._replace(
        held_seen=iso(NOW),
        waiting_seen=iso(NOW) if carried else row.waiting_seen,
        read_at=iso(NOW),
        unread_at=iso(NOW),
    )
    assert s.setup_not_finished == 0
    # Forty-five minutes after enrolling it is overdue, last read waiting for its setup or
    # not, and a person is told Jamf will not return its history.
    statuses = [x["status"] for x in lines if x["event"] == "overdue_status"]
    assert (s.overdue, statuses) == (1, ["history_unreadable"])
    assert [n["status"] for n in s.needing] == ["history_unreadable"]


def test_a_tracked_release_showing_another_enrollment_time_is_judged_by_that_time_alone():
    # Jamf shows an enrollment time other than the one the release was sent for, ten minutes
    # or more before the send: not early by its time, and its history, which is counted from
    # the time the send was for, is not read.
    t = FakeJamf([], outside=[held("5001", minutes_ago(25), value=[RELEASED])])
    t.configured["5001"] = minutes_ago(1)
    sent_for = iso(minutes_ago(20))
    h = FakeHistory(
        last_run=iso(minutes_ago(5)),
        seen={"5001": accepted(sent_for, iso(SENT))},
        tracked=(Tracked("5001", sent_for, iso(SENT)),),
    )
    s, lines = run_at(t, h, 0)
    assert t.history_reads() == []
    assert [x for x in lines if x["event"] == "released_early"] == []
    assert (s.released_early, s.needing) == (0, [])


def test_no_history_read_is_started_for_a_send_or_a_tracked_send_with_no_time_left_for_it():
    def out_of_time(t, h):
        clock = [0.0]

        def late(method, path, body=None, **kw):
            result = t(method, path, body, **kw)
            if "groupId" in path:
                clock[0] = JAMF_DEADLINE_SECONDS - TIMEOUT_SECONDS + 1
            return result

        lines, log = logs()
        s = run_release(late, live(), NOW, log, clock=lambda: clock[0], history=h)
        return s, lines

    # A due iPad is left for the next run, unread.
    row = SeenRecord(iso(minutes_ago(12)), "", "", "", iso(minutes_ago(5)))
    t = FakeJamf([held("5001", minutes_ago(12))])
    h = FakeHistory(last_run=iso(minutes_ago(5)), seen={"5001": row})
    s, lines = out_of_time(t, h)
    assert (t.history_reads(), s.aborted, h.seen["5001"].history_mark) == ([], False, "")
    assert (deferred_lines(lines, "out_of_time"), s.due, s.deferred) == (["5001"], 1, 1)
    assert [x for x in lines if x["event"] == "management_history_unread"] == []
    # A tracked send, still in the hold group and reading Released.
    enrolled = minutes_ago(20)
    t = FakeJamf([held("5002", enrolled, value=[RELEASED])])
    t.configured["5002"] = minutes_ago(1)
    h = FakeHistory(
        last_run=iso(minutes_ago(5)),
        seen={"5002": accepted(iso(enrolled), iso(SENT))},
        tracked=(Tracked("5002", iso(enrolled), iso(SENT)),),
    )
    s, lines = out_of_time(t, h)
    assert (t.history_reads(), s.aborted, s.released_early) == ([], False, 0)
    # Still tracked: a later run reads it.
    assert [x.device_id for x in h.tracked] == ["5002"]


def test_a_wait_for_an_enrollment_ends_when_one_is_accepted_and_the_wait_for_its_setup_is_new():
    # Held 45 minutes with no enrollment the job could accept, and a person told. Now Jamf
    # shows one from ten minutes ago, accepted on this run, its setup not read finished: that
    # wait starts now, so the iPad is not reported again as held 45 minutes.
    t = FakeJamf([held("5001", minutes_ago(10))])
    t.configured["5001"] = None
    last = iso(minutes_ago(5))
    h = FakeHistory(last_run=last, seen={"5001": SeenRecord("", "", iso(minutes_ago(45)), last)})
    s, lines = run_at(t, h, 0)
    assert (h.seen["5001"].enrolled, h.seen["5001"].waiting_since) == (
        iso(minutes_ago(10)),
        iso(NOW),
    )
    assert deferred_lines(lines, "setup_not_finished") == ["5001"]
    assert (s.setup_not_finished, s.needs_person, s.needing) == (1, 0, [])


# Setup finished needs the setup's own commands before its DeviceConfigured


def setup_reply(enrolled, *, before, after=0, old=0, configured=None):
    """A history reply: this many commands completed between the enrollment and the
    DeviceConfigured, this many after it, and this many dated before the enrollment."""
    done_at = configured or enrolled + CONFIGURED_AFTER
    done = [
        {"name": "Settings", "date_time_completed_epoch": ms(enrolled + timedelta(seconds=n))}
        for n in range(before)
    ]
    done.append({"name": "DeviceConfigured", "date_time_completed_epoch": ms(done_at)})
    done += [
        {"name": "Install App", "date_time_completed_epoch": ms(done_at + timedelta(seconds=1))}
    ] * after
    done += [
        {"name": "Profile List", "date_time_completed_epoch": ms(enrolled - timedelta(days=1))}
    ] * old
    return {"mobile_device_history": {"management_commands": {"completed": done}}}


@pytest.mark.parametrize(
    ("reply", "expected"),
    [
        (setup_reply(minutes_ago(12), before=10), (11, 10)),
        (setup_reply(minutes_ago(12), before=3, after=20, old=7), (24, 3)),
        (setup_reply(minutes_ago(12), before=0, after=5), (6, 0)),
        (command_lists(4, 2, at=minutes_ago(11)), (4, 0)),  # no DeviceConfigured
    ],
)
def test_the_history_read_counts_the_commands_between_the_enrollment_and_its_end_of_setup(
    reply, expected
):
    enrolled = minutes_ago(12)
    got = setup_history(lambda *a, **k: reply, "5001", enrolled)
    assert (got.count, got.before_configured) == expected
    # A command completed in the same millisecond as the DeviceConfigured is not before it.
    same = setup_reply(enrolled, before=2)
    same["mobile_device_history"]["management_commands"]["completed"].append(
        {"name": "Settings", "date_time_completed_epoch": ms(enrolled + CONFIGURED_AFTER)}
    )
    assert setup_history(lambda *a, **k: same, "5001", enrolled).before_configured == 2


def test_two_device_configured_entries_count_the_older_as_a_command_before_the_newer():
    enrolled = minutes_ago(12)
    reply = setup_reply(enrolled, before=4, configured=minutes_ago(8))
    reply["mobile_device_history"]["management_commands"]["completed"].append(
        {"name": "DeviceConfigured", "date_time_completed_epoch": ms(minutes_ago(10))}
    )
    got = setup_history(lambda *a, **k: reply, "5001", enrolled)
    assert (got.count, got.configured, got.before_configured) == (6, minutes_ago(8), 5)


@pytest.mark.parametrize(("before", "released"), [(0, False), (9, False), (10, True), (36, True)])
def test_a_finished_setup_needs_ten_commands_completed_before_its_device_configured(
    before, released
):
    # Observed setups had 20 or more commands completed between the enrollment time and
    # the DeviceConfigured. Commands after it don't make up the number.
    enrolled = minutes_ago(12)
    t = FakeJamf([held("5001", enrolled)])
    t.history_replies["5001"] = setup_reply(enrolled, before=before, after=30, old=3)
    h = FakeHistory(
        last_run=iso(minutes_ago(5)),
        seen={"5001": SeenRecord(iso(enrolled), "", "", "", iso(minutes_ago(5)))},
    )
    s, lines = run_at(t, h, 0)
    assert (patched_ids(t), s.released) == ((["5001"], 1) if released else ([], 0))
    assert deferred_lines(lines, "setup_not_finished") == ([] if released else ["5001"])
    # What the read showed is stored either way.
    assert (h.seen["5001"].history_mark, h.seen["5001"].configured_at) == (
        str(before + 31),
        configured(iso(enrolled)),
    )


def test_an_ipad_erased_again_whose_old_device_configured_stayed_in_its_history_is_not_released():
    # The iPad finished setup eleven minutes ago, was erased again before the job read its
    # history, and Jamf still shows the old enrollment time. Its emptied history kept the old
    # DeviceConfigured and has the first commands of the setup now under way.
    enrolled = minutes_ago(12)
    t = FakeJamf([held("5001", enrolled)])
    t.history_replies["5001"] = setup_reply(enrolled, before=0, after=4)
    h = FakeHistory(
        last_run=iso(minutes_ago(5)),
        seen={"5001": SeenRecord(iso(enrolled), "", "", "", iso(minutes_ago(5)))},
    )
    for minutes in (0, 5, 10):
        s, lines = run_at(t, h, minutes)
        assert (t.patches(), s.setup_not_finished) == ([], 1)
        assert deferred_lines(lines, "setup_not_finished") == ["5001"]


# A management history Jamf will not return: counted, and never a silent wait

PER_DEVICE_500 = HttpError("GET failed: HTTP 500", status=500)


def status_lines(lines):
    return {x["device_id"]: x["status"] for x in lines if x["event"] == "overdue_status"}


@pytest.mark.parametrize(
    "broken",
    [
        {"error": HttpError("GET failed: HTTP 400", status=400)},
        {"error": HttpError("GET failed: HTTP 404", status=404)},
        {"error": HttpError("GET failed: HTTP 409", status=409)},
        {"error": HttpError("GET failed: HTTP 422", status=422)},
        {"error": PER_DEVICE_500},
        {"reply": None},  # the Classic API's 404
        {"reply": {"mobile_device_history": {"management_commands": []}}},
    ],
    ids=["400", "404", "409", "422", "500", "none", "shape"],
)
def test_each_history_read_jamf_fails_for_one_ipad_is_counted(broken):
    enrolled = minutes_ago(12)
    t = FakeJamf([held(d, enrolled) for d in ("5001", "5002", "5003")])
    if "error" in broken:
        t.history_errors["5001"] = t.history_errors["5003"] = broken["error"]
    else:
        t.history_replies["5001"] = t.history_replies["5003"] = broken["reply"]
    _, log = logs()
    s = run_release(t, live(), NOW, log, history=ready())
    assert (s.history_reads, s.history_read_failed) == (3, 2)
    assert s.counts()["HistoryReadFailed"] == 2
    assert (patched_ids(t), s.aborted, s.deferred) == (["5002"], False, 2)
    # Twelve minutes after enrolling nobody is overdue and nobody is told.
    assert (s.overdue, s.needs_person, s.needing) == (0, 0, [])


def test_a_run_with_no_failed_history_read_counts_none():
    t = FakeJamf([held(d, minutes_ago(12)) for d in ("5001", "5002")])
    s = run_release(t, live(), NOW, logs()[1], history=ready())
    assert (s.history_reads, s.history_read_failed, s.released) == (2, 0, 2)
    assert s.counts()["HistoryReadFailed"] == 0
    assert COUNT_NAMES[COUNT_NAMES.index("HistoryFailed") + 1] == "HistoryReadFailed"


def test_a_history_read_the_run_had_no_time_for_is_neither_made_nor_failed():
    enrolled = minutes_ago(12)
    t = FakeJamf([held(d, enrolled) for d in ("5001", "5002")])
    t.history_errors["5001"] = HttpError("GET stopped: run deadline", deadline_reached=True)
    s = run_release(t, live(), NOW, logs()[1], history=ready())
    assert (s.history_reads, s.history_read_failed, s.deferred) == (0, 0, 2)


def test_a_history_read_jamf_refuses_the_sign_in_for_is_counted_and_names_no_ipad():
    # Not this iPad's failure: the run stops and the errors alarm reports it. The iPad, long
    # overdue, keeps the status of one the run did not send.
    enrolled = minutes_ago(45)
    t = FakeJamf([held("5001", enrolled)])
    t.history_errors["5001"] = HttpError("GET failed: HTTP 403", status=403)
    lines, log = logs()
    s = run_release(t, live(), NOW, log, history=ready())
    assert (s.history_reads, s.history_read_failed, s.aborted) == (1, 1, True)
    assert (s.overdue, status_lines(lines), s.needs_person) == (1, {"5001": "not_sent"}, 0)


NO_REPLY = HttpError("GET timed out", no_reply=True)


@pytest.mark.parametrize(
    "error",
    [
        NO_REPLY,
        HttpError("GET failed: reply is not JSON", no_reply=True),
        HttpError("GET failed: URLError"),
        HttpError("GET failed: HTTP 429", status=429),
        HttpError("GET failed: HTTP 502", status=502),
        HttpError("GET failed: HTTP 503", status=503),
        HttpError("GET failed: HTTP 504", status=504),
    ],
    ids=["timeout", "not_json", "not_reached", "429", "502", "503", "504"],
)
def test_a_history_read_jamf_does_not_answer_is_that_ipads_failed_read(error):
    # Reviewer finding: one read with no reply ended the run's writes. It is a failed read
    # of that iPad: the run goes on, and the iPad, long overdue, needs a person.
    enrolled = minutes_ago(45)
    t = FakeJamf([held("5001", enrolled), held("5002", minutes_ago(12))])
    t.history_errors["5001"] = error
    h = ready()
    s, lines = run_at(t, h, 0)
    assert (s.history_reads, s.history_read_failed, s.aborted) == (2, 1, False)
    assert (s.abort_error, s.counts()["HistoryReadFailed"]) == (None, 1)
    assert (patched_ids(t), deferred_lines(lines, "state_unavailable")) == (["5002"], ["5001"])
    assert (s.overdue, status_lines(lines)) == (1, {"5001": "history_unreadable"})
    assert (s.needs_person, [n["status"] for n in s.needing]) == (1, ["history_unreadable"])
    # A read was made: its turn goes to the back of the next run's.
    assert h.seen["5001"].read_at == iso(NOW)


def test_a_run_reads_no_more_histories_after_three_in_a_row_get_no_reply():
    # A Jamf that has stopped answering costs TIMEOUT_SECONDS a read.
    ids = [str(5001 + n) for n in range(6)]
    t = FakeJamf([held(d, minutes_ago(45)) for d in ids])
    for d in ids:
        t.history_errors[d] = NO_REPLY
    h = ready()
    s, lines = run_at(t, h, 0)
    assert rel_const("MAX_UNANSWERED_READS") == 3
    assert (t.history_reads(), t.patches()) == (ids[:3], [])
    assert deferred_lines(lines, "state_unavailable") == ids[:3]
    assert deferred_lines(lines, "unanswered_read_limit") == ids[3:]
    # No abort: the three are failed reads, every read the run made, and the rest were not
    # read, so the next run reads them first.
    assert (s.aborted, s.history_reads, s.history_read_failed, s.deferred) == (False, 3, 3, 6)
    assert [h.seen[d].read_at for d in ids] == [iso(NOW)] * 3 + [""] * 3
    assert status_lines(lines) == {
        **dict.fromkeys(ids[:3], "history_unreadable"),
        **dict.fromkeys(ids[3:], "not_sent"),
    }
    t.calls.clear()
    run_at(t, h, 5)
    assert t.history_reads() == ids[3:]


@pytest.mark.parametrize("between", [None, PER_DEVICE_500], ids=["read", "500"])
def test_a_read_jamf_answers_starts_the_count_of_unanswered_reads_again(between):
    ids = [str(5001 + n) for n in range(6)]
    t = FakeJamf([held(d, minutes_ago(12)) for d in ids])
    for d in ("5001", "5002", "5004", "5005"):
        t.history_errors[d] = NO_REPLY
    if between is not None:
        t.history_errors["5003"] = between
    _, lines = run_at(t, ready(), 0)
    assert t.history_reads() == ids
    assert deferred_lines(lines, "unanswered_read_limit") == []
    assert patched_ids(t) == (["5003", "5006"] if between is None else ["5006"])


@pytest.mark.parametrize("status", [400, 404, 409, 422, 500])
def test_failed_reads_jamf_answered_for_one_ipad_never_stop_the_reads(status):
    ids = [str(5001 + n) for n in range(5)]
    t = FakeJamf([held(d, minutes_ago(12)) for d in ids])
    for d in ids:
        t.history_errors[d] = HttpError(f"GET failed: HTTP {status}", status=status)
    s, lines = run_at(t, ready(), 0)
    assert (t.history_reads(), s.aborted) == (ids, False)
    assert (s.history_reads, s.history_read_failed) == (5, 5)
    assert deferred_lines(lines, "unanswered_read_limit") == []


def jamf_wide(status):
    return HttpError(f"GET failed: HTTP {status}", status=status)


@pytest.mark.parametrize("status", [429, 502, 503, 504])
def test_a_run_reads_no_more_histories_after_three_in_a_row_jamf_was_too_busy_to_answer(status):
    # Jamf's answer says nothing of the iPad asked about, so the next read would get it too.
    ids = [str(5001 + n) for n in range(6)]
    t = FakeJamf([held(d, minutes_ago(45)) for d in ids])
    for d in ids:
        t.history_errors[d] = jamf_wide(status)
    h = ready()
    s, lines = run_at(t, h, 0)
    assert rel_const("JAMF_WIDE_READ_FAILURES") == frozenset({429, 502, 503, 504})
    assert (t.history_reads(), t.patches()) == (ids[:3], [])
    assert deferred_lines(lines, "state_unavailable") == ids[:3]
    assert deferred_lines(lines, "unanswered_read_limit") == ids[3:]
    # No abort. The three read are failed reads and need a person; the three not read wait
    # for the next run, which reads them first, and nobody is told of them on this one.
    assert (s.aborted, s.abort_error) == (False, None)
    assert (s.history_reads, s.history_read_failed, s.deferred) == (3, 3, 6)
    assert [h.seen[d].read_at for d in ids] == [iso(NOW)] * 3 + [""] * 3
    assert status_lines(lines) == {
        **dict.fromkeys(ids[:3], "history_unreadable"),
        **dict.fromkeys(ids[3:], "not_sent"),
    }
    assert s.needs_person == 3
    assert [(n["device_id"], n["status"]) for n in s.needing] == [
        (d, "history_unreadable") for d in ids[:3]
    ]
    t.calls.clear()
    run_at(t, h, 5)
    assert t.history_reads() == ids[3:]


def test_reads_with_no_reply_and_reads_jamf_was_too_busy_for_count_in_one_row():
    ids = [str(5001 + n) for n in range(5)]
    t = FakeJamf([held(d, minutes_ago(12)) for d in ids])
    for d, error in zip(ids, [NO_REPLY, jamf_wide(503), jamf_wide(429), None, None], strict=True):
        if error is not None:
            t.history_errors[d] = error
    _, lines = run_at(t, ready(), 0)
    assert (t.history_reads(), t.patches()) == (ids[:3], [])
    assert deferred_lines(lines, "unanswered_read_limit") == ids[3:]


@pytest.mark.parametrize("between", [None, PER_DEVICE_500], ids=["read", "500"])
def test_a_read_jamf_answers_for_the_ipad_starts_the_count_of_busy_answers_again(between):
    ids = [str(5001 + n) for n in range(6)]
    t = FakeJamf([held(d, minutes_ago(12)) for d in ids])
    for d in ("5001", "5002", "5004", "5005"):
        t.history_errors[d] = jamf_wide(503)
    if between is not None:
        t.history_errors["5003"] = between
    _, lines = run_at(t, ready(), 0)
    assert t.history_reads() == ids
    assert deferred_lines(lines, "unanswered_read_limit") == []
    assert patched_ids(t) == (["5003", "5006"] if between is None else ["5006"])


def test_unanswered_reads_of_tracked_sends_count_and_stop_like_the_others():
    enrolled = minutes_ago(20)
    due = [held(d, minutes_ago(12)) for d in ("5001", "5002")]
    sent = [held(d, enrolled, value=[RELEASED]) for d in ("5008", "5009")]
    t = FakeJamf(due, outside=sent)
    h = ready(tracked=tuple(Tracked(d, iso(enrolled), iso(SENT)) for d in ("5008", "5009")))
    h.settle(t)
    for d in ("5001", "5002", "5008", "5009"):
        t.history_errors[d] = NO_REPLY
    s, _ = run_at(t, h, 0)
    # The two due iPads at their turns, then the newest tracked send: three, and no more.
    assert t.history_reads() == ["5001", "5002", "5009"]
    assert (s.aborted, s.history_reads, s.history_read_failed) == (False, 3, 3)
    assert len(h.tracked) == 2


def test_an_overdue_ipad_whose_history_jamf_will_not_return_needs_a_person():
    # Reviewer scenario (test_h500): its read fails on every run. It stays due and overdue,
    # and at the overdue time a person is told why, once per enrollment.
    enrolled = minutes_ago(45)
    t = FakeJamf([held("5001", enrolled), held("5002", minutes_ago(12))])
    t.history_errors["5001"] = PER_DEVICE_500
    h = ready()
    s, lines = run_at(t, h, 0)
    assert (patched_ids(t), s.due, s.deferred, s.overdue) == (["5002"], 2, 1, 1)
    assert deferred_lines(lines, "state_unavailable") == ["5001"]
    assert status_lines(lines) == {"5001": "history_unreadable"}
    assert (s.needs_person, s.counts()["NeedsPerson"]) == (1, 1)
    assert s.needing == [
        {
            "device_id": "5001",
            "status": "history_unreadable",
            "enrolled": iso(enrolled),
            "minutes_since_enrolled": 45,
            "serial": "TESTSERIAL01",
            "asset_tag": "10000000000001",
            "sends": 0,
            "first_sent": None,
            "last_sent": None,
        }
    ]
    # No wait was begun for it: nothing says its setup is unfinished.
    assert (h.seen["5001"].waiting_since, s.setup_not_finished) == ("", 0)
    # The same on the next run, and released by the run whose read works.
    s, lines = run_at(t, h, 5)
    assert (s.overdue, status_lines(lines)) == (1, {"5001": "history_unreadable"})
    del t.history_errors["5001"]
    s, lines = run_at(t, h, 10)
    assert (patched_ids(t), status_lines(lines)) == (["5002", "5001"], {"5001": "released_now"})
    assert (s.history_read_failed, s.needs_person) == (0, 0)


def test_a_failed_history_read_never_takes_a_waiting_ipad_out_of_overdue():
    # Reviewer scenario (test_h500b): the iPad began a wait for its setup, and then Jamf
    # stopped returning its history. A wait that goes on hides an iPad the run passed by from
    # overdue; a read that failed does not.
    enrolled = minutes_ago(45)
    waited = iso(minutes_ago(30))
    row = accepted(iso(enrolled))._replace(
        configured_at="", ready_at="", waiting_since=waited, waiting_seen=iso(minutes_ago(5))
    )
    t = FakeJamf([held("5001", enrolled)])
    t.history_errors["5001"] = PER_DEVICE_500
    h = FakeHistory(last_run=iso(minutes_ago(5)), seen={"5001": row})
    s, lines = run_at(t, h, 0)
    assert (s.due, s.deferred, s.overdue) == (1, 1, 1)
    assert status_lines(lines) == {"5001": "history_unreadable"}
    assert [n["status"] for n in s.needing] == ["history_unreadable"]
    # Its wait goes on, so the read that next works does not begin another.
    assert (h.seen["5001"].waiting_since, h.seen["5001"].waiting_seen) == (waited, iso(NOW))
    # Passed by instead by a run with no send to give, 100 seconds in and so with no time
    # for a read that could send nothing (LEARN_SECONDS), it is last known waiting for its
    # setup.
    t = FakeJamf([held("5001", enrolled)])
    h = FakeHistory(last_run=iso(minutes_ago(5)), seen={"5001": row})
    lines, log = logs()
    s = run_release(t, live(max_releases=0), NOW, log, history=h, clock=lambda: 100.0, started=0.0)
    assert (s.deferred, s.overdue, status_lines(lines), s.needing) == (1, 0, {}, [])
    assert t.history_reads() == []


def test_an_ipad_sent_before_whose_history_read_now_fails_is_told_as_unreadable():
    enrolled = minutes_ago(45)
    t = FakeJamf([held("5001", enrolled)])
    t.history_errors["5001"] = PER_DEVICE_500
    sent = SendRecord(iso(enrolled), 2, iso(minutes_ago(30)), iso(minutes_ago(25)), "sent", 2)
    lines, log = logs()
    s = run_release(t, live(), NOW, log, history=ready(rows={"5001": sent}))
    assert (t.patches(), status_lines(lines)) == ([], {"5001": "history_unreadable"})
    assert [(n["status"], n["sends"]) for n in s.needing] == [("history_unreadable", 2)]


def test_with_writes_off_an_unreadable_history_is_reported_as_writes_off():
    enrolled = minutes_ago(45)
    t = FakeJamf([held("5001", enrolled)])
    t.history_errors["5001"] = PER_DEVICE_500
    lines, log = logs()
    s = run_release(t, live(writes=False), NOW, log, history=ready())
    assert (s.history_read_failed, s.would_release) == (1, 0)
    assert status_lines(lines) == {"5001": "writes_off"}


def test_a_failed_read_of_a_tracked_sends_history_is_counted():
    enrolled = minutes_ago(20)
    t = FakeJamf([], outside=[held("5002", enrolled, value=[RELEASED])])
    t.history_errors["5002"] = PER_DEVICE_500
    h = FakeHistory(
        last_run=iso(minutes_ago(5)),
        seen={"5002": accepted(iso(enrolled), iso(SENT))},
        tracked=(Tracked("5002", iso(enrolled), iso(SENT)),),
    )
    s, _ = run_at(t, h, 0)
    assert (s.history_reads, s.history_read_failed, s.aborted) == (1, 1, False)
    assert (s.overdue, s.needing) == (0, [])


def test_history_unreadable_is_a_status_that_needs_a_person_and_waits_on_the_job():
    from jamf_automations.shared_ipad_release import release as rel

    m = Member("5001", True, minutes_ago(45), ())
    sent = SendRecord(iso(minutes_ago(45)), 3, iso(SENT), iso(SENT), "sent", 3)
    for record in (None, sent):
        assert rel.overdue_status(m, record, False, True, NOW, unread=True) == "history_unreadable"
    # Never for an iPad that is not the job's to send.
    assert rel.overdue_status(m, None, True, True, NOW, unread=True) == "released_now"
    done = Member("5001", True, minutes_ago(45), (RELEASED,))
    assert (
        rel.overdue_status(done, None, False, True, NOW, unread=True) == "released_still_in_group"
    )
    other = Member("5001", False, minutes_ago(45), ())
    assert rel.overdue_status(other, None, False, True, NOW, unread=True) == "not_shared_ipad"
    assert "history_unreadable" in rel.NEEDS_PERSON
    assert rel._with_writes("history_unreadable", False, m) == "writes_off"
    assert rel._with_writes("history_unreadable", True, m) == "history_unreadable"


# Turns by least recent read: a set that is never ready can't take every run's reads


def read_before(enrolled, read_at, **over):
    """The row of an accepted iPad whose history the run at read_at last read ("" for never)."""
    return accepted(iso(enrolled))._replace(read_at=read_at, **over)


def test_each_read_at_an_ipads_turn_stores_the_run_that_made_it():
    ids = ("5001", "5002", "5003", "5004")
    ages = {"5001": 14, "5002": 13, "5003": 12, "5004": 12}
    t = FakeJamf([held(d, minutes_ago(ages[d])) for d in ids])
    t.configured["5001"] = None  # setup not finished
    t.history_errors["5002"] = PER_DEVICE_500
    earlier = iso(minutes_ago(10))
    h = FakeHistory(
        last_run=iso(minutes_ago(5)),
        seen={d: read_before(minutes_ago(ages[d]), earlier if d == "5004" else "") for d in ids},
    )
    lines, log = logs()
    # One send a run: 5004, read more recently than the others, has no turn.
    run_release(t, live(max_releases=1), NOW, log, history=h)
    assert (patched_ids(t), deferred_lines(lines, "per_run_limit")) == (["5003"], ["5004"])
    assert t.history_reads() == ["5001", "5002", "5003"]
    # Found unfinished, failed, or released: the read was made on this run.
    assert [h.seen[d].read_at for d in ids] == [iso(NOW), iso(NOW), iso(NOW), earlier]


def test_a_read_the_run_had_no_time_for_is_not_stored_as_made():
    enrolled = minutes_ago(12)
    t = FakeJamf([held("5001", enrolled)])
    t.history_errors["5001"] = HttpError("GET stopped: run deadline", deadline_reached=True)
    h = FakeHistory(last_run=iso(minutes_ago(5)), seen={"5001": read_before(enrolled, "")})
    run_at(t, h, 0)
    assert h.seen["5001"].read_at == ""


def test_the_ipads_read_least_recently_take_their_turns_first_then_the_oldest_enrollment(
    monkeypatch,
):
    # The order of the reads a run makes after its sends.
    no_read_time(monkeypatch)
    last, before = iso(minutes_ago(5)), iso(minutes_ago(10))
    rows = {
        "5001": (minutes_ago(60), last),  # oldest, read on the last run
        "5002": (minutes_ago(50), last),
        "5003": (minutes_ago(40), before),  # not read on the last run
        "5004": (minutes_ago(30), ""),  # never read
        "5005": (minutes_ago(20), ""),
        "5006": (minutes_ago(45), before),
    }
    t = FakeJamf([held(d, enrolled) for d, (enrolled, _read) in rows.items()])
    for d in rows:
        t.configured[d] = None  # none is ready: every turn is a read and no send
    h = FakeHistory(
        last_run=last, seen={d: read_before(e, read, ready_at="") for d, (e, read) in rows.items()}
    )
    run_at(t, h, 0)
    assert t.history_reads() == ["5004", "5005", "5006", "5003", "5001", "5002"]


def test_a_set_of_ipads_that_never_finish_setup_does_not_take_the_reads_of_every_run():
    # Reads are slow and a run has time for five. Six iPads stay in Setup Assistant; two
    # that enrolled after them are ready. The oldest two of the six take the time a run has
    # for iPads not known ready (READ_FIRST_SECONDS); the cart is sent next, and the rest
    # of the six take what is left of the run in turns, least recently read first.
    stuck = [str(5001 + n) for n in range(6)]
    cart = ["5101", "5102"]
    t = FakeJamf(
        [held(d, minutes_ago(30)) for d in stuck] + [held(d, minutes_ago(12)) for d in cart]
    )
    for d in stuck:
        t.configured[d] = None
    h = ready()
    h.settle(t)

    def run_with_five_reads(minutes):
        clock = [0.0]

        def slow(method, path, body=None, **kw):
            if HISTORY_PATH in path:
                clock[0] += 29
            return t(method, path, body, **kw)

        t.calls.clear()
        when = NOW + timedelta(minutes=minutes)
        lines, log = logs()
        run_release(slow, live(), when, log, clock=lambda: clock[0], history=h)
        return t.history_reads(), patched_ids(t), deferred_lines(lines, "out_of_time")

    assert run_with_five_reads(0) == ([*stuck[:2], *cart, "5003"], cart, stuck[3:])
    # The one read after the sends goes behind the three that were not.
    assert run_with_five_reads(5) == ([*stuck[:2], *stuck[3:]], [], ["5003"])
    # And then the ones the second run read.
    assert run_with_five_reads(10) == ([*stuck[:2], *stuck[2:5]], [], ["5006"])


def test_an_ipad_never_sent_keeps_its_turn_before_one_sent_before_whatever_was_read_last():
    old = minutes_ago(60)
    last = iso(minutes_ago(5))
    t = FakeJamf([held("5001", old), held("5002", minutes_ago(12))])
    sent = SendRecord(iso(old), 3, iso(minutes_ago(45)), iso(minutes_ago(15)), "sent", 3)
    h = FakeHistory(
        last_run=last,
        rows={"5001": sent},
        seen={
            "5001": read_before(old, iso(minutes_ago(15))),
            "5002": read_before(minutes_ago(12), last),
        },
    )
    run_at(t, h, 0)
    assert t.history_reads() == ["5002", "5001"]


def test_a_newly_accepted_enrollment_has_no_read_stored():
    # Read under its last enrollment; erased and enrolled again since.
    first, second = minutes_ago(90), minutes_ago(3)
    last = iso(minutes_ago(5))
    t = FakeJamf([held("5001", second)])
    h = FakeHistory(last_run=last, seen={"5001": read_before(first, last)})
    run_at(t, h, 0)
    assert (h.seen["5001"].enrolled, h.seen["5001"].read_at) == (iso(second), "")


# One log line per iPad that needs a person, for the needs-person alarm email


def needing_entry(dev_id="5512", status="refused", **over):
    return {
        "device_id": dev_id,
        "status": status,
        "enrolled": "2026-11-18T19:15:00Z",
        "minutes_since_enrolled": 45,
        "serial": "TESTSERIAL01",
        "asset_tag": "10000000000001",
        "sends": 3,
        "first_sent": "2026-11-18T19:30:00Z",
        "last_sent": "2026-11-18T19:50:00Z",
        **over,
    }


NEEDING_RUN = "2026-11-18T20:00:00Z"


def test_each_needing_ipad_is_logged_with_its_run_and_then_their_count():
    lines = []
    waiting = needing_entry(
        "5523", "held_without_enrollment", told_for="2026-11-12T19:15:00Z", sends=0
    )
    short = needing_entry(
        "5534", "apps_missing", apps_installed=3, apps_expected=5, apps_missing=["Sample App"]
    )
    log_needing([needing_entry(), waiting, short], NEEDING_RUN, lines.append)
    fields = (
        "device_id",
        "status",
        "enrolled",
        "minutes_since_enrolled",
        "serial",
        "asset_tag",
        "sends",
        "first_sent",
        "last_sent",
    )
    # Only these fields: no mark key, no app names.
    assert lines == [
        {"event": "needs_person", **{k: n[k] for k in fields}, "run": NEEDING_RUN}
        for n in (needing_entry(), waiting, short)
    ] + [{"event": "needs_person_listed", "count": 3, "run": NEEDING_RUN}]


def test_a_run_with_nobody_needing_a_person_logs_a_count_of_none():
    lines = []
    log_needing([], NEEDING_RUN, lines.append)
    assert lines == [{"event": "needs_person_listed", "count": 0, "run": NEEDING_RUN}]


def test_a_value_of_the_wrong_shape_is_logged_as_null_in_a_needs_person_line():
    lines = []
    odd = needing_entry(
        enrolled="MARKER-A",
        minutes_since_enrolled="MARKER-B",
        serial="marker c",
        asset_tag="MARKER-D",
        sends="MARKER-E",
        first_sent="MARKER-F",
        last_sent=7,
    )
    log_needing(
        [odd, needing_entry(minutes_since_enrolled=-1, sends=True)], NEEDING_RUN, lines.append
    )
    bare = {
        "event": "needs_person",
        "device_id": "5512",
        "status": "refused",
        "enrolled": None,
        "minutes_since_enrolled": None,
        "serial": None,
        "asset_tag": None,
        "sends": 0,
        "first_sent": None,
        "last_sent": None,
        "run": NEEDING_RUN,
    }
    assert lines[0] == bare
    assert lines[1] == {
        **bare,
        "enrolled": "2026-11-18T19:15:00Z",
        "serial": "TESTSERIAL01",
        "asset_tag": "10000000000001",
        "first_sent": "2026-11-18T19:30:00Z",
        "last_sent": "2026-11-18T19:50:00Z",
    }
    assert "MARKER" not in str(lines)


@pytest.mark.parametrize(
    "entry",
    [
        needing_entry("55 12 MARKER"),
        needing_entry(5512),
        needing_entry(status="MARKER"),
        needing_entry(status="not_sent"),
        needing_entry(status=["refused"]),
        needing_entry(status=None),
    ],
)
def test_an_entry_with_no_jamf_id_or_no_needs_a_person_status_is_not_logged_or_counted(entry):
    lines = []
    log_needing([entry, needing_entry("5523")], NEEDING_RUN, lines.append)
    assert [(x["event"], x.get("device_id"), x.get("count")) for x in lines] == [
        ("needs_person", "5523", None),
        ("needs_person_listed", None, 1),
    ]


# A read that never reached Jamf (a refused or failed connection: no status, and no reply
# was awaited) says nothing of the iPad it was for, like a read with no reply.
NOT_REACHED = HttpError("GET failed: URLError")


def test_a_run_reads_no_more_histories_after_three_in_a_row_never_reached_jamf():
    assert (NOT_REACHED.status, NOT_REACHED.no_reply) == (None, False)
    ids = [str(5001 + n) for n in range(6)]
    t = FakeJamf([held(d, minutes_ago(45)) for d in ids])
    for d in ids:
        t.history_errors[d] = NOT_REACHED
    h = ready()
    s, lines = run_at(t, h, 0)
    assert (t.history_reads(), t.patches()) == (ids[:3], [])
    assert deferred_lines(lines, "state_unavailable") == ids[:3]
    assert deferred_lines(lines, "unanswered_read_limit") == ids[3:]
    assert (s.aborted, s.history_reads, s.history_read_failed, s.deferred) == (False, 3, 3, 6)
    t.calls.clear()
    run_at(t, h, 5)
    assert t.history_reads() == ids[3:]


def test_a_read_that_never_reached_jamf_counts_in_one_row_with_no_reply_and_busy_answers():
    ids = [str(5001 + n) for n in range(5)]
    t = FakeJamf([held(d, minutes_ago(12)) for d in ids])
    for d, error in zip(ids, [NO_REPLY, NOT_REACHED, jamf_wide(503)], strict=False):
        t.history_errors[d] = error
    _, lines = run_at(t, ready(), 0)
    assert (t.history_reads(), t.patches()) == (ids[:3], [])
    assert deferred_lines(lines, "unanswered_read_limit") == ids[3:]


@pytest.mark.parametrize(
    ("error", "unanswered", "refused"),
    [
        (NO_REPLY, True, False),
        (HttpError("GET failed: reply is not JSON", no_reply=True), True, False),
        (NOT_REACHED, True, False),
        *[(jamf_wide(status), True, False) for status in (429, 502, 503, 504)],
        *[(jamf_wide(status), False, False) for status in (400, 404, 409, 422, 500)],
        *[(jamf_wide(status), False, True) for status in (401, 403)],
        (HttpError("token failed", token_failure=True), False, True),
        (HttpError("token failed: HTTP 503", status=503, token_failure=True), False, True),
        (HttpError("not sent: deadline reached", deadline_reached=True), False, False),
        (JamfError("GET mobiledevicehistory returned no command list"), False, False),
    ],
)
def test_one_rule_sorts_every_failed_jamf_read(error, unanswered, refused):
    # Every read path (the release's history reads and the app check's) goes by these two.
    assert rel_const("unanswered_read")(error) is unanswered
    assert rel_const("sign_in_refused")(error) is refused


# A stored row of one iPad's own in another shape than the job writes


def writes_about(h, dev):
    """Every store write the run made for dev: its send row and its seen row."""
    seen = [x for x in h.saved if x[0] == "save_seen" and x[1] == dev]
    return [x for x in h.recorded if x[0] == dev] + seen


ROW_KEYS = {"send": ("load", "5002"), "seen": ("load_state", "seen#5002")}


@pytest.mark.parametrize("kind", ["send", "seen"])
def test_a_row_of_another_shape_sets_aside_its_own_ipad_and_the_rest_are_released(kind):
    t = FakeJamf([aged("5001", 20), aged("5002", 20), aged("5003", 20)])
    h = ready(other_shape={kind: {"5002"}})
    lines, log = logs()
    s = run_release(t, live(), NOW, log, history=h)
    assert patched_ids(t) == ["5001", "5003"]
    assert h.recorded == [("5001", "released"), ("5003", "released")]
    assert (s.released, s.deferred, s.due, s.history_failed) == (2, 1, 2, 1)
    assert deferred_lines(lines, "state_unavailable") == ["5002"]
    assert [(x["event"], x.get("reason")) for x in lines if x.get("device_id") == "5002"] == [
        ("history_unavailable", None),
        ("release_deferred", "state_unavailable"),
    ]
    step, key = ROW_KEYS[kind]
    assert [x for x in lines if x["event"] == "history_unavailable"] == [
        {
            "event": "history_unavailable",
            "step": step,
            "error": "malformed_row:" + key,
            "device_id": "5002",
        }
    ]
    # Nothing of 5002's was read from Jamf or written, and the run stored its start: the
    # state of the others was read and written whole.
    assert (t.history_reads(), writes_about(h, "5002")) == (["5001", "5003"], [])
    assert h.saved[-1] == ("save_last_run", iso(NOW))
    assert [d for d, _e in s.confirmed] == ["5001", "5003"]


@pytest.mark.parametrize("kind", ["send", "seen"])
@pytest.mark.parametrize(
    "member",
    [
        held("5002", minutes_ago(90)),
        held("5002", minutes_ago(90), value=[RELEASED]),
        device("5002", enrolled=None),
        device("5002", shared=False),
        held("5002", minutes_ago(3)),
    ],
    ids=["overdue", "released", "no enrollment time", "not a shared ipad", "not yet due"],
)
def test_an_ipad_set_aside_for_its_row_is_in_no_count_but_deferred_and_needs_no_person(
    kind, member
):
    t = FakeJamf([member])
    h = ready(other_shape={kind: {"5002"}})
    lines, log = logs()
    s = run_release(t, live(), NOW, log, history=h)
    assert (t.patches(), t.history_reads(), writes_about(h, "5002")) == ([], [], [])
    assert (s.needing, s.confirmed, s.reconfirmed) == ([], [], [])
    counts = (s.deferred, s.due, s.overdue, s.needs_person, s.already_released)
    assert counts == (1, 0, 0, 0, 0)
    assert (s.not_shared_ipad, s.missing_enrolled_date, s.not_yet_due) == (0, 0, 0)
    assert [(x["event"], x.get("reason")) for x in lines if x.get("device_id") == "5002"] == [
        ("history_unavailable", None),
        ("release_deferred", "state_unavailable"),
    ]
    assert [x["event"] for x in lines if x["event"] in ("overdue", "overdue_status")] == []


def test_a_preview_sets_aside_an_ipad_whose_row_is_of_another_shape_too():
    t = FakeJamf([aged("5001", 20), aged("5002", 20)])
    h = ready(other_shape={"seen": {"5002"}})
    lines, log = logs()
    s = run_release(t, live(writes=False), NOW, log, history=h)
    assert (s.would_release, s.deferred, s.history_failed, t.patches()) == (1, 1, 1, [])
    assert [x["device_id"] for x in lines if x["event"] == "would_release"] == ["5001"]
    assert deferred_lines(lines, "state_unavailable") == ["5002"]


def test_a_tracked_send_to_an_ipad_whose_seen_row_is_of_another_shape_is_not_judged():
    # 5001 left the hold group Released, with an enrollment time newer than the one it was
    # sent for: read with its row, the release is reported as one made during setup.
    kept = (Tracked("5001", iso(minutes_ago(600)), iso(minutes_ago(5))),)

    def world(**kw):
        t = FakeJamf([aged("5002", 20)], outside=[held("5001", minutes_ago(3), value=[RELEASED])])
        h = ready(tracked=kept, **kw)
        lines, log = logs()
        return t, h, lines, run_release(t, live(), NOW, log, history=h)

    _t, h, _lines, s = world()
    assert [(n["device_id"], n["status"]) for n in s.needing] == [("5001", "released_during_setup")]
    assert len(writes_about(h, "5001")) == 1
    t, h, lines, s = world(other_shape={"seen": {"5001"}})
    assert (s.needing, s.released_early, s.history_failed) == ([], 0, 1)
    assert (writes_about(h, "5001"), h.tracked[0]) == ([], kept[0])
    assert [x for x in lines if x["event"] == "history_unavailable"] == [
        {
            "event": "history_unavailable",
            "step": "load_state",
            "error": "malformed_row:seen#5001",
            "device_id": "5001",
        }
    ]
    # No deferral line: 5001 is not in the hold group. The iPad that is, is released.
    assert [x for x in lines if x["event"] == "release_deferred"] == []
    assert patched_ids(t) == ["5002"]


def test_a_mark_of_another_shape_at_the_turn_order_read_is_counted_and_holds_no_release():
    ids = ["5001", "5002"]
    enrolled = iso(minutes_ago(70))
    t = FakeJamf([seventh_gen(d, minutes_ago(70)) for d in ids])
    told = {d: (enrolled, frozenset({"held_without_enrollment"})) for d in ids}
    h = ready(marks=told, other_shape={"mark": {"5001"}})
    s, lines = run_at(t, h, 0)
    # 5002's mark is read, so it goes last; 5001 takes its turn as one nobody was told of.
    assert (t.history_reads(), patched_ids(t), s.released, s.deferred) == (ids, ids, 2, 0)
    assert s.history_failed == 1
    assert [x for x in lines if x["event"] == "history_unavailable"] == [
        {
            "event": "history_unavailable",
            "step": "load_notified",
            "error": "malformed_row:notified#5001",
            "device_id": "5001",
        }
    ]
    assert h.marks == {d: by_family(*told[d]) for d in ids}


# The turns of the iPads never sent: oldest enrollment first


def test_ipads_never_sent_take_their_turns_oldest_enrollment_first_whatever_was_read_last():
    # Known ready or not, read on the last run or never: each is read and, when ready, sent
    # in the order they enrolled, to the second. The per-run limit leaves the youngest.
    last = iso(minutes_ago(5))
    rows = {
        "5004": (minutes_ago(60), last, True),
        "5001": (minutes_ago(50), "", False),  # never read
        "5003": (minutes_ago(40, 30), last, False),  # same minute as 5002, enrolled first
        "5002": (minutes_ago(40), "", True),
        "5005": (minutes_ago(30), "", True),
    }
    t = FakeJamf([held(d, enrolled) for d, (enrolled, _read, _known) in sorted(rows.items())])
    seen = {
        d: read_before(enrolled, read)._replace(ready_at=settled(iso(enrolled)) if known else "")
        for d, (enrolled, read, known) in rows.items()
    }
    h = FakeHistory(last_run=last, seen=seen)
    s, lines = run_at(t, h, 0, max_releases=4)
    assert patched_ids(t) == ["5004", "5001", "5003", "5002"]
    assert t.history_reads() == ["5004", "5001", "5003", "5002"]
    # The one the limit leaves is known ready: passed by, and not read for nothing.
    assert deferred_lines(lines, "per_run_limit") == ["5005"]
    assert (s.released, s.deferred, s.needing) == (4, 1, [])


def test_an_ipad_read_with_its_setup_just_over_ends_its_wait_and_is_told_to_no_one():
    # It waited 45 minutes for its setup, which ended two minutes ago: it waits three more
    # for SETTLE_AFTER_SETUP, and for no enrollment. No person is told of it.
    enrolled = minutes_ago(70)
    row = accepted(iso(enrolled))._replace(
        configured_at="",
        ready_at="",
        waiting_since=iso(minutes_ago(45)),
        waiting_seen=iso(minutes_ago(5)),
    )
    t = FakeJamf([held("5001", enrolled)])
    t.configured["5001"] = minutes_ago(2)
    h = FakeHistory(last_run=iso(minutes_ago(5)), seen={"5001": row})
    s, lines = run_at(t, h, 0)
    assert (setup_lines(lines), t.patches(), s.needing) == (["5001"], [], [])
    assert (s.setup_not_finished, s.due, s.overdue, s.needs_person) == (1, 0, 0, 0)
    assert h.seen["5001"] == row._replace(
        waiting_since="",
        waiting_seen="",
        held_seen=iso(NOW),
        configured_at=iso(minutes_ago(2)),
        read_at=iso(NOW),
        ready_at=iso(NOW + timedelta(minutes=3)),
    )
    # The next run releases it.
    s, _ = run_at(t, h, 5)
    assert (patched_ids(t), s.released, s.needing) == (["5001"], 1, [])


def test_an_ipad_passed_by_whose_row_shows_its_setup_finished_is_told_to_no_one():
    # A stored row that holds both a wait 45 minutes old and a read of a finished setup.
    # The run's one send goes to an older iPad: this one waits for a send, whatever wait
    # its row holds. No person is told it waits for an enrollment; it is overdue, not sent.
    enrolled = minutes_ago(70)
    row = accepted(iso(enrolled))._replace(
        waiting_since=iso(minutes_ago(45)), waiting_seen=iso(minutes_ago(5))
    )
    assert row.ready_at != ""
    t = FakeJamf([held("5001", minutes_ago(80)), held("5002", enrolled)])
    h = ready(seen={"5002": row})
    s, lines = run_at(t, h, 0, max_releases=1)
    assert (patched_ids(t), deferred_lines(lines, "per_run_limit")) == (["5001"], ["5002"])
    assert t.history_reads() == ["5001"]
    assert (s.needing, s.needs_person) == ([], 0)
    assert status_lines(lines)["5002"] == "not_sent"
    assert (h.seen["5002"].waiting_since, h.seen["5002"].waiting_seen) == ("", "")


def test_the_time_for_reads_before_the_sends_is_what_ten_slow_sends_leave():
    # Ten devices whose write and read-back each wait the whole WRITE_TIMEOUT_SECONDS can
    # still all start: the tenth with DEVICE_RESERVE_SECONDS left.
    slow_sends = (rel_const("MAX_UNANSWERED_SENDS") - 1) * 2 * rel_const("WRITE_TIMEOUT_SECONDS")
    left = rel_const("JAMF_DEADLINE_SECONDS") - rel_const("DEVICE_RESERVE_SECONDS") - slow_sends
    assert (rel_const("READ_FIRST_SECONDS"), left) == (30, 30)
    # A read made with the sends used up leaves its own wait and the tracked check's.
    assert rel_const("LEARN_SECONDS") == 2 * rel_const("TIMEOUT_SECONDS") == 60


def slow_reads(t, seconds):
    """A transport over t on which every management history read takes this long, and the
    clock that shows it."""
    clock = [0.0]

    def transport(method, path, body=None, **kw):
        if HISTORY_PATH in path:
            clock[0] += seconds
        return t(method, path, body, **kw)

    return transport, lambda: clock[0]


def test_reads_that_end_in_a_send_take_none_of_the_time_for_ipads_not_known_ready():
    # Reads take 29 seconds. Two known ready iPads are read and sent; the third in line,
    # not known ready, is still read in its place, before the younger one known ready: it
    # is ready, and the run's last send is its own.
    last = iso(minutes_ago(5))
    ages = {"5001": 60, "5002": 50, "5003": 40, "5004": 30}
    t = FakeJamf([held(d, minutes_ago(age)) for d, age in ages.items()])
    seen = {d: read_before(minutes_ago(age), last) for d, age in ages.items()}
    seen["5003"] = seen["5003"]._replace(ready_at="")
    h = FakeHistory(last_run=last, seen=seen)
    transport, clock = slow_reads(t, 29)
    lines, log = logs()
    s = run_release(transport, live(max_releases=3), NOW, log, clock=clock, history=h)
    assert (patched_ids(t), deferred_lines(lines, "per_run_limit")) == (
        ["5001", "5002", "5003"],
        ["5004"],
    )
    assert (t.history_reads(), s.released) == (["5001", "5002", "5003"], 3)


def test_an_ipad_whose_last_read_failed_is_read_after_the_sends_of_the_others():
    # 5001, enrolled first, could not be read on the last run. It is read after the two
    # that enrolled later: a history Jamf can't return never comes before a send.
    last = iso(minutes_ago(5))
    ages = {"5001": 60, "5002": 50, "5003": 40}
    t = FakeJamf([held(d, minutes_ago(age)) for d, age in ages.items()])
    seen = {d: read_before(minutes_ago(age), last) for d, age in ages.items()}
    seen["5001"] = seen["5001"]._replace(unread_at=last)
    h = FakeHistory(last_run=last, seen=seen)
    s, _ = run_at(t, h, 0)
    assert t.history_reads() == ["5002", "5003", "5001"]
    # Its read works on this run: it is sent, and its row no longer shows a failed read.
    assert (patched_ids(t), s.released) == (["5002", "5003", "5001"], 3)
    assert h.seen["5001"].unread_at == ""


def test_with_the_sends_used_up_an_ipad_not_known_ready_is_still_read_and_no_other():
    # One send a run. 5001 takes it. 5002, never read, is read all the same: it is ready,
    # so it is passed by with that stored and no wait begun. 5003, known ready, is not read.
    ages = {"5001": 60, "5002": 50, "5003": 40}
    t = FakeJamf([held(d, minutes_ago(age)) for d, age in ages.items()])
    h = ready()
    h.settle(t)
    was = h.seen["5002"]._replace(ready_at="")
    h.seen["5002"] = was
    s, lines = run_at(t, h, 0, max_releases=1)
    assert (patched_ids(t), t.history_reads()) == (["5001"], ["5001", "5002"])
    assert deferred_lines(lines, "per_run_limit") == ["5002", "5003"]
    assert h.seen["5002"] == was._replace(
        held_seen=iso(NOW), read_at=iso(NOW), ready_at=settled(iso(minutes_ago(50)))
    )
    assert (s.setup_not_finished, s.needing) == (0, [])
    # The next run sends it first of the two: it enrolled before 5003.
    s, _ = run_at(t, h, 5, max_releases=1)
    assert patched_ids(t) == ["5001", "5002"]


def test_a_run_with_no_send_to_give_still_reads_an_ipad_not_known_ready():
    # max_releases 0: the run stops at its limit on refusals before any send. An iPad that
    # waited 45 minutes for its setup is read all the same. The setup is over, so its wait
    # ends, no person is told it waits for an enrollment, and it is overdue as not sent.
    enrolled = minutes_ago(70)
    row = accepted(iso(enrolled))._replace(
        configured_at="",
        ready_at="",
        waiting_since=iso(minutes_ago(45)),
        waiting_seen=iso(minutes_ago(5)),
    )
    t = FakeJamf([held("5001", enrolled)])
    h = FakeHistory(last_run=iso(minutes_ago(5)), seen={"5001": row})
    s, lines = run_at(t, h, 0, max_releases=0)
    assert (t.history_reads(), t.patches()) == (["5001"], [])
    assert deferred_lines(lines, "refusal_limit") == ["5001"]
    assert (s.needing, status_lines(lines)) == ([], {"5001": "not_sent"})
    assert (h.seen["5001"].waiting_since, h.seen["5001"].ready_at) == (
        "",
        settled(iso(enrolled)),
    )


def test_an_ipad_known_ready_that_jamf_reports_in_setup_again_waits_for_its_setup():
    # Its last read showed its setup finished. Now Jamf reports it awaiting configuration:
    # it is known ready no more, is not read, and waits for its setup from this run.
    enrolled = minutes_ago(20)
    row = accepted(iso(enrolled))
    assert row.ready_at == settled(iso(enrolled))
    t = FakeJamf([held("5001", enrolled, awaiting=True)])
    h = FakeHistory(last_run=iso(minutes_ago(5)), seen={"5001": row})
    s, lines = run_at(t, h, 0)
    assert (setup_lines(lines), t.history_reads(), t.patches()) == (["5001"], [], [])
    assert h.seen["5001"] == row._replace(
        ready_at="", waiting_since=iso(NOW), waiting_seen=iso(NOW), held_seen=iso(NOW)
    )
    assert (s.setup_not_finished, s.due, s.needing) == (1, 0, [])


def test_a_run_with_writes_off_takes_the_turns_in_the_same_order():
    # Oldest enrollment first, whatever the ids: the two it would send are read, and the
    # one the per-run limit leaves is known ready and is not.
    ages = {"5003": 60, "5001": 50, "5002": 40}
    t = FakeJamf([held(d, minutes_ago(age)) for d, age in sorted(ages.items())])
    h = ready()
    lines, log = logs()
    s = run_release(t, live(writes=False, max_releases=2), NOW, log, history=h)
    assert [x["device_id"] for x in lines if x["event"] == "would_release"] == ["5003", "5001"]
    assert deferred_lines(lines, "per_run_limit") == ["5002"]
    assert (t.history_reads(), t.patches()) == (["5003", "5001"], [])
    assert (s.would_release, s.deferred) == (2, 1)


def test_what_the_reads_of_one_enrollment_showed_is_not_kept_for_the_next():
    # Read ready, then unreadable, before an outage; erased and enrolled again 8 minutes
    # ago. The new enrollment is accepted with nothing known of its setup or its reads.
    first, second = minutes_ago(90), minutes_ago(8)
    last = iso(minutes_ago(60))
    row = accepted(iso(first), last)._replace(read_at=last, unread_at=last)
    assert row.ready_at != ""
    t = FakeJamf([held("5001", second)])
    h = FakeHistory(last_run=last, seen={"5001": row})
    s, _ = run_at(t, h, 0)
    assert (s.not_yet_due, t.history_reads()) == (1, [])
    rec = h.seen["5001"]
    assert (rec.enrolled, rec.read_at, rec.ready_at, rec.unread_at) == (iso(second), "", "", "")


def test_an_acceptance_that_lapsed_keeps_nothing_its_reads_showed():
    # Accepted, read ready and then unreadable; the last good run did not see it held, and
    # its enrollment is older than that run: the acceptance is gone, and so is what the
    # reads of it showed.
    enrolled = minutes_ago(60)
    row = accepted(iso(enrolled), iso(minutes_ago(10)))._replace(unread_at=iso(minutes_ago(10)))
    assert row.ready_at != ""
    t = FakeJamf([held("5001", enrolled)])
    h = FakeHistory(last_run=iso(minutes_ago(5)), seen={"5001": row})
    _, lines = run_at(t, h, 0)
    assert (waiting_lines(lines), t.history_reads(), t.patches()) == (["5001"], [], [])
    rec = h.seen["5001"]
    assert (rec.enrolled, rec.configured_at, rec.ready_at, rec.unread_at) == ("", "", "", "")
