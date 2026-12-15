# ABOUTME: Tests for the release job's app check: every iPad the job released is followed until
# ABOUTME: Jamf shows all its apps installed, or it gets one apps_missing email naming it.
import json
from datetime import UTC, datetime, timedelta
from urllib.parse import parse_qs, urlsplit

import pytest

from jamf_automations.jamf import HttpError
from jamf_automations.shared_ipad_release import app_check
from jamf_automations.shared_ipad_release.app_check import (
    APP_CHECK_FOR,
    APP_COUNT_NAMES,
    APPS_KEY,
    FAILED_FOR,
    FIRST_READ_AFTER,
    KEEP_FOR,
    LIST_SETTLE,
    UNCONFIRMED_KEEP_FOR,
    UNCONFIRMED_READ_EVERY,
    AppCounts,
    AppTrack,
    DynamoAppStore,
    check_apps,
)
from jamf_automations.shared_ipad_release.history import DynamoHistory, HistoryError
from jamf_automations.shared_ipad_release.release import PAGE_SIZE, JamfError, Summary

NOW = datetime(2026, 12, 8, 23, 0, 0, tzinfo=UTC)
ENROLLED = "2026-12-08T22:30:00Z"
ENROLLED_DT = datetime(2026, 12, 8, 22, 30, tzinfo=UTC)
ENROLLED_MS = int(ENROLLED_DT.timestamp() * 1000)
EA = "Shared iPad App Release"
APPS = [f"Example App {n} (Push)" for n in range(1, 15)]


def iso(when):
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


def ago(minutes):
    return NOW - timedelta(minutes=minutes)


def ms(when):
    return int(when.timestamp() * 1000)


class FakeJamf:
    """Answers the tracked-iPad detail read and the per-iPad management history."""

    def __init__(self):
        self.devices = {}  # id -> detail record
        self.history = {}  # id -> management_commands dict
        self.calls = []
        self.fail_detail = None
        self.fail_history = {}

    def ipad(
        self,
        dev,
        *,
        enrolled="2026-12-08T22:30:00.123Z",
        installed=0,
        value=("Released",),
        apps=None,
    ):
        listed = apps if apps is not None else APPS[:installed]
        self.devices[dev] = {
            "mobileDeviceId": dev,
            "general": {"lastEnrolledDate": enrolled, "assetTag": "10000000000001"},
            "hardware": {"serialNumber": "TESTSERIAL01"},
            "extensionAttributes": [{"id": "7", "name": EA, "value": list(value)}],
            "applications": [
                {"name": a, "managementStatus": "Managed", "version": "1.0"} for a in listed
            ],
        }

    def commands(self, dev, *, completed=(), pending=(), failed=(), at=None, lists=(), updates=()):
        """lists and updates are the times of the iPad's Installed App List and Update Inventory
        commands, the two Jamf runs to refresh the app list it shows."""
        at = at if at is not None else ago(25)
        self.history[dev] = {
            "completed": [
                {"name": f"Install App - {a}", "date_time_completed_epoch": ms(at)}
                for a in completed
            ]
            + [
                {"name": "Installed App List", "date_time_completed_epoch": ms(when)}
                for when in lists
            ]
            + [
                {"name": "Update Inventory", "date_time_completed_epoch": ms(when)}
                for when in updates
            ],
            "pending": [
                {"name": f"Install App - {a}", "date_time_issued_epoch": ms(at)} for a in pending
            ],
            "failed": [
                {"name": f"Install App - {a}", "date_time_failed_epoch": ms(when)}
                for a, when in failed
            ],
        }

    def __call__(self, method, path, body=None, *, timeout=None, not_found_ok=True):
        self.calls.append((method, path))
        url = urlsplit(path)
        assert method == "GET", path
        if url.path == "/api/v2/mobile-devices/detail":
            if self.fail_detail:
                raise self.fail_detail
            q = parse_qs(url.query)
            assert sorted(q["section"]) == [
                "APPLICATIONS",
                "EXTENSION_ATTRIBUTES",
                "GENERAL",
                "HARDWARE",
            ]
            flt = q["filter"][0]
            ids = flt.removeprefix("mobileDeviceId=in=(").removesuffix(")").split(",")
            hits = [self.devices[i] for i in ids if i in self.devices]
            return {"totalCount": len(hits), "results": hits}
        prefix = "/JSSResource/mobiledevicehistory/id/"
        if url.path.startswith(prefix) and url.path.endswith("/subset/ManagementCommands"):
            dev = url.path[len(prefix) :].split("/", 1)[0]
            if dev in self.fail_history:
                raise self.fail_history[dev]
            if dev not in self.history:
                return None
            return {"mobile_device_history": {"management_commands": self.history[dev]}}
        raise AssertionError(f"unexpected {method} {path}")

    def history_reads(self):
        return [p for m, p in self.calls if p.startswith("/JSSResource/")]


class MemoryStore:
    def __init__(self, items=(), *, fail_load=False, fail_save=False):
        self.items = tuple(items)
        self.fail_load = fail_load
        self.fail_save = fail_save
        self.saves = []
        self.loads = 0

    def load_apps(self):
        self.loads += 1
        if self.fail_load:
            raise HistoryError("ProvisionedThroughputExceededException")
        return self.items

    def save_apps(self, items):
        if self.fail_save:
            raise HistoryError("AccessDeniedException")
        self.items = tuple(items)
        self.saves.append(self.items)


def summary(*confirmed):
    s = Summary(writes=True)
    s.confirmed.extend(confirmed)
    return s


def run(jamf, store, s=None, *, at=NOW, writes=True, fits=lambda _s: True):
    lines = []
    s = s if s is not None else summary()
    counts = check_apps(jamf, s, store, at, lines.append, ea_name=EA, fits=fits, writes=writes)
    return counts, s, lines


# The run time for a check that has a settled list to read: the installs (ago(25)) finished at
# 22:35, a list came an hour and a minute later, and the run is after it.
LATE = NOW + timedelta(minutes=80)
SETTLED = ago(25) + timedelta(minutes=61)
DAY_LATER = NOW + timedelta(days=1)


def track(dev="5512", since=None, last_read="", state=""):
    return AppTrack(dev, ENROLLED, iso(since or ago(5)), last_read, state)


# The release hook


def test_a_confirmed_release_starts_tracking_with_the_run_time():
    jamf, store = FakeJamf(), MemoryStore()
    jamf.ipad("5512")
    jamf.commands("5512", pending=APPS)
    counts, s, lines = run(jamf, store, summary(("5512", ENROLLED)))
    # Tracked from this run, and not read on it: Jamf has only just sent its apps.
    assert store.items == (AppTrack("5512", ENROLLED, iso(NOW), "", ""),)
    assert s.needing == []
    assert counts.counts() == {"AppsMissing": 0, "AppCheckFailed": 0, "AppCheckSkipped": 0}
    assert (jamf.history_reads(), lines) == ([], [])


def test_the_first_read_waits_as_long_as_a_failed_command_takes_to_count():
    assert FIRST_READ_AFTER == FAILED_FOR == timedelta(minutes=10)


@pytest.mark.parametrize(("seconds", "read"), [(0, False), (300, False), (599, False), (600, True)])
def test_an_ipad_is_first_read_once_its_release_is_first_read_after_old(seconds, read):
    jamf = FakeJamf()
    store = MemoryStore([track(since=NOW - timedelta(seconds=seconds))])
    jamf.ipad("5512", installed=14)
    jamf.commands("5512", completed=APPS)
    counts, _s, lines = run(jamf, store)
    assert len(jamf.history_reads()) == (1 if read else 0)
    assert [x["event"] for x in lines] == (["app_check_complete"] if read else [])
    assert len(store.items) == (0 if read else 1)
    assert counts.counts() == {"AppsMissing": 0, "AppCheckFailed": 0, "AppCheckSkipped": 0}


def test_count_names_are_the_app_checks_metrics():
    assert APP_COUNT_NAMES == ("AppsMissing", "AppCheckFailed", "AppCheckSkipped")
    assert AppCounts(1, 2, 3).counts() == {
        "AppsMissing": 1,
        "AppCheckFailed": 2,
        "AppCheckSkipped": 3,
    }


# Outcomes


def test_a_clean_release_completes_and_stops_tracking():
    jamf, store = FakeJamf(), MemoryStore([track(since=ago(10))])
    jamf.ipad("5512", installed=14)
    jamf.commands("5512", completed=APPS)
    counts, s, lines = run(jamf, store)
    assert store.items == ()
    assert s.needing == [] and s.needs_person == 0
    assert counts.counts() == {"AppsMissing": 0, "AppCheckFailed": 0, "AppCheckSkipped": 0}
    done = [x for x in lines if x["event"] == "app_check_complete"]
    assert done == [{"event": "app_check_complete", "device_id": "5512", "apps": 14}]


def test_nine_of_fourteen_failed_emails_once_naming_the_missing_apps():
    # 14 Install App at release, 9 failed within 6 s, 4 pending, 1 completed.
    jamf = FakeJamf()
    store = MemoryStore([track(since=ago(12))])
    jamf.ipad("5512", installed=1)
    failed_at = ago(11)
    jamf.commands(
        "5512",
        completed=APPS[:1],
        pending=APPS[1:5],
        failed=[(a, failed_at) for a in APPS[5:]],
        at=ago(11),
    )
    counts, s, _lines = run(jamf, store)
    assert counts.counts() == {"AppsMissing": 1, "AppCheckFailed": 0, "AppCheckSkipped": 0}
    assert s.needs_person == 1
    (entry,) = s.needing
    assert entry == {
        "device_id": "5512",
        "status": "apps_missing",
        "enrolled": ENROLLED,
        "minutes_since_enrolled": 30,
        "serial": "TESTSERIAL01",
        "asset_tag": "10000000000001",
        "sends": 0,
        "first_sent": None,
        "last_sent": None,
        "apps_installed": 1,
        "apps_expected": 14,
        "apps_missing": sorted(APPS[1:]),
    }
    assert store.items[0].state == "missing"
    # The next run finds it the same: the entry repeats (notify sends once per enrollment).
    counts2, s2, _ = run(jamf, store, at=NOW + timedelta(minutes=5))
    assert counts2.counts()["AppsMissing"] == 1 and s2.needing[0]["status"] == "apps_missing"


def test_a_failure_younger_than_failed_for_waits():
    jamf, store = FakeJamf(), MemoryStore([track(since=ago(10))])
    jamf.ipad("5512", installed=13)
    jamf.commands(
        "5512", completed=APPS[:13], failed=[(APPS[13], NOW - FAILED_FOR + timedelta(seconds=1))]
    )
    counts, s, _ = run(jamf, store)
    assert s.needing == [] and counts.counts()["AppsMissing"] == 0
    assert len(store.items) == 1


def test_a_failure_exactly_failed_for_old_needs_a_person():
    jamf, store = FakeJamf(), MemoryStore([track(since=ago(15))])
    jamf.ipad("5512", installed=13)
    jamf.commands("5512", completed=APPS[:13], failed=[(APPS[13], NOW - FAILED_FOR)])
    _counts, s, _ = run(jamf, store)
    assert [n["apps_missing"] for n in s.needing] == [[APPS[13]]]


def test_a_slow_install_completes_at_fifty_minutes_with_no_email():
    jamf, store = FakeJamf(), MemoryStore([track(since=ago(50))])
    jamf.ipad("5512", installed=14)
    jamf.commands("5512", completed=APPS, at=ago(1))
    counts, s, _ = run(jamf, store)
    assert s.needing == [] and store.items == ()
    assert counts.counts()["AppsMissing"] == 0


def test_still_installing_before_the_deadline_waits():
    jamf, store = FakeJamf(), MemoryStore([track(since=ago(50))])
    jamf.ipad("5512", installed=10)
    jamf.commands("5512", completed=APPS[:10], pending=APPS[10:])
    _counts, s, _ = run(jamf, store)
    assert s.needing == [] and store.items[0].state == ""


def test_one_pending_app_at_the_deadline_emails():
    jamf = FakeJamf()
    store = MemoryStore([track(since=NOW - APP_CHECK_FOR)])
    jamf.ipad("5512", installed=13)
    jamf.commands("5512", completed=APPS[:13], pending=APPS[13:])
    counts, s, _ = run(jamf, store)
    assert counts.counts()["AppsMissing"] == 1
    assert [(n["apps_installed"], n["apps_expected"], n["apps_missing"]) for n in s.needing] == [
        (13, 14, [APPS[13]])
    ]


def test_commands_all_done_but_inventory_short_at_the_deadline_emails_counts_only():
    # The stuck placeholders, as measured: Jamf's command finished, the app never installed.
    jamf = FakeJamf()
    store = MemoryStore([track(since=NOW - APP_CHECK_FOR)])
    jamf.ipad("5512", installed=12)
    jamf.commands("5512", completed=APPS, lists=[SETTLED])
    _counts, s, _ = run(jamf, store, at=LATE)
    assert [(n["apps_installed"], n["apps_expected"], n["apps_missing"]) for n in s.needing] == [
        (12, 14, None)
    ]


def test_inventory_short_before_the_deadline_waits_for_inventory():
    jamf, store = FakeJamf(), MemoryStore([track(since=ago(20))])
    jamf.ipad("5512", installed=12)
    jamf.commands("5512", completed=APPS)
    _counts, s, _ = run(jamf, store)
    assert s.needing == [] and len(store.items) == 1


# A list taken before the installs finished decides nothing (Jamf takes one list about 2.5 minutes
# after the installs; the next full update is about a day later)


def test_the_settle_time_and_unconfirmed_limits():
    assert LIST_SETTLE == APP_CHECK_FOR == timedelta(minutes=60)
    assert timedelta(minutes=60) == UNCONFIRMED_READ_EVERY
    assert timedelta(hours=26) == UNCONFIRMED_KEEP_FOR


def test_a_list_taken_minutes_after_the_installs_that_is_still_short_is_unconfirmed_not_missing():
    # Installs finished 25 minutes ago, the list came 3 minutes later and showed 7 of 14 (apps
    # still downloading), and Jamf has taken none since.
    jamf = FakeJamf()
    store = MemoryStore([track(since=NOW - APP_CHECK_FOR)])
    jamf.ipad("5512", installed=7)
    jamf.commands("5512", completed=APPS, lists=[ago(22)])
    counts, s, lines = run(jamf, store)
    assert s.needing == [] and counts.counts()["AppsMissing"] == 0
    assert lines == [
        {
            "event": "app_check_unconfirmed",
            "device_id": "5512",
            "list_age_minutes": 22,
            "apps_installed": 7,
            "apps_expected": 14,
        }
    ]
    assert [t.state for t in store.items] == ["unconfirmed"]


def test_no_list_command_at_all_is_unconfirmed():
    jamf = FakeJamf()
    store = MemoryStore([track(since=NOW - APP_CHECK_FOR)])
    jamf.ipad("5512", installed=7)
    jamf.commands("5512", completed=APPS)
    _counts, s, lines = run(jamf, store)
    assert s.needing == []
    assert lines[0]["event"] == "app_check_unconfirmed" and lines[0]["list_age_minutes"] is None


@pytest.mark.parametrize("minutes_after_installs", [59, 60, 61])
def test_a_list_counts_once_the_apps_had_the_check_s_hour_before_it_was_taken(
    minutes_after_installs,
):
    jamf = FakeJamf()
    store = MemoryStore([track(since=NOW - APP_CHECK_FOR)])
    jamf.ipad("5512", installed=7)
    jamf.commands(
        "5512", completed=APPS, lists=[ago(25) + timedelta(minutes=minutes_after_installs)]
    )
    _counts, s, lines = run(jamf, store, at=LATE)
    settled = minutes_after_installs >= 60
    assert [x["event"] for x in lines] == [
        "app_check_missing" if settled else "app_check_unconfirmed"
    ]
    assert len(s.needing) == (1 if settled else 0)


def test_an_update_inventory_after_the_installs_settled_is_a_list_too():
    jamf = FakeJamf()
    store = MemoryStore([track(since=NOW - APP_CHECK_FOR)])
    jamf.ipad("5512", installed=7)
    jamf.commands("5512", completed=APPS, lists=[ago(22)], updates=[SETTLED])
    _counts, s, lines = run(jamf, store, at=LATE)
    assert [x["event"] for x in lines] == ["app_check_missing"] and len(s.needing) == 1


def test_a_list_from_before_the_enrollment_is_not_a_list_for_this_release():
    jamf = FakeJamf()
    store = MemoryStore([track(since=NOW - APP_CHECK_FOR)])
    jamf.ipad("5512", installed=7)
    jamf.commands("5512", completed=APPS, updates=[ENROLLED_DT - timedelta(days=1)])
    _counts, s, lines = run(jamf, store)
    assert lines[0]["event"] == "app_check_unconfirmed" and s.needing == []
    assert lines[0]["list_age_minutes"] is None  # no list for this enrollment yet


def test_a_failed_command_still_emails_at_failed_for_with_no_list():
    jamf = FakeJamf()
    store = MemoryStore([track(since=ago(20))])
    jamf.ipad("5512", installed=13)
    jamf.commands("5512", completed=APPS[:13], failed=[(APPS[13], ago(11))])
    _c, s, _ = run(jamf, store)
    assert [n["apps_missing"] for n in s.needing] == [[APPS[13]]]


def test_a_pending_command_at_the_deadline_still_emails_with_no_list():
    jamf = FakeJamf()
    store = MemoryStore([track(since=NOW - APP_CHECK_FOR)])
    jamf.ipad("5512", installed=13)
    jamf.commands("5512", completed=APPS[:13], pending=[APPS[13]])
    _c, s, _ = run(jamf, store)
    assert [n["apps_missing"] for n in s.needing] == [[APPS[13]]]


def test_an_unconfirmed_ipad_is_read_once_an_hour_not_every_run():
    jamf = FakeJamf()
    jamf.ipad("5512", installed=7)
    jamf.commands("5512", completed=APPS, lists=[ago(22)])
    young = track(
        since=ago(120),
        state="unconfirmed",
        last_read=iso(NOW - UNCONFIRMED_READ_EVERY + timedelta(seconds=1)),
    )
    run(jamf, MemoryStore([young]))
    assert jamf.history_reads() == []
    due = track(since=ago(120), state="unconfirmed", last_read=iso(NOW - UNCONFIRMED_READ_EVERY))
    run(jamf, MemoryStore([due]))
    assert len(jamf.history_reads()) == 1


def test_a_list_that_arrives_a_day_later_decides_an_unconfirmed_ipad():
    jamf = FakeJamf()
    store = MemoryStore([track(since=ago(5), state="unconfirmed", last_read=iso(ago(1)))])
    jamf.ipad("5512", installed=14)
    jamf.commands(
        "5512", completed=APPS, lists=[ago(22)], updates=[DAY_LATER - timedelta(minutes=2)]
    )
    _c, _s, lines = run(jamf, store, at=DAY_LATER)
    assert [x["event"] for x in lines] == ["app_check_complete"] and store.items == ()
    jamf2 = FakeJamf()
    store2 = MemoryStore([track(since=ago(5), state="unconfirmed", last_read=iso(ago(1)))])
    jamf2.ipad("5512", installed=12)
    jamf2.commands("5512", completed=APPS, updates=[DAY_LATER - timedelta(minutes=2)])
    _c, s2, lines2 = run(jamf2, store2, at=DAY_LATER)
    assert [x["event"] for x in lines2] == ["app_check_missing"] and len(s2.needing) == 1
    assert [t.state for t in store2.items] == ["missing"]


def test_an_unconfirmed_ipad_stays_tracked_until_the_limit_then_drops_without_a_failure():
    jamf = FakeJamf()
    jamf.ipad("5512", installed=7)
    jamf.commands("5512", completed=APPS, lists=[ago(22)])
    kept = MemoryStore(
        [
            track(
                since=NOW - UNCONFIRMED_KEEP_FOR + timedelta(minutes=1),
                state="unconfirmed",
                last_read=iso(ago(1)),
            )
        ]
    )
    counts, _s, _lines = run(jamf, kept, fits=lambda _s: False)
    assert len(kept.items) == 1 and counts.counts()["AppCheckFailed"] == 0
    gone = MemoryStore(
        [track(since=NOW - UNCONFIRMED_KEEP_FOR, state="unconfirmed", last_read=iso(ago(1)))]
    )
    counts, _s, lines = run(jamf, gone, fits=lambda _s: False)
    assert gone.items == () and counts.counts()["AppCheckFailed"] == 0
    assert {"event": "app_check_dropped", "device_id": "5512", "reason": "unconfirmed"} in lines


def test_a_told_ipad_whose_failed_command_is_cancelled_is_not_told_again_or_unconfirmed():
    jamf = FakeJamf()
    store = MemoryStore([track(since=ago(90), state="missing", last_read=iso(ago(5)))])
    jamf.ipad("5512", installed=13)
    jamf.commands("5512", completed=APPS)  # the person cancelled the failed command
    _c, s, lines = run(jamf, store)
    assert s.needing == [] and [t.state for t in store.items] == ["missing"]
    assert [x["event"] for x in lines] == ["app_check_waiting"]


def test_a_list_dated_in_the_future_never_settles_anything():
    jamf = FakeJamf()
    store = MemoryStore([track(since=NOW - APP_CHECK_FOR)])
    jamf.ipad("5512", installed=7)
    jamf.commands("5512", completed=APPS, updates=[NOW + timedelta(days=1)])
    _counts, s, lines = run(jamf, store)
    assert s.needing == [] and lines[0]["event"] == "app_check_unconfirmed"


def test_commands_with_no_completed_install_never_settle_a_list():
    cmds = app_check.Commands(("A",), {}, (), None, NOW)
    assert app_check._list_settles(cmds, NOW) is False


def test_the_tracked_list_holds_four_pages_and_is_read_a_page_at_a_time():
    assert app_check.APPS_MAX == 4 * PAGE_SIZE
    jamf = FakeJamf()
    rows = []
    for i in range(250):
        dev = str(7000 + i)
        jamf.ipad(dev, installed=14)
        jamf.commands(dev, completed=APPS)
        rows.append(track(dev, since=ago(20)))
    store = MemoryStore(rows)
    counts, _s, lines = run(jamf, store, fits=lambda _s: True)
    pages = [p for m, p in jamf.calls if p.startswith("/api/v2/mobile-devices/detail")]
    sizes = [len(parse_qs(urlsplit(p).query)["filter"][0].split(",")) for p in pages]
    assert sizes == [PAGE_SIZE, PAGE_SIZE, 50]
    assert counts.counts()["AppCheckFailed"] == 0
    assert [x["event"] for x in lines].count("app_check_complete") == 250
    assert store.items == ()


def test_a_page_that_fails_leaves_every_ipad_unread_that_run_and_counts_one_failure():
    jamf = FakeJamf()
    rows = []
    for i in range(150):
        dev = str(7000 + i)
        jamf.ipad(dev, installed=14)
        jamf.commands(dev, completed=APPS)
        rows.append(track(dev, since=ago(20)))
    jamf.fail_detail = HttpError("x: HTTP 500", status=500)
    store = MemoryStore(rows)
    counts, _s, _lines = run(jamf, store)
    assert counts.counts()["AppCheckFailed"] == 1 and len(store.items) == 150
    assert jamf.history_reads() == []


def test_a_full_list_of_unconfirmed_ipads_drops_the_oldest_unread_and_counts_skipped_not_failed():
    jamf = FakeJamf()
    rows = [
        track(
            str(7000 + i),
            since=ago(20 * 60 - i),
            state="unconfirmed",
            last_read=iso(ago(1)),
        )
        for i in range(app_check.APPS_MAX)
    ]
    for row in rows:
        jamf.ipad(row.device_id, installed=7)
    jamf.ipad("5512", installed=0)
    jamf.commands("5512")
    store = MemoryStore(rows)
    counts, _s, lines = run(jamf, store, summary(("5512", ENROLLED)))
    oldest = "7000"
    assert {"event": "app_check_dropped", "device_id": oldest, "reason": "too_many"} in lines
    assert counts.counts()["AppCheckSkipped"] == 1 and counts.counts()["AppCheckFailed"] == 0
    assert len(store.items) == app_check.APPS_MAX


# Expected-set rule edge cases


def test_no_install_commands_at_all_is_never_complete_and_emails_at_the_deadline():
    jamf = FakeJamf()
    store = MemoryStore([track(since=ago(30))])
    jamf.ipad("5512", installed=0)
    jamf.commands("5512")
    _c, s, _ = run(jamf, store)
    assert s.needing == []
    store2 = MemoryStore([track(since=NOW - APP_CHECK_FOR)])
    _c, s2, _ = run(jamf, store2)
    assert [(n["apps_installed"], n["apps_expected"]) for n in s2.needing] == [(0, 0)]


def test_commands_from_before_the_enrollment_are_not_expected():
    jamf, store = FakeJamf(), MemoryStore([track(since=ago(10))])
    jamf.ipad("5512", installed=14)
    jamf.commands("5512", completed=APPS)
    before = {"name": "Install App - Old App (Push)", "date_time_failed_epoch": ENROLLED_MS - 1}
    jamf.history["5512"]["failed"].append(before)
    _c, s, _ = run(jamf, store)
    assert s.needing == [] and store.items == ()


def test_a_later_completed_command_for_a_failed_app_wins():
    jamf, store = FakeJamf(), MemoryStore([track(since=ago(30))])
    jamf.ipad("5512", installed=14)
    jamf.commands("5512", completed=APPS, at=ago(2))
    first_try = {"name": f"Install App - {APPS[0]}", "date_time_failed_epoch": ms(ago(25))}
    jamf.history["5512"]["failed"].append(first_try)
    _c, s, _ = run(jamf, store)
    assert s.needing == [] and store.items == ()


def test_other_commands_are_not_apps():
    jamf, store = FakeJamf(), MemoryStore([track(since=ago(10))])
    jamf.ipad("5512", installed=14)
    jamf.commands("5512", completed=APPS)
    jamf.history["5512"]["pending"].append(
        {"name": "Update Inventory", "date_time_issued_epoch": ms(ago(1))}
    )
    _c, _s, _ = run(jamf, store)
    assert store.items == ()


def test_an_app_name_of_an_unexpected_shape_is_never_named():
    jamf = FakeJamf()
    store = MemoryStore([track(since=ago(20))])
    odd = 'Bad"App <script>'
    jamf.ipad("5512", installed=13)
    jamf.commands("5512", completed=APPS[:13], failed=[(odd, ago(15))])
    _c, s, _ = run(jamf, store)
    (entry,) = s.needing
    assert entry["apps_missing"] is None and entry["apps_expected"] == 14
    assert odd not in json.dumps(s.needing)


# The managementStatus values Jamf sent in the APPLICATIONS section:
# Managed, Unmanaged, Installing, ManagedButUninstalled.
@pytest.mark.parametrize(
    "status", ["Installing", "ManagedButUninstalled", "Unmanaged", "managed", "", None]
)
def test_only_an_app_jamf_shows_managed_counts_as_installed(status):
    jamf = FakeJamf()
    store = MemoryStore([track(since=NOW - APP_CHECK_FOR)])
    jamf.ipad("5512", installed=14)
    jamf.devices["5512"]["applications"][0]["managementStatus"] = status
    jamf.commands("5512", completed=APPS, lists=[SETTLED])
    _c, s, _ = run(jamf, store, at=LATE)
    assert [n["apps_installed"] for n in s.needing] == [13]


def test_a_managed_app_with_no_version_or_an_app_not_listed_does_not_count_as_installed():
    jamf = FakeJamf()
    store = MemoryStore([track(since=NOW - APP_CHECK_FOR)])
    jamf.ipad("5512", installed=13)  # the fourteenth is absent
    jamf.devices["5512"]["applications"][1]["version"] = ""
    jamf.commands("5512", completed=APPS, lists=[SETTLED])
    _c, s, _ = run(jamf, store, at=LATE)
    assert [n["apps_installed"] for n in s.needing] == [12]


@pytest.mark.parametrize("status", ["Installing", "ManagedButUninstalled", "Unmanaged", None])
@pytest.mark.parametrize(
    ("minutes", "told"), [(10, False), (59, False), (60, True)], ids=["10", "59", "60"]
)
def test_an_app_not_shown_managed_waits_until_the_deadline_and_then_needs_a_person(
    status, minutes, told
):
    # Every command completed; the inventory shows one app in another state, or not at all.
    # Jamf's inventory lags the iPad, so no state decides before APP_CHECK_FOR.
    jamf, store = FakeJamf(), MemoryStore([track(since=LATE - timedelta(minutes=minutes))])
    jamf.ipad("5512", installed=14)
    if status is None:
        del jamf.devices["5512"]["applications"][0]
    else:
        jamf.devices["5512"]["applications"][0]["managementStatus"] = status
    jamf.commands("5512", completed=APPS, lists=[SETTLED])
    counts, s, lines = run(jamf, store, at=LATE)
    assert counts.counts() == {
        "AppsMissing": 1 if told else 0,
        "AppCheckFailed": 0,
        "AppCheckSkipped": 0,
    }
    assert [(n["status"], n["apps_installed"], n["apps_expected"]) for n in s.needing] == (
        [("apps_missing", 13, 14)] if told else []
    )
    assert [x["event"] for x in lines] == ["app_check_missing" if told else "app_check_waiting"]
    assert [t.state for t in store.items] == ["missing" if told else ""]
    # The app arrives: the next run finds every app installed and stops.
    jamf.ipad("5512", installed=14)
    _counts, _s, lines = run(jamf, store, at=LATE + timedelta(minutes=5))
    assert [x["event"] for x in lines] == ["app_check_complete"]
    assert store.items == ()


# Fail closed


def test_a_failed_apps_read_keeps_tracking_and_counts_app_check_failed():
    jamf = FakeJamf()
    jamf.fail_detail = HttpError("GET /api/v2/mobile-devices/detail failed: HTTP 503", status=503)
    store = MemoryStore([track(since=NOW - APP_CHECK_FOR)])
    counts, s, lines = run(jamf, store, summary(("5600", ENROLLED)))
    assert counts.counts() == {"AppsMissing": 0, "AppCheckFailed": 1, "AppCheckSkipped": 0}
    assert {t.device_id for t in store.items} == {"5512", "5600"}
    assert s.needing == []
    assert {"event": "app_check_failed", "step": "read_apps", "reason": "http_503"} in lines


def test_a_failed_history_read_keeps_tracking_and_counts_app_check_failed():
    jamf, store = FakeJamf(), MemoryStore([track(since=NOW - APP_CHECK_FOR)])
    jamf.ipad("5512", installed=0)
    jamf.fail_history["5512"] = HttpError("GET x failed: HTTP 500", status=500)
    counts, s, lines = run(jamf, store)
    assert counts.counts()["AppCheckFailed"] == 1
    assert len(store.items) == 1 and s.needing == []
    assert {
        "event": "app_check_failed",
        "step": "read_commands",
        "device_id": "5512",
        "reason": "http_500",
    } in lines


def test_a_history_404_is_a_failure_not_an_empty_history():
    jamf, store = FakeJamf(), MemoryStore([track(since=ago(10))])
    jamf.ipad("5512", installed=14)
    counts, _s, _ = run(jamf, store)
    assert counts.counts()["AppCheckFailed"] == 1 and len(store.items) == 1


def test_a_store_that_can_t_be_read_logs_each_new_release_it_can_t_track():
    jamf, store = FakeJamf(), MemoryStore(fail_load=True)
    counts, _s, lines = run(jamf, store, summary(("5512", ENROLLED)))
    assert counts.counts()["AppCheckFailed"] == 1
    assert {"event": "app_check_untracked", "device_id": "5512"} in lines
    assert store.saves == [] and jamf.calls == []


def test_a_store_that_can_t_be_written_counts_app_check_failed():
    jamf, store = FakeJamf(), MemoryStore(fail_save=True)
    jamf.ipad("5512")
    jamf.commands("5512", pending=APPS)
    counts, _s, lines = run(jamf, store, summary(("5512", ENROLLED)))
    assert counts.counts()["AppCheckFailed"] == 1
    assert {"event": "app_check_failed", "step": "save", "reason": "AccessDeniedException"} in lines


def test_an_ipad_gone_from_jamf_drops_with_a_line():
    jamf, store = FakeJamf(), MemoryStore([track(since=ago(5))])
    counts, _s, lines = run(jamf, store)
    assert store.items == () and counts.counts()["AppCheckFailed"] == 0
    assert {"event": "app_check_dropped", "device_id": "5512", "reason": "device_gone"} in lines


def test_re_erase_mid_tracking_stops_tracking_the_old_enrollment():
    jamf, store = FakeJamf(), MemoryStore([track(since=ago(20))])
    jamf.ipad("5512", enrolled="2026-12-08T22:55:00.5Z", installed=0)
    _counts, s, lines = run(jamf, store)
    assert store.items == () and s.needing == []
    assert {"event": "app_check_dropped", "device_id": "5512", "reason": "enrolled_again"} in lines
    assert jamf.history_reads() == []


def test_a_new_release_for_a_new_enrollment_replaces_the_old_entry():
    jamf, store = FakeJamf(), MemoryStore([track(since=ago(20))])
    later = "2026-12-08T22:55:00Z"
    jamf.ipad("5512", enrolled="2026-12-08T22:55:00.5Z")
    jamf.commands("5512", pending=APPS)
    run(jamf, store, summary(("5512", later)))
    assert [(t.device_id, t.enrolled, t.since) for t in store.items] == [("5512", later, iso(NOW))]


def test_an_ipad_held_again_drops_to_the_release_job():
    jamf, store = FakeJamf(), MemoryStore([track(since=ago(20))])
    jamf.ipad("5512", value=())
    _c, s, lines = run(jamf, store)
    assert store.items == () and s.needing == []
    assert {"event": "app_check_dropped", "device_id": "5512", "reason": "held_again"} in lines


def test_preview_reads_and_sends_nothing():
    jamf, store = FakeJamf(), MemoryStore([track(since=NOW - APP_CHECK_FOR)])
    counts, s, lines = run(jamf, store, summary(("5600", ENROLLED)), writes=False)
    assert jamf.calls == [] and store.saves == [] and s.needing == []
    assert counts.counts() == {"AppsMissing": 0, "AppCheckFailed": 0, "AppCheckSkipped": 0}
    assert lines == [{"event": "app_check_skipped", "reason": "writes_off"}]


def test_no_store_skips_with_a_line():
    jamf = FakeJamf()
    lines = []
    counts = check_apps(
        jamf, summary(), None, NOW, lines.append, ea_name=EA, fits=lambda _s: True, writes=True
    )
    assert counts.counts() == {"AppsMissing": 0, "AppCheckFailed": 0, "AppCheckSkipped": 0}
    assert lines == [{"event": "app_check_skipped", "reason": "no_store"}]


# Budget


def calls_that_fit(n):
    """A fits() that says yes n times: the detail read and n - 1 history reads."""
    asked = []

    def fits(_seconds):
        asked.append(1)
        return len(asked) <= n

    return fits


def test_history_reads_go_on_while_a_jamf_call_fits_least_recently_read_first():
    jamf = FakeJamf()
    items = []
    for i in range(12):
        dev = str(6000 + i)
        jamf.ipad(dev, installed=0)
        jamf.commands(dev, pending=APPS)
        items.append(track(dev, since=ago(20), last_read=iso(ago(15 - i))))
    store = MemoryStore(items)
    # Time for the detail read and eight history reads: eight are read, and the run says it
    # stopped for time.
    counts, _s, lines = run(jamf, store, fits=calls_that_fit(9))
    read = [p.split("/")[4] for p in jamf.history_reads()]
    assert read == [str(6000 + i) for i in range(8)]
    assert lines[-1] == {"event": "app_check_skipped", "reason": "out_of_time"}
    assert counts.counts() == {"AppsMissing": 0, "AppCheckFailed": 0, "AppCheckSkipped": 0}
    # The next run starts with the four it had no time for.
    jamf.calls.clear()
    run(jamf, store, at=NOW + timedelta(minutes=5), fits=calls_that_fit(9))
    read = [p.split("/")[4] for p in jamf.history_reads()]
    assert read == [*(str(6000 + i) for i in range(8, 12)), *(str(6000 + i) for i in range(4))]
    # With time for all of them every tracked iPad is read.
    jamf.calls.clear()
    run(jamf, store, at=NOW + timedelta(minutes=10))
    assert len(jamf.history_reads()) == 12


def test_out_of_time_reads_nothing_more_and_keeps_tracking():
    jamf, store = FakeJamf(), MemoryStore([track(since=ago(10))])
    jamf.ipad("5512")
    counts, _s, lines = run(jamf, store, fits=lambda _s: False)
    assert jamf.calls == [] and len(store.items) == 1
    assert counts.counts()["AppCheckFailed"] == 0
    assert {"event": "app_check_skipped", "reason": "out_of_time"} in lines


def test_an_ipad_never_decided_by_keep_for_counts_failed_and_drops():
    jamf, store = FakeJamf(), MemoryStore([track(since=NOW - KEEP_FOR)])
    jamf.ipad("5512")
    jamf.fail_history["5512"] = HttpError("x: HTTP 500", status=500)
    counts, _s, lines = run(jamf, store)
    assert store.items == ()
    assert counts.counts()["AppCheckFailed"] == 2  # the failed read and the give-up
    assert {"event": "app_check_dropped", "device_id": "5512", "reason": "never_decided"} in lines


def test_an_emailed_ipad_stops_being_tracked_at_keep_for_without_a_failure():
    jamf = FakeJamf()
    store = MemoryStore([track(since=NOW - KEEP_FOR, state="missing", last_read=iso(ago(1)))])
    jamf.ipad("5512")
    counts, _s, lines = run(jamf, store, fits=lambda _s: False)
    assert store.items == () and counts.counts()["AppCheckFailed"] == 0
    assert {"event": "app_check_dropped", "device_id": "5512", "reason": "emailed"} in lines


def test_logs_carry_ids_only():
    jamf = FakeJamf()
    store = MemoryStore([track(since=ago(20))])
    jamf.ipad("5512", installed=1)
    jamf.commands("5512", completed=APPS[:1], failed=[(a, ago(15)) for a in APPS[1:]])
    _c, _s, lines = run(jamf, store)
    text = json.dumps(lines)
    for word in ("TESTSERIAL", "10000000000001", "Example App"):
        assert word not in text


# The DynamoDB store


class FakeDynamo:
    def __init__(self, items=None):
        self.items = dict(items or {})
        self.calls = []

    def batch_get_item(self, RequestItems):
        (table,) = RequestItems
        self.calls.append(("BatchGetItem",))
        keys = [k["device_id"]["S"] for k in RequestItems[table]["Keys"]]
        return {"Responses": {table: [self.items[k] for k in keys if k in self.items]}}

    def put_item(self, TableName, Item):
        self.calls.append(("PutItem",))
        self.items[Item["device_id"]["S"]] = Item


def dynamo_store(items=None):
    client = FakeDynamo(items)
    history = DynamoHistory(client, "t", epoch=lambda: 1_000_000)
    return DynamoAppStore(history), client


def test_the_store_round_trips_with_a_ttl_through_batch_get_and_put_only():
    store, client = dynamo_store()
    items = (track(), track("5600", state="missing", last_read=iso(NOW)))
    store.save_apps(items)
    assert store.load_apps() == items
    row = client.items[APPS_KEY]
    assert int(row["expires"]["N"]) > 1_000_000
    assert {c[0] for c in client.calls} == {"BatchGetItem", "PutItem"}


@pytest.mark.parametrize(
    "sends",
    [
        "not json",
        json.dumps({"a": 1}),
        json.dumps([["55a", ENROLLED, ENROLLED, "", ""]]),
        json.dumps([["5512", "yesterday", ENROLLED, "", ""]]),
        json.dumps([["5512", ENROLLED, ENROLLED, "", "odd"]]),
        json.dumps([["5512", ENROLLED, ENROLLED, ""]]),
        "[" * 5000,
    ],
)
def test_a_store_row_of_the_wrong_shape_is_a_failed_load(sends):
    # Read as empty, the next save would put a list without the iPads the row held in its
    # place.
    store, client = dynamo_store({APPS_KEY: {"device_id": {"S": APPS_KEY}, "ipads": {"S": sends}}})
    with pytest.raises(HistoryError, match=r"^malformed_list$"):
        store.load_apps()
    assert client.calls == [("BatchGetItem",)]


@pytest.mark.parametrize("row", [{}, {"ipads": {"N": "3"}}, {"ipads": "[]"}])
def test_a_store_row_with_no_list_text_is_a_failed_load(row):
    store, _client = dynamo_store({APPS_KEY: {"device_id": {"S": APPS_KEY}, **row}})
    with pytest.raises(HistoryError, match=r"^malformed_list$"):
        store.load_apps()


def test_no_store_row_and_an_empty_stored_list_read_as_empty():
    store, _client = dynamo_store()
    assert store.load_apps() == ()
    store.save_apps(())
    assert store.load_apps() == ()


def test_a_malformed_stored_list_fails_the_check_and_is_left_as_it_was():
    bad = {"device_id": {"S": APPS_KEY}, "ipads": {"S": json.dumps([["5600", "soon"]])}}
    store, client = dynamo_store({APPS_KEY: bad})
    jamf = FakeJamf()
    jamf.ipad("5512")
    counts, _s, lines = run(jamf, store, summary(("5512", ENROLLED)))
    assert counts.counts() == {"AppsMissing": 0, "AppCheckFailed": 1, "AppCheckSkipped": 0}
    assert lines == [
        {"event": "app_check_failed", "step": "load", "reason": "malformed_list"},
        {"event": "app_check_untracked", "device_id": "5512"},
    ]
    assert (client.items, client.calls, jamf.calls) == ({APPS_KEY: bad}, [("BatchGetItem",)], [])


@pytest.mark.parametrize(
    "items",
    [
        (AppTrack("55a", ENROLLED, ENROLLED, "", ""),),
        (AppTrack("5512", ENROLLED, "", "", ""),),
        (AppTrack("5512", ENROLLED, ENROLLED, "", "done"),),
        tuple(track(str(i)) for i in range(app_check.APPS_MAX + 1)),
    ],
)
def test_a_store_row_of_the_wrong_shape_is_never_written(items):
    store, client = dynamo_store()
    with pytest.raises(ValueError, match="bad app check"):
        store.save_apps(items)
    assert client.items == {}


def test_more_tracked_than_one_read_holds_drops_the_oldest_counted_skipped_not_failed():
    jamf = FakeJamf()
    items = [track(str(7000 + i), since=ago(10 + i % 3)) for i in range(app_check.APPS_MAX)]
    store = MemoryStore(items)
    new = (("9998", ENROLLED), ("9999", ENROLLED))
    counts, _s, lines = run(jamf, store, summary(*new), fits=lambda _s: False)
    assert len(store.items) == app_check.APPS_MAX
    assert {"9998", "9999"} <= {t.device_id for t in store.items}
    # The two tracked longest go, lowest id first: logged, counted on their own, no failure.
    assert [x for x in lines if x["event"] == "app_check_dropped"] == [
        {"event": "app_check_dropped", "device_id": "7002", "reason": "too_many"},
        {"event": "app_check_dropped", "device_id": "7005", "reason": "too_many"},
    ]
    assert counts.counts() == {"AppsMissing": 0, "AppCheckFailed": 0, "AppCheckSkipped": 2}


def test_an_ipad_already_reported_missing_is_dropped_before_one_not_yet_decided():
    jamf = FakeJamf()
    items = [track(str(7000 + i), since=ago(100)) for i in range(app_check.APPS_MAX - 1)]
    # Tracked for less time than the others, and a person was already told of it.
    items.append(track("8000", since=ago(70), state="missing", last_read=iso(ago(5))))
    store = MemoryStore(items)
    counts, _s, lines = run(jamf, store, summary(("9999", ENROLLED)), fits=lambda _s: False)
    assert [x for x in lines if x["event"] == "app_check_dropped"] == [
        {"event": "app_check_dropped", "device_id": "8000", "reason": "too_many"}
    ]
    assert (counts.app_check_skipped, counts.app_check_failed) == (1, 0)


CART = 30
LAG = timedelta(minutes=20)  # after its release, Jamf shows an iPad's apps (as measured)


@pytest.mark.parametrize("read_seconds", [0.3, 1.76])
def test_five_carts_released_ten_a_run_are_all_checked_with_no_drop_and_no_failure(read_seconds):
    # 150 iPads, released ten a run over 75 minutes; Jamf shows each one's apps installed 20
    # minutes after its release. A fixed five history reads a run, with each iPad read on the
    # run that confirmed it, would fall behind and drop iPads as too_many. The release run
    # reports each iPad again on every run while its send is tracked.
    from jamf_automations.shared_ipad_release.release import TRACK_FOR

    pads = [str(7001 + n) for n in range(5 * CART)]
    jamf, store = FakeJamf(), MemoryStore()
    released: dict[str, datetime] = {}
    done: dict[str, datetime] = {}
    most_tracked = most_reads = 0
    for step in range(40):
        at = NOW + timedelta(minutes=5 * step)
        new = pads[10 * step : 10 * step + 10]
        for dev in new:
            released[dev] = at
        for dev, since in released.items():
            shown = at - since >= LAG
            jamf.ipad(dev, installed=14 if shown else 3)
            jamf.commands(
                dev,
                completed=APPS if shown else APPS[:3],
                pending=() if shown else APPS[3:],
                at=since,
            )
        # The release part of a run that sends takes a minute of the Jamf deadline's 150 s.
        clock = [60.0 if new else 5.0]

        def fits(seconds, clock=clock):
            return clock[0] + seconds <= 150

        def timed(method, path, body=None, clock=clock, **kw):
            clock[0] += read_seconds
            return jamf(method, path, body, **kw)

        jamf.calls.clear()
        s = summary(*((d, ENROLLED) for d in new))
        s.reconfirmed.extend(
            (d, ENROLLED)
            for d, since in released.items()
            if d not in new and at - since <= TRACK_FOR
        )
        counts, s, lines = run(timed, store, s, at=at, fits=fits)
        assert counts.counts() == {"AppsMissing": 0, "AppCheckFailed": 0, "AppCheckSkipped": 0}, (
            step
        )
        assert [x for x in lines if x["event"] in ("app_check_dropped", "app_check_skipped")] == []
        assert s.needing == []
        read = [p.split("/")[4] for p in jamf.history_reads()]
        assert not set(read) & set(new), step
        for x in lines:
            if x["event"] == "app_check_complete":
                done[x["device_id"]] = at
        most_tracked = max(most_tracked, len(store.items))
        most_reads = max(most_reads, len(read))
    # Every iPad is found complete on the first run after Jamf shows its apps.
    assert {d: done[d] - released[d] for d in pads} == dict.fromkeys(pads, LAG)
    assert store.items == ()
    # Within what one detail page holds (100): four runs' releases are followed, the three of
    # them old enough are read each run, and the three runs' releases before those stay
    # listed as finished until their sends are no longer tracked.
    assert (TRACK_FOR, most_tracked, most_reads) == (timedelta(minutes=30), 70, 30)


# The hooks in release.py, notify.py and handler.py


class ReleaseJamf:
    """A hold group of one iPad that takes the release write and reads it back."""

    def __init__(self, value=()):
        enrolled = "2026-12-08T22:30:00.1Z"
        general = {"sharedIpad": True, "lastEnrolledDate": enrolled, "awaitingConfiguration": False}
        self.rec = {
            "mobileDeviceId": "5512",
            "general": general,
            "extensionAttributes": [{"id": "7", "name": EA, "value": list(value)}],
        }
        self.held = True  # in the hold group

    def __call__(self, method, path, body=None, *, timeout=None, not_found_ok=True):
        url = urlsplit(path)
        if url.path == "/api/v1/mobile-device-extension-attributes":
            return {"totalCount": 1, "results": [{"id": "7", "name": EA}]}
        if url.path == "/api/v2/mobile-devices/detail":
            if not self.held and "groupId" in parse_qs(url.query)["filter"][0]:
                return {"totalCount": 0, "results": []}
            return {"totalCount": 1, "results": [self.rec]}
        if url.path == "/JSSResource/mobiledevicehistory/id/5512/subset/ManagementCommands":
            # The release job's read: twelve commands of the setup completed since the
            # enrollment, then the DeviceConfigured that ended it a minute in, then an app.
            done = [
                *[{"name": "Settings", "date_time_completed_epoch": ENROLLED_MS + 30_000}] * 12,
                {"name": "DeviceConfigured", "date_time_completed_epoch": ENROLLED_MS + 60_000},
                {"name": "Install App - Docs", "date_time_completed_epoch": ENROLLED_MS + 90_000},
            ]
            lists = {"completed": done, "pending": [], "failed": []}
            return {"mobile_device_history": {"management_commands": lists}}
        if method == "PATCH":
            self.rec["extensionAttributes"][0]["value"] = ["Released"]
            return {"id": "5512"}
        raise AssertionError(path)


class ReleaseHistory:
    def __init__(self, seen=None):
        from jamf_automations.shared_ipad_release.history import RunState, SendRows

        self._state, self._rows = RunState, SendRows
        self.seen = dict(seen or {})
        self.tracked = ()

    def load(self, ids):
        return self._rows()

    def load_state(self, ids):
        seen = {d: self.seen[d] for d in ids if d in self.seen}
        return self._state(seen, iso(ago(60)), self.tracked)

    def save_seen(self, device_id, record):
        self.seen[device_id] = record

    def save_tracked(self, items):
        self.sent = tuple(items)

    def save_last_run(self, at):
        pass

    def record(self, device_id, enrolled, outcome, at, previous):
        from jamf_automations.shared_ipad_release.history import next_record

        return next_record(previous, enrolled, outcome, at)


def release_config():
    from jamf_automations.shared_ipad_release.release import Config

    return Config("4321", EA, None, timedelta(minutes=10), timedelta(minutes=40), True, 10)


def test_a_release_read_back_as_released_is_listed_as_confirmed_once():
    from jamf_automations.shared_ipad_release.history import SeenRecord
    from jamf_automations.shared_ipad_release.release import run_release

    # The last good run accepted its enrollment time, read when its setup finished and took
    # its command count.
    last = iso(ago(60))
    jamf = ReleaseJamf()
    row = SeenRecord(ENROLLED, "", "", "", last, "", iso(ago(29)), "", "14")
    history = ReleaseHistory({"5512": row})
    s = run_release(jamf, release_config(), NOW, lambda _l: None, history=history)
    assert s.released == 1
    assert s.confirmed == [("5512", ENROLLED)]
    # The next run reads it held and Released (group lag): already confirmed, not listed again.
    jamf = ReleaseJamf(value=("Released",))
    s2 = run_release(jamf, release_config(), NOW, lambda _l: None, history=history)
    assert s2.confirmed == []


def test_apps_missing_is_a_needs_person_status_in_the_job_and_the_forwarder():
    from jamf_automations.alerting import forwarder
    from jamf_automations.shared_ipad_release import release

    assert app_check.STATUS in release.NEEDS_PERSON
    assert app_check.STATUS in forwarder.NEEDS_PERSON


def test_notify_sends_the_app_counts_and_names_with_an_apps_missing_message():
    from jamf_automations.shared_ipad_release.history import Notified
    from jamf_automations.shared_ipad_release.notify import notify

    class Marks:
        def load_notified(self, ids):
            return Notified({}, {}, {})

        def mark_notified(self, *a):
            pass

        def save_singles(self, *a):
            pass

    jamf = FakeJamf()
    store = MemoryStore([track(since=ago(20))])
    jamf.ipad("5512", installed=1)
    jamf.commands("5512", completed=APPS[:1], failed=[(a, ago(15)) for a in APPS[1:]])
    _c, s, _ = run(jamf, store)
    sent = []
    notify(s.needing, Marks(), sent.append, iso(NOW), lambda _l: None, time_left=lambda: 999)
    (message,) = [json.loads(m) for m in sent]
    assert (message["apps_installed"], message["apps_expected"]) == (1, 14)
    assert message["apps_missing"] == sorted(APPS[1:])


# The email


def apps_message(**kw):
    from jamf_automations.alerting.forwarder import NEEDS_PERSON_KIND

    m = {
        "Kind": NEEDS_PERSON_KIND,
        "SentAt": iso(NOW),
        "device_id": "5512",
        "status": "apps_missing",
        "enrolled": ENROLLED,
        "minutes_since_enrolled": 30,
        "serial": "TESTSERIAL01",
        "asset_tag": "10000000000001",
        "sends": 0,
        "first_sent": None,
        "last_sent": None,
        "apps_installed": 1,
        "apps_expected": 14,
        "apps_missing": ["Google Sheets (Push)", "EV3 Classroom LEGO® Education (Push)"],
    }
    m.update(kw)
    return json.dumps(m)


ENV_MAIL = {"PROJECT": "jamf-automations", "LOG_GROUP": "/aws/lambda/x"}


def test_the_apps_missing_email_names_the_ipad_counts_and_apps_and_jamf_s_recovery():
    from jamf_automations.alerting.forwarder import compose

    subject, body = compose(apps_message(), ENV_MAIL)
    assert subject == (
        "[jamf-automations] Shared iPad Asset Tag 10000000000001 is missing apps after its release"
    )
    lines = body.splitlines()
    assert lines[0] == (
        "What happened: Shared iPad Asset Tag 10000000000001 (Jamf id 5512) was released, "
        "and Jamf shows 1 of the 14 apps it sent installed, 30 minutes after it enrolled."
    )
    assert lines[1].startswith("What it means: Students on it are missing managed apps.")
    assert lines[2] == (
        "What to do: Check on the iPad that the managed apps are there; for each one missing, "
        "follow Jamf's steps for an app that did not install: exclude the iPad from the app's "
        "scope, cancel the pending and failed commands in its Management History, update its "
        "inventory, then remove the exclusion (Jamf link below)."
    )
    assert (
        "Apps: 1 of 14 installed | Not installed: EV3 Classroom LEGO® Education (Push), "
        "Google Sheets (Push)"
    ) in lines
    assert any(
        line.startswith("iPad: Asset Tag 10000000000001 | Serial TESTSERIAL01") for line in lines
    )
    assert "support.jamf.com/en/articles/11037810" in body


@pytest.mark.parametrize(
    "bad",
    [
        {"apps_missing": ['Evil" <a href>']},
        {"apps_missing": "Google Sheets"},
        {"apps_missing": [1]},
        {"apps_missing": ["x"] * 51},
    ],
)
def test_app_names_of_another_shape_are_not_copied_and_counts_still_show(bad):
    from jamf_automations.alerting.forwarder import compose

    subject, body = compose(apps_message(**bad), ENV_MAIL)
    assert "Evil" not in body and "<a" not in body
    assert "Apps: 1 of 14 installed | Not installed: not named" in body.splitlines()
    assert "is missing apps" in subject


@pytest.mark.parametrize(
    "bad", [{"apps_installed": -1}, {"apps_expected": "14"}, {"apps_installed": True}]
)
def test_counts_of_another_shape_read_as_unknown(bad):
    from jamf_automations.alerting.forwarder import compose

    _subject, body = compose(apps_message(**bad), ENV_MAIL)
    assert any(line.startswith("Apps: unknown") for line in body.splitlines())


# The handler hook


class _Secrets:
    def get_secret_value(self, SecretId):
        return {"SecretString": json.dumps({"client_id": "cid", "client_secret": "x" * 20})}


class _Dynamo:
    def batch_get_item(self, RequestItems):
        (table,) = RequestItems
        return {"Responses": {table: []}}

    def put_item(self, TableName, Item):
        pass


HANDLER_ENV = {
    "JAMF_URL": "https://jamf.example.org",
    "JAMF_SECRET_ARN": "arn:aws:secretsmanager:us-east-1:111122223333:secret:x",
    "HOLD_GROUP_ID": "4321",
    "EA_NAME": EA,
    "WRITES_ENABLED": "true",
    "HISTORY_TABLE": "jamf-automations-shared-ipad-release-history",
}


def handle_with(monkeypatch, app_counts):
    from jamf_automations.shared_ipad_release import handler

    calls = []

    def fake_run_release(transport, config, now, log, **kw):
        s = Summary(writes=True)
        s.confirmed.append(("5512", ENROLLED))
        return s

    def fake_check_apps(transport, summary, store, now, log, **kw):
        calls.append((summary.confirmed, type(store).__name__, kw["ea_name"], kw["writes"]))
        return app_counts

    monkeypatch.setattr(handler, "run_release", fake_run_release)
    monkeypatch.setattr(handler, "check_apps", fake_check_apps)
    lines = []

    def go():
        return handler.handle(
            dict(HANDLER_ENV),
            secrets=_Secrets(),
            now=lambda: NOW,
            emit=lines.append,
            dynamodb=_Dynamo(),
        )

    return go, calls, lines


def test_the_handler_runs_the_app_check_once_and_reports_its_counts(monkeypatch):
    from jamf_automations.shared_ipad_release.app_check import AppCounts
    from jamf_automations.shared_ipad_release.handler import METRIC_NAMES

    go, calls, lines = handle_with(monkeypatch, AppCounts(apps_missing=2))
    out = go()
    assert calls == [([("5512", ENROLLED)], "DynamoAppStore", EA, True)]
    assert out["AppsMissing"] == 2 and out["AppCheckFailed"] == 0
    assert {"AppsMissing", "AppCheckFailed"} <= set(METRIC_NAMES)
    metrics = [json.loads(x) for x in lines if '"_aws"' in x]
    assert metrics[0]["AppsMissing"] == 2


def test_a_failed_app_check_raises_after_the_metrics_line(monkeypatch):
    from jamf_automations.shared_ipad_release.app_check import AppCounts
    from jamf_automations.shared_ipad_release.handler import AppCheckFailed

    go, _calls, lines = handle_with(monkeypatch, AppCounts(app_check_failed=1))
    with pytest.raises(AppCheckFailed, match="1 app check"):
        go()
    assert json.loads(next(x for x in lines if '"_aws"' in x))["AppCheckFailed"] == 1


def test_ipads_the_app_check_dropped_unchecked_are_counted_and_do_not_fail_the_run(monkeypatch):
    from jamf_automations.shared_ipad_release.app_check import AppCounts
    from jamf_automations.shared_ipad_release.handler import METRIC_NAMES

    go, _calls, lines = handle_with(monkeypatch, AppCounts(app_check_skipped=3))
    out = go()
    assert (out["AppCheckSkipped"], out["AppCheckFailed"], out["RunCompleted"]) == (3, 0, 1)
    assert "AppCheckSkipped" in METRIC_NAMES
    line = json.loads(next(x for x in lines if '"_aws"' in x))
    assert line["AppCheckSkipped"] == 3
    names = [m["Name"] for m in line["_aws"]["CloudWatchMetrics"][0]["Metrics"]]
    assert "AppCheckSkipped" in names


def test_a_later_failed_command_for_an_app_first_seen_pending_wins():
    jamf, store = FakeJamf(), MemoryStore([track(since=ago(30))])
    jamf.ipad("5512", installed=13)
    jamf.commands("5512", completed=APPS[:13], pending=APPS[13:], at=ago(28))
    jamf.history["5512"]["failed"].append(
        {"name": f"Install App - {APPS[13]}", "date_time_failed_epoch": ms(ago(15))}
    )
    _c, s, _ = run(jamf, store)
    assert [n["apps_missing"] for n in s.needing] == [[APPS[13]]]


@pytest.mark.parametrize(
    "bad",
    ["nan", float("nan"), "inf", float("-inf"), 1e30, -1, -0.5, 4_102_444_800_001],
    ids=["nan text", "nan", "inf text", "minus inf", "1e30", "minus one", "minus half", "2100"],
)
@pytest.mark.parametrize(
    ("state", "key"),
    [
        ("completed", "date_time_completed_epoch"),
        ("pending", "date_time_issued_epoch"),
        ("failed", "date_time_failed_epoch"),
    ],
)
def test_a_command_time_that_is_not_a_time_ends_that_ipads_check_once_and_the_rest_go_on(
    bad, state, key
):
    jamf = FakeJamf()
    store = MemoryStore([track("5512", since=ago(30)), track("5513", since=ago(10))])
    for dev in ("5512", "5513"):
        jamf.ipad(dev, installed=14)
        jamf.commands(dev, completed=APPS)
    jamf.history["5512"][state].append({"name": f"Install App - {APPS[0]}", key: bad})
    counts, s, lines = run(jamf, store)
    # Jamf keeps the command, so a later read would fail the same way: the check for this
    # iPad ends here, counted once. The iPad after it was read and is complete.
    assert lines == [
        {"event": "app_check_dropped", "device_id": "5512", "reason": "command_time"},
        {"event": "app_check_complete", "device_id": "5513", "apps": 14},
    ]
    assert (counts.app_check_failed, counts.apps_missing, s.needing) == (1, 0, [])
    assert store.items == ()
    assert len(jamf.history_reads()) == 2
    # The next run has nothing to read and no failure, so the errors alarm fires once.
    jamf.calls.clear()
    counts, s, lines = run(jamf, store, at=NOW + timedelta(minutes=5))
    assert (counts.counts(), s.needing, lines, jamf.calls) == (
        {"AppsMissing": 0, "AppCheckFailed": 0, "AppCheckSkipped": 0},
        [],
        [],
        [],
    )


def test_a_history_reply_of_another_shape_is_a_failed_read_and_the_ipad_stays_tracked():
    # Not a command's time: the reply itself can't be read, and a later one may be.
    jamf, store = FakeJamf(), MemoryStore([track(since=ago(30))])
    jamf.ipad("5512", installed=14)
    jamf.history["5512"] = "x"
    counts, _s, lines = run(jamf, store)
    assert lines == [
        {
            "event": "app_check_failed",
            "step": "read_commands",
            "device_id": "5512",
            "reason": "unreadable",
        }
    ]
    assert (counts.app_check_failed, [t.device_id for t in store.items]) == (1, ["5512"])


def test_read_commands_raises_its_own_error_for_a_command_time_that_is_no_time():
    from jamf_automations.shared_ipad_release.app_check import CommandTimeError, read_commands

    jamf = FakeJamf()
    jamf.commands("5512", completed=APPS)
    jamf.history["5512"]["completed"][0]["date_time_completed_epoch"] = float("nan")
    with pytest.raises(CommandTimeError, match="a command time that is no time"):
        read_commands(jamf, "5512", ago(60))
    assert issubclass(CommandTimeError, JamfError)


@pytest.mark.parametrize("odd", [10**400, "soon", None, [], {}], ids=str)
def test_a_command_time_that_is_no_number_is_a_command_with_no_time(odd):
    # As before: a completed or failed command with no time is left out, a pending one counts.
    jamf, store = FakeJamf(), MemoryStore([track(since=ago(10))])
    jamf.ipad("5512", installed=14)
    jamf.commands("5512", completed=APPS)
    jamf.history["5512"]["failed"].append(
        {"name": "Install App - Old App (Push)", "date_time_failed_epoch": odd}
    )
    counts, s, _ = run(jamf, store)
    assert (counts.app_check_failed, s.needing, store.items) == (0, [], ())


def test_the_last_command_time_read_is_the_start_of_2100():
    jamf, store = FakeJamf(), MemoryStore([track(since=ago(30))])
    jamf.ipad("5512", installed=13)
    jamf.commands("5512", completed=APPS[1:], failed=[(APPS[0], ago(20))])
    jamf.history["5512"]["failed"][0]["date_time_failed_epoch"] = 4_102_444_800_000
    counts, _s, lines = run(jamf, store)
    assert counts.app_check_failed == 0
    assert [x for x in lines if x["event"] == "app_check_failed"] == []
    assert len(store.items) == 1


# Releases the run still reports (Summary.reconfirmed): a failed store call loses none


ZERO = {"AppsMissing": 0, "AppCheckFailed": 0, "AppCheckSkipped": 0}


def still_released(*reconfirmed):
    s = Summary(writes=True)
    s.reconfirmed.extend(reconfirmed)
    return s


@pytest.mark.parametrize("failed", ["load", "save"])
def test_a_release_the_store_failed_for_is_tracked_by_the_next_run_that_reports_it(failed):
    jamf = FakeJamf()
    jamf.ipad("5512")
    jamf.commands("5512", pending=APPS)
    store = MemoryStore(fail_load=failed == "load", fail_save=failed == "save")
    counts, _s, lines = run(jamf, store, summary(("5512", ENROLLED)))
    assert counts.counts()["AppCheckFailed"] == 1
    assert [x for x in lines if x["event"] == "app_check_untracked"] == [
        {"event": "app_check_untracked", "device_id": "5512"}
    ]
    assert store.items == ()
    # The release run stores a confirmation once, and reports the iPad Released again while
    # its send is tracked or it is still in the hold group.
    store.fail_load = store.fail_save = False
    later = NOW + timedelta(minutes=5)
    counts, _s, lines = run(jamf, store, still_released(("5512", ENROLLED)), at=later)
    assert store.items == (AppTrack("5512", ENROLLED, iso(later), "", ""),)
    assert (counts.counts(), lines) == (ZERO, [])


def test_a_release_still_reported_and_already_tracked_keeps_its_row():
    jamf, store = FakeJamf(), MemoryStore([track(since=ago(5))])
    jamf.ipad("5512")
    jamf.commands("5512", pending=APPS)
    counts, _s, lines = run(jamf, store, still_released(("5512", ENROLLED)))
    assert (store.items, store.saves, lines) == ((track(since=ago(5)),), [], [])
    assert counts.counts() == ZERO


def test_a_release_still_reported_for_another_enrollment_is_tracked_anew():
    jamf, store = FakeJamf(), MemoryStore([track(since=ago(50))])
    later = "2026-12-08T22:50:00Z"
    jamf.ipad("5512", enrolled="2026-12-08T22:50:00.5Z")
    run(jamf, store, still_released(("5512", later)))
    assert store.items == (AppTrack("5512", later, iso(NOW), "", ""),)


def test_a_failed_save_names_each_release_it_did_not_store_and_no_other():
    # 5511 was stored before and only its last read changes; 5512 is new on this run and
    # 5513 is one the list lacked.
    jamf = FakeJamf()
    store = MemoryStore([track("5511", since=ago(10))], fail_save=True)
    for dev in ("5511", "5512", "5513"):
        jamf.ipad(dev)
        jamf.commands(dev, pending=APPS)
    s = summary(("5512", ENROLLED))
    s.reconfirmed.append(("5513", ENROLLED))
    counts, _s, lines = run(jamf, store, s)
    assert counts.counts()["AppCheckFailed"] == 1
    assert [x["device_id"] for x in lines if x["event"] == "app_check_untracked"] == [
        "5512",
        "5513",
    ]


def test_a_complete_ipad_the_run_still_reports_stays_listed_unread_until_it_does_not():
    jamf, store = FakeJamf(), MemoryStore([track(since=ago(10))])
    jamf.ipad("5512", installed=14)
    jamf.commands("5512", completed=APPS)
    _counts, _s, lines = run(jamf, store, still_released(("5512", ENROLLED)))
    assert lines == [{"event": "app_check_complete", "device_id": "5512", "apps": 14}]
    finished = AppTrack("5512", ENROLLED, iso(ago(10)), iso(NOW), "finished")
    assert store.items == (finished,)
    # Still reported: not followed a second time, and its history is not read again, however
    # long the release run goes on reporting it.
    reads = len(jamf.history_reads())
    for minutes in (5, 240):
        at = NOW + timedelta(minutes=minutes)
        counts, _s, lines = run(jamf, store, still_released(("5512", ENROLLED)), at=at)
        assert (store.items, lines, len(jamf.history_reads())) == ((finished,), [], reads)
        assert counts.counts() == ZERO
    # The first run that does not report it drops the row, with no line.
    counts, _s, lines = run(jamf, store, at=NOW + timedelta(minutes=245))
    assert (store.items, lines, counts.counts()) == ((), [], ZERO)


@pytest.mark.parametrize(
    ("state", "reason", "failed"), [("missing", "emailed", 0), ("", "never_decided", 1)]
)
def test_an_ipad_past_keep_for_the_run_still_reports_is_dropped_once_and_not_followed_again(
    state, reason, failed
):
    jamf = FakeJamf()
    row = track(since=NOW - KEEP_FOR, state=state, last_read=iso(ago(1)))
    store = MemoryStore([row])
    jamf.ipad("5512")
    counts, _s, lines = run(jamf, store, still_released(("5512", ENROLLED)), fits=lambda _s: False)
    assert [x for x in lines if x["event"] == "app_check_dropped"] == [
        {"event": "app_check_dropped", "device_id": "5512", "reason": reason}
    ]
    assert counts.counts()["AppCheckFailed"] == failed
    finished = row._replace(state="finished")
    assert store.items == (finished,)
    counts, _s, lines = run(
        jamf, store, still_released(("5512", ENROLLED)), at=NOW + timedelta(minutes=5)
    )
    assert (store.items, lines, counts.counts()) == ((finished,), [], ZERO)
    assert jamf.history_reads() == []


def test_a_finished_ipad_held_again_or_enrolled_again_leaves_the_list():
    jamf = FakeJamf()
    rows = [track(d, since=ago(20), last_read=iso(ago(5)), state="finished") for d in ("1", "2")]
    store = MemoryStore(rows)
    jamf.ipad("1", value=())
    jamf.ipad("2", enrolled="2026-12-08T22:55:00.5Z")
    reported = still_released(("1", ENROLLED), ("2", ENROLLED))
    _counts, _s, lines = run(jamf, store, reported)
    assert store.items == ()
    assert [(x["device_id"], x["reason"]) for x in lines] == [
        ("1", "held_again"),
        ("2", "enrolled_again"),
    ]


def test_finished_ipads_go_first_and_uncounted_when_the_list_is_over_full():
    jamf = FakeJamf()
    items = [track(str(7000 + i), since=ago(100)) for i in range(app_check.APPS_MAX - 2)]
    # Tracked for less time than the others; nothing is left to check on them.
    spare = [track(d, since=ago(20), last_read=iso(ago(5)), state="finished") for d in ("8", "9")]
    store = MemoryStore([*items, *spare])
    s = summary(("9997", ENROLLED), ("9998", ENROLLED), ("9999", ENROLLED))
    s.reconfirmed.extend([("8", ENROLLED), ("9", ENROLLED)])
    counts, _s, lines = run(jamf, store, s, fits=lambda _s: False)
    assert [(x["device_id"], x["reason"]) for x in lines if x["event"] == "app_check_dropped"] == [
        ("8", "too_many"),
        ("9", "too_many"),
        ("7000", "too_many"),
    ]
    assert counts.counts() == {"AppsMissing": 0, "AppCheckFailed": 0, "AppCheckSkipped": 1}


def test_the_store_round_trips_a_finished_row():
    store, _client = dynamo_store()
    items = (track(state="finished", last_read=iso(NOW)),)
    store.save_apps(items)
    assert store.load_apps() == items


def test_a_stored_confirmation_is_reported_again_while_the_ipad_is_held_or_its_send_tracked():
    from jamf_automations.shared_ipad_release.history import SeenRecord, Tracked
    from jamf_automations.shared_ipad_release.release import run_release

    last = iso(ago(60))
    jamf = ReleaseJamf()
    row = SeenRecord(ENROLLED, "", "", "", last, "", iso(ago(29)), "", "14")
    history = ReleaseHistory({"5512": row})
    s = run_release(jamf, release_config(), NOW, lambda _l: None, history=history)
    # Newly stored: listed as confirmed, and only there.
    assert (s.confirmed, s.reconfirmed) == ([("5512", ENROLLED)], [])
    # Read held and Released on the next run (group lag): stored before, so reported again.
    jamf = ReleaseJamf(value=("Released",))
    s2 = run_release(jamf, release_config(), NOW, lambda _l: None, history=history)
    assert (s2.confirmed, s2.reconfirmed) == ([], [("5512", ENROLLED)])
    # Out of the hold group with its send still tracked: reported once more by the check of
    # that send, and once only when it is both held and tracked.
    sent = Tracked("5512", ENROLLED, iso(ago(5)))
    for held in (False, True):
        history.tracked, jamf.held = (sent,), held
        s3 = run_release(jamf, release_config(), NOW, lambda _l: None, history=history)
        assert (s3.confirmed, s3.reconfirmed) == ([], [("5512", ENROLLED)])
    # Held and tracked with no confirmation stored: newly stored at the first of the two
    # reads, so it is listed as confirmed and not as reported again.
    history.seen["5512"] = row
    s4 = run_release(jamf, release_config(), NOW, lambda _l: None, history=history)
    assert (s4.confirmed, s4.reconfirmed) == ([("5512", ENROLLED)], [])


@pytest.mark.parametrize("failed", ["load", "save"])
def test_a_release_whose_run_could_not_store_its_app_check_is_followed_from_the_next_run(failed):
    from jamf_automations.shared_ipad_release.history import SeenRecord
    from jamf_automations.shared_ipad_release.release import run_release

    release_jamf = ReleaseJamf()
    row = SeenRecord(ENROLLED, "", "", "", iso(ago(60)), "", iso(ago(29)), "", "14")
    history = ReleaseHistory({"5512": row})
    jamf = FakeJamf()
    jamf.ipad("5512")
    jamf.commands("5512", pending=APPS)
    store = MemoryStore(fail_load=failed == "load", fail_save=failed == "save")
    s = run_release(release_jamf, release_config(), NOW, lambda _l: None, history=history)
    assert (s.released, history.seen["5512"].released_for) == (1, ENROLLED)
    counts, _s, _lines = run(jamf, store, s)
    assert (counts.counts()["AppCheckFailed"], store.items) == (1, ())
    # Five minutes on the iPad has left the hold group and the store answers.
    store.fail_load = store.fail_save = False
    history.tracked, release_jamf.held = history.sent, False
    later = NOW + timedelta(minutes=5)
    s2 = run_release(release_jamf, release_config(), later, lambda _l: None, history=history)
    counts, _s, lines = run(jamf, store, s2, at=later)
    assert store.items == (AppTrack("5512", ENROLLED, iso(later), "", ""),)
    assert (counts.counts(), lines) == (ZERO, [])


def test_a_release_reported_again_is_taken_only_while_the_list_has_room():
    # One dropped as too_many and still reported would otherwise come back and push out
    # another on every run.
    jamf = FakeJamf()
    full = [track(str(7000 + i), since=ago(10)) for i in range(app_check.APPS_MAX)]
    store = MemoryStore(full)
    counts, _s, lines = run(jamf, store, still_released(("9999", ENROLLED)), fits=lambda _s: False)
    assert (store.saves, counts.counts()) == ([], ZERO)
    assert [x for x in lines if x["event"] == "app_check_dropped"] == []
    store = MemoryStore(full[1:])
    run(jamf, store, still_released(("9999", ENROLLED)), fits=lambda _s: False)
    assert len(store.items) == app_check.APPS_MAX
    assert AppTrack("9999", ENROLLED, iso(NOW), "", "") in store.items
    # A row for an earlier enrollment of the iPad is replaced: the list does not grow.
    later = "2026-12-08T22:50:00Z"
    store = MemoryStore(full)
    run(jamf, store, still_released(("7000", later)), fits=lambda _s: False)
    assert len(store.items) == app_check.APPS_MAX
    assert AppTrack("7000", later, iso(NOW), "", "") in store.items


def test_an_ipad_dropped_for_a_command_time_is_counted_once_while_still_reported():
    jamf, store = FakeJamf(), MemoryStore([track(since=ago(10))])
    jamf.ipad("5512")
    jamf.history["5512"] = {
        "completed": [{"name": "Install App - Docs", "date_time_completed_epoch": -1}],
        "pending": [],
        "failed": [],
    }
    counts, _s, lines = run(jamf, store, still_released(("5512", ENROLLED)))
    assert counts.counts()["AppCheckFailed"] == 1
    assert lines == [{"event": "app_check_dropped", "device_id": "5512", "reason": "command_time"}]
    finished = track(since=ago(10), state="finished")
    assert store.items == (finished,)
    at = NOW + timedelta(minutes=5)
    counts, _s, lines = run(jamf, store, still_released(("5512", ENROLLED)), at=at)
    assert (store.items, lines, counts.counts()) == ((finished,), [], ZERO)


# A run Jamf refused the sign-in for


@pytest.mark.parametrize(
    "error",
    [
        HttpError("GET failed: HTTP 401", status=401),
        HttpError("GET failed: HTTP 403", status=403),
        HttpError("token failed", status=500, token_failure=True),
    ],
    ids=["401", "403", "token"],
)
def test_a_run_jamf_refused_the_sign_in_for_skips_the_app_check_and_counts_it(error):
    jamf, store = FakeJamf(), MemoryStore([track(since=ago(20))])
    jamf.ipad("5512", installed=14)
    jamf.commands("5512", completed=APPS)
    s = summary(("5600", ENROLLED))
    s.aborted, s.abort_error = True, error
    counts, _s, lines = run(jamf, store, s)
    # No Jamf call would get past the sign-in, so none is made and the list is left alone.
    assert lines == [
        {"event": "app_check_skipped", "reason": "sign_in_refused"},
        {"event": "app_check_untracked", "device_id": "5600"},
    ]
    assert counts.counts() == {"AppsMissing": 0, "AppCheckFailed": 0, "AppCheckSkipped": 1}
    assert (jamf.calls, store.loads, store.saves) == ([], 0, [])


@pytest.mark.parametrize(
    "error",
    [HttpError("PATCH failed: HTTP 503", status=503), JamfError("unreadable"), None],
    ids=["503", "unreadable", "none"],
)
def test_a_run_stopped_for_another_reason_still_checks_apps(error):
    jamf, store = FakeJamf(), MemoryStore([track(since=ago(20))])
    jamf.ipad("5512", installed=14)
    jamf.commands("5512", completed=APPS)
    s = summary()
    s.aborted, s.abort_error = error is not None, error
    counts, _s, lines = run(jamf, store, s)
    assert lines == [{"event": "app_check_complete", "device_id": "5512", "apps": 14}]
    assert counts.counts() == ZERO


def test_a_preview_or_a_run_with_no_store_is_skipped_for_that_before_a_refused_sign_in():
    s = summary()
    s.aborted, s.abort_error = True, HttpError("GET failed: HTTP 403", status=403)
    counts, _s, lines = run(FakeJamf(), MemoryStore(), s, writes=False)
    assert (lines, counts.counts()) == (
        [{"event": "app_check_skipped", "reason": "writes_off"}],
        ZERO,
    )
    counts, _s, lines = run(FakeJamf(), None, s)
    assert (lines, counts.counts()) == (
        [{"event": "app_check_skipped", "reason": "no_store"}],
        ZERO,
    )


# An iPad Jamf sent no Install App command


@pytest.mark.parametrize(("minutes", "missing"), [(59, False), (60, True)])
def test_an_ipad_jamf_sent_no_app_command_needs_a_person_with_its_own_reason(minutes, missing):
    jamf, store = FakeJamf(), MemoryStore([track(since=ago(minutes))])
    jamf.ipad("5512")
    jamf.commands("5512")  # a history with no Install App command since the enrollment
    counts, s, lines = run(jamf, store)
    if not missing:
        assert lines == [{"event": "app_check_waiting", "device_id": "5512"}]
        assert (s.needing, counts.apps_missing) == ([], 0)
        return
    assert lines == [
        {"event": "app_check_missing", "device_id": "5512", "reason": "no_install_commands"}
    ]
    assert counts.counts() == {"AppsMissing": 1, "AppCheckFailed": 0, "AppCheckSkipped": 0}
    assert [
        (n["status"], n["apps_installed"], n["apps_expected"], n["apps_missing"]) for n in s.needing
    ] == [("apps_missing", 0, 0, None)]
    assert store.items[0].state == "missing"


def test_an_ipad_short_of_apps_jamf_sent_has_no_reason_on_its_line():
    jamf, store = FakeJamf(), MemoryStore([track(since=ago(60))])
    jamf.ipad("5512", installed=3)
    jamf.commands("5512", completed=APPS[:3], pending=APPS[3:])
    _counts, _s, lines = run(jamf, store)
    assert lines == [{"event": "app_check_missing", "device_id": "5512"}]


def test_the_email_for_an_ipad_jamf_sent_no_app_command_says_so_and_shows_no_count():
    from jamf_automations.alerting.forwarder import compose

    none_sent = {"apps_installed": 2, "apps_expected": 0, "apps_missing": None}
    subject, body = compose(apps_message(minutes_since_enrolled=95, **none_sent), ENV_MAIL)
    assert subject == (
        "[jamf-automations] Shared iPad Asset Tag 10000000000001 is missing apps after its release"
    )
    lines = body.splitlines()
    assert lines[0] == (
        "What happened: Shared iPad Asset Tag 10000000000001 (Jamf id 5512) was released, "
        "and Jamf sent no Install App command since enrollment, 95 minutes after it enrolled."
    )
    assert lines[1] == (
        "What it means: No app install is under way, so students on it are missing managed "
        "apps. The release job does not install apps. Another email comes for this iPad only "
        "if its status changes or it enrolls again."
    )
    assert lines[2] == (
        "What to do: Open its record in Jamf and check that it has left the hold group and is "
        "in the scope of the managed apps, then update its inventory, which starts the install "
        "commands (Jamf link below)."
    )
    assert "Apps: Jamf sent no Install App command since enrollment" in lines
    assert [x for x in lines if " of 0" in x or "Not installed:" in x] == []
    assert "support.jamf.com/en/articles/11037810" in body


def test_the_apps_missing_status_line_holds_for_an_ipad_jamf_sent_no_app_command():
    from jamf_automations.alerting.forwarder import STATUS_TEXT

    assert STATUS_TEXT["apps_missing"].startswith(
        "released, but Jamf does not show its apps installed; "
        "check on the iPad that the managed apps are there"
    )


# Failed history reads are sorted as the release's are (release.unanswered_read and
# release.sign_in_refused).


def due_for_reads(jamf, count):
    """count tracked iPads, each due for a history read, and the store that holds them."""
    ids = [str(5601 + n) for n in range(count)]
    for d in ids:
        jamf.ipad(d)
        jamf.commands(d, pending=APPS)
    return ids, MemoryStore([track(d, since=ago(15)) for d in ids])


@pytest.mark.parametrize(
    "error",
    [
        HttpError("GET timed out", no_reply=True),
        HttpError("GET failed: URLError"),
        HttpError("GET failed: HTTP 503", status=503),
    ],
    ids=["no_reply", "not_reached", "503"],
)
def test_the_app_check_reads_no_more_histories_after_three_in_a_row_jamf_did_not_answer(error):
    jamf = FakeJamf()
    ids, store = due_for_reads(jamf, 6)
    for d in ids:
        jamf.fail_history[d] = error
    counts, s, lines = run(jamf, store)
    assert [p.split("/")[4] for p in jamf.history_reads()] == ids[:3]
    assert counts.counts() == {"AppsMissing": 0, "AppCheckFailed": 3, "AppCheckSkipped": 0}
    skipped = [x for x in lines if x["event"] == "app_check_skipped"]
    assert skipped == [{"event": "app_check_skipped", "reason": "unanswered_read_limit"}]
    # Every iPad is still followed, and none was decided.
    assert ([t.device_id for t in store.items], s.needing) == (ids, [])
    assert [t.last_read for t in store.items] == [""] * 6


@pytest.mark.parametrize(
    "between",
    [None, HttpError("GET failed: HTTP 500", status=500), "command_time"],
    ids=["read", "500", "command_time"],
)
def test_an_app_check_read_jamf_answers_starts_the_count_of_unanswered_reads_again(between):
    jamf = FakeJamf()
    ids, store = due_for_reads(jamf, 6)
    for d in (ids[0], ids[1], ids[3], ids[4]):
        jamf.fail_history[d] = HttpError("GET timed out", no_reply=True)
    if between == "command_time":
        # Jamf answered, with a command time that is no time.
        odd = {"name": f"Install App - {APPS[0]}", "date_time_failed_epoch": -1}
        jamf.history[ids[2]]["failed"] = [odd]
    elif between is not None:
        jamf.fail_history[ids[2]] = between
    _counts, _s, lines = run(jamf, store)
    assert [p.split("/")[4] for p in jamf.history_reads()] == ids
    assert [x for x in lines if x["event"] == "app_check_skipped"] == []


@pytest.mark.parametrize(
    "error",
    [
        HttpError("GET failed: HTTP 401", status=401),
        HttpError("GET failed: HTTP 403", status=403),
        HttpError("token failed", token_failure=True),
    ],
    ids=["401", "403", "token"],
)
def test_a_sign_in_jamf_refuses_at_an_app_check_read_ends_the_reads(error):
    jamf = FakeJamf()
    ids, store = due_for_reads(jamf, 4)
    jamf.fail_history[ids[0]] = error
    counts, s, lines = run(jamf, store)
    # Jamf would refuse every later read the same way.
    assert [p.split("/")[4] for p in jamf.history_reads()] == ids[:1]
    assert counts.counts() == {"AppsMissing": 0, "AppCheckFailed": 1, "AppCheckSkipped": 0}
    failed = [x for x in lines if x["event"] == "app_check_failed"]
    assert [(x["step"], x["device_id"]) for x in failed] == [("read_commands", ids[0])]
    assert ([t.device_id for t in store.items], s.needing) == (ids, [])


def test_a_bool_is_no_command_time():
    # JSON true is an int to Python (1): read as a time it would date the command in 1970,
    # before any enrollment, and the command would not count. It is a command with no time.
    jamf, store = FakeJamf(), MemoryStore([track(since=ago(10))])
    jamf.ipad("5512", installed=14)
    jamf.commands("5512", completed=APPS)
    late = {"name": "Install App - Late App (Push)", "date_time_issued_epoch": True}
    jamf.history["5512"]["pending"] = [late]
    _counts, _s, lines = run(jamf, store)
    # Pending with no time: the app is expected and not yet installed, so the iPad waits.
    assert [x["event"] for x in lines] == ["app_check_waiting"]
    cmds = app_check.read_commands(jamf, "5512", datetime(2026, 12, 8, 22, 30, tzinfo=UTC))
    assert (len(cmds.expected), cmds.pending) == (15, ("Late App (Push)",))
