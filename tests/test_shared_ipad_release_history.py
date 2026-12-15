# ABOUTME: Tests for the release job's send history store (DynamoDB through a fake client): the
# ABOUTME: rows it reads and writes, re-enrollment resets, unprocessed keys and failures.
import re

import pytest
from botocore.exceptions import ClientError

from jamf_automations.shared_ipad_release.history import (
    CALL_SECONDS,
    CLIENT_CONFIG,
    MARK_TTL_DAYS,
    TTL_DAYS,
    DynamoHistory,
    HistoryError,
    Notified,
    RunState,
    SeenRecord,
    SendRecord,
    Tracked,
    by_family,
    mark_family,
)

TABLE = "jamf-automations-shared-ipad-release-history"


class FakeDynamo:
    """Holds items in memory and answers batch_get_item and put_item like DynamoDB."""

    def __init__(self):
        self.items = {}
        self.unprocessed_once = set()
        self.calls = []
        self.fail = None

    def batch_get_item(self, RequestItems):
        self.calls.append(("batch_get_item", RequestItems))
        if self.fail:
            raise self.fail
        req = RequestItems[TABLE]
        assert req["ConsistentRead"] is True
        assert len(req["Keys"]) <= 100
        ids = [k["device_id"]["S"] for k in req["Keys"]]
        assert len(ids) == len(set(ids)), "BatchGetItem refuses duplicate keys"
        found, left = [], []
        for key in req["Keys"]:
            dev = key["device_id"]["S"]
            if dev in self.unprocessed_once:
                self.unprocessed_once.discard(dev)
                left.append(key)
            elif dev in self.items:
                found.append(self.items[dev])
        out = {"Responses": {TABLE: found}}
        if left:
            out["UnprocessedKeys"] = {TABLE: {"Keys": left, "ConsistentRead": True}}
        return out

    def put_item(self, TableName, Item):
        self.calls.append(("put_item", TableName))
        if self.fail:
            raise self.fail
        assert TableName == TABLE
        self.items[Item["device_id"]["S"]] = Item


def stored(
    dev,
    enrolled,
    sends,
    outcome,
    first="2026-11-18T19:50:00Z",
    last="2026-11-18T19:55:00Z",
    accepted=None,
):
    if accepted is None:
        accepted = 0 if outcome == "refused" else sends
    return {
        "accepted": {"N": str(accepted)},
        "device_id": {"S": dev},
        "enrolled": {"S": enrolled},
        "sends": {"N": str(sends)},
        "first_sent": {"S": first},
        "last_sent": {"S": last},
        "last_outcome": {"S": outcome},
        "expires": {"N": "1"},
    }


def no_sleep(_seconds):
    return None


def test_load_returns_one_record_per_stored_ipad_and_none_for_the_rest():
    d = FakeDynamo()
    d.items["5512"] = stored("5512", "2026-11-18T19:29:00Z", 2, "sent")
    h = DynamoHistory(d, TABLE, sleep=no_sleep)
    assert h.load(["5512", "5523"]) == {
        "5512": SendRecord(
            "2026-11-18T19:29:00Z", 2, "2026-11-18T19:50:00Z", "2026-11-18T19:55:00Z", "sent", 2
        )
    }


def test_load_asks_for_at_most_100_keys_a_call():
    d = FakeDynamo()
    h = DynamoHistory(d, TABLE, sleep=no_sleep)
    assert h.load([str(5000 + i) for i in range(250)]) == {}
    sizes = [len(c[1][TABLE]["Keys"]) for c in d.calls]
    assert sizes == [100, 100, 50]


def test_load_asks_again_for_unprocessed_keys():
    d = FakeDynamo()
    d.items["5512"] = stored("5512", "2026-11-18T19:29:00Z", 1, "refused")
    d.unprocessed_once.add("5512")
    h = DynamoHistory(d, TABLE, sleep=no_sleep)
    assert h.load(["5512"])["5512"].last_outcome == "refused"
    assert len(d.calls) == 2


def test_load_fails_loudly_when_keys_stay_unprocessed():
    d = FakeDynamo()

    class Stuck(FakeDynamo):
        def batch_get_item(self, RequestItems):
            self.calls.append(1)
            return {
                "Responses": {TABLE: []},
                "UnprocessedKeys": {TABLE: RequestItems[TABLE]},
            }

    d = Stuck()
    with pytest.raises(HistoryError, match="unprocessed"):
        DynamoHistory(d, TABLE, sleep=no_sleep).load(["5512"])
    assert len(d.calls) == 4


def failed_read(db, read, key):
    """read fails on the row stored under key, names the key only when the job writes such a
    key, and leaves the table as it was."""
    before = {k: dict(v) for k, v in db.items.items()}
    named = re.fullmatch(r"(seen#|notified#)?[0-9]+|run#last|tracked#sends|notified#singles", key)
    with pytest.raises(HistoryError) as failure:
        read(DynamoHistory(db, TABLE, sleep=no_sleep))
    assert str(failure.value) == (f"malformed_row:{key}" if named else "malformed_row")
    assert db.items == before
    assert [c[0] for c in db.calls] == ["batch_get_item"]


def set_aside(db, read, key):
    """read gives no row for the iPad whose own row is stored under key in another shape,
    names that iPad, and leaves the table as it was. Returns what it read. A key that is no
    one iPad's fails the read (failed_read)."""
    own = re.fullmatch(r"(?:seen#|notified#)?([0-9]{1,20})", key, re.ASCII)
    if own is None:
        failed_read(db, read, key)
        return None
    before = {k: dict(v) for k, v in db.items.items()}
    got = read(DynamoHistory(db, TABLE, sleep=no_sleep))
    assert got.malformed == frozenset({own.group(1)})
    assert own.group(1) not in (got if isinstance(got, dict) else got[0])
    assert db.items == before
    assert [c[0] for c in db.calls] == ["batch_get_item"]
    return got


def test_load_sets_aside_a_send_row_of_the_wrong_shape_and_names_its_ipad():
    d = FakeDynamo()
    d.items["5512"] = {"device_id": {"S": "5512"}, "sends": {"N": "x"}}
    assert set_aside(d, lambda h: h.load(["5512"]), "5512") == {}


def test_one_send_row_of_the_wrong_shape_leaves_the_good_rows_read():
    d = FakeDynamo()
    d.items["5511"] = stored("5511", "2026-11-18T19:29:00Z", 2, "sent")
    d.items["5512"] = {"device_id": {"S": "5512"}, "sends": {"N": "x"}}
    d.items["5513"] = {"device_id": {"S": "5513"}}
    before = {k: dict(v) for k, v in d.items.items()}
    got = DynamoHistory(d, TABLE, sleep=no_sleep).load(["5511", "5512", "5513"])
    assert got == {
        "5511": SendRecord(
            "2026-11-18T19:29:00Z", 2, "2026-11-18T19:50:00Z", "2026-11-18T19:55:00Z", "sent", 2
        )
    }
    assert got.malformed == frozenset({"5512", "5513"})
    assert d.items == before


def test_a_read_with_every_row_in_shape_names_no_ipad():
    d = FakeDynamo()
    d.items["5511"] = stored("5511", "2026-11-18T19:29:00Z", 2, "sent")
    h = DynamoHistory(d, TABLE, sleep=no_sleep)
    assert h.load(["5511", "5512"]).malformed == frozenset()
    assert h.load_state(["5511"]).malformed == frozenset()
    assert h.load_notified(["5511"]).malformed == frozenset()
    assert (RunState({}, None, ()).malformed, Notified({}, {}, {}).malformed) == (
        frozenset(),
        frozenset(),
    )


@pytest.mark.parametrize(
    "dev", ["\u0665\u0665\u0661\u0662", "\uff15\uff15\uff11\uff12", "5512\n", ""]
)
def test_load_fails_on_a_row_whose_device_id_is_not_ascii_digits_and_does_not_name_it(dev):
    d = FakeDynamo()
    d.items[dev] = stored(dev, "2026-11-18T19:29:00Z", 2, "sent")
    failed_read(d, lambda h: h.load([dev]), dev)


def test_record_starts_a_row_and_counts_later_sends_for_the_same_enrollment():
    d = FakeDynamo()
    h = DynamoHistory(d, TABLE, sleep=no_sleep, epoch=lambda: 1_000_000)
    first = h.record("5512", "2026-11-18T19:29:00Z", "sent", "2026-11-18T19:45:00Z", None)
    assert first == SendRecord(
        "2026-11-18T19:29:00Z", 1, "2026-11-18T19:45:00Z", "2026-11-18T19:45:00Z", "sent", 1
    )
    second = h.record("5512", "2026-11-18T19:29:00Z", "refused", "2026-11-18T19:50:00Z", first)
    assert second == SendRecord(
        "2026-11-18T19:29:00Z", 2, "2026-11-18T19:45:00Z", "2026-11-18T19:50:00Z", "refused", 1
    )
    item = d.items["5512"]
    assert (item["sends"], item["accepted"]) == ({"N": "2"}, {"N": "1"})
    assert item["expires"] == {"N": str(1_000_000 + TTL_DAYS * 86400)}


def test_record_starts_over_when_the_ipad_enrolled_again():
    d = FakeDynamo()
    h = DynamoHistory(d, TABLE, sleep=no_sleep, epoch=lambda: 1)
    old = SendRecord(
        "2026-11-17T19:29:00Z", 5, "2026-11-17T19:45:00Z", "2026-11-17T20:45:00Z", "sent", 5
    )
    new = h.record("5512", "2026-11-18T19:29:00Z", "sent", "2026-11-18T19:45:00Z", old)
    assert (new.sends, new.first_sent, new.enrolled) == (
        1,
        "2026-11-18T19:45:00Z",
        "2026-11-18T19:29:00Z",
    )


@pytest.mark.parametrize("outcome", ["", "deferred", "Sent"])
def test_record_refuses_an_unknown_outcome(outcome):
    with pytest.raises(ValueError, match="outcome"):
        DynamoHistory(FakeDynamo(), TABLE, sleep=no_sleep).record(
            "5512", "2026-11-18T19:29:00Z", outcome, "2026-11-18T19:45:00Z", None
        )


@pytest.mark.parametrize("method", ["load", "record"])
def test_a_dynamodb_error_comes_back_as_a_history_error_naming_only_its_code(method):
    d = FakeDynamo()
    d.fail = ClientError(
        {"Error": {"Code": "AccessDeniedException", "Message": "arn:aws:iam::123:role/x"}},
        "BatchGetItem",
    )
    h = DynamoHistory(d, TABLE, sleep=no_sleep)
    with pytest.raises(HistoryError) as e:
        if method == "load":
            h.load(["5512"])
        else:
            h.record("5512", "2026-11-18T19:29:00Z", "sent", "2026-11-18T19:45:00Z", None)
    assert str(e.value) == "AccessDeniedException"
    assert "arn" not in str(e.value)


def test_load_asks_once_for_an_id_listed_twice():
    d = FakeDynamo()
    d.items["5512"] = stored("5512", "2026-11-18T19:29:00Z", 2, "sent")
    assert list(DynamoHistory(d, TABLE, sleep=no_sleep).load(["5512", "5512"])) == ["5512"]


@pytest.mark.parametrize("method", ["load", "record"])
def test_no_call_starts_without_call_seconds_left_in_the_run(method):
    d = FakeDynamo()
    h = DynamoHistory(d, TABLE, sleep=no_sleep, time_left=lambda: CALL_SECONDS - 0.1)
    with pytest.raises(HistoryError, match=r"^out_of_time$"):
        if method == "load":
            h.load(["5512"])
        else:
            h.record("5512", "2026-11-18T19:29:00Z", "sent", "2026-11-18T19:45:00Z", None)
    assert d.calls == []


def test_asking_again_for_unprocessed_keys_stops_when_the_run_is_out_of_time():
    d = FakeDynamo()
    d.unprocessed_once.add("5512")
    left = iter([CALL_SECONDS, CALL_SECONDS - 1])
    h = DynamoHistory(d, TABLE, sleep=no_sleep, time_left=lambda: next(left))
    with pytest.raises(HistoryError, match=r"^out_of_time$"):
        h.load(["5512"])
    assert len(d.calls) == 1


def test_one_call_fits_its_time_budget_at_the_client_limits():
    # botocore Config: total_max_attempts counts the first request; each attempt waits at most
    # connect_timeout plus read_timeout; standard mode backs off at most 1 s for throttling before
    # a second attempt, raised by up to 5 s for a retry-after header (boto3 retries guide).
    attempts = CLIENT_CONFIG["retries"]["total_max_attempts"]
    per_attempt = CLIENT_CONFIG["connect_timeout"] + CLIENT_CONFIG["read_timeout"]
    assert CLIENT_CONFIG == {
        "connect_timeout": 2,
        "read_timeout": 2,
        "retries": {"total_max_attempts": 2, "mode": "standard"},
    }
    assert attempts * per_attempt + (attempts - 1) * (1 + 5) <= CALL_SECONDS == 15


@pytest.mark.parametrize(("name", "count"), [("sends", True), ("accepted", True)])
def test_a_bool_is_no_count_in_a_send_row(name, count):
    d = FakeDynamo()
    row = stored("5512", "2026-11-18T19:29:00Z", 1, "sent")
    assert (row["sends"], row["accepted"]) == ({"N": "1"}, {"N": "1"})
    row[name] = {"N": count}
    d.items["5512"] = row
    assert set_aside(d, lambda h: h.load(["5512"]), "5512") == {}


@pytest.mark.parametrize("accepted", [None, "x", "-1", "3"])
def test_load_sets_aside_a_row_with_a_missing_or_impossible_accepted_count(accepted):
    d = FakeDynamo()
    row = stored("5512", "2026-11-18T19:29:00Z", 2, "sent")
    if accepted is None:
        del row["accepted"]
    else:
        row["accepted"] = {"N": accepted}
    d.items["5512"] = row
    assert set_aside(d, lambda h: h.load(["5512"]), "5512") == {}


def test_notified_marks_round_trip_per_enrollment_and_never_read_as_send_rows():
    db = FakeDynamo()
    h = DynamoHistory(db, TABLE, epoch=lambda: 1_000_000)
    h.mark_notified(
        "5512",
        {"release": ("2026-11-18T19:15:00Z", {"writes_off", "refused"})},
        "2026-11-18T20:00:00Z",
    )
    h.mark_notified("5523", {"release": ("none", {"no_enrolled_date"})}, "2026-11-18T20:00:00Z")
    item = db.items["notified#5512"]
    assert item["families"] == {
        "M": {
            "release": {
                "M": {
                    "key": {"S": "2026-11-18T19:15:00Z"},
                    "statuses": {"S": "refused,writes_off"},
                }
            }
        }
    }
    # A mark outlives a stuck iPad's week; a send row (TTL_DAYS) needs only minutes.
    assert MARK_TTL_DAYS == 90 > TTL_DAYS
    assert item["expires"] == {"N": str(1_000_000 + MARK_TTL_DAYS * 86400)}
    assert h.load_notified(["5512", "5523", "5001"]) == Notified(
        {
            "5512": {"release": ("2026-11-18T19:15:00Z", frozenset({"refused", "writes_off"}))},
            "5523": {"release": ("none", frozenset({"no_enrolled_date"}))},
        },
        {},
        {},
    )
    # A send-row read never returns a mark, and a mark read never returns a send row.
    db.items["5001"] = stored("5001", "2026-11-18T19:15:00Z", 1, "sent")
    assert h.load(["5512", "5523", "5001"]).keys() == {"5001"}
    assert h.load_notified(["5001"]) == Notified({}, {}, {})


E_OLD, E_NEW = "2026-11-18T19:15:00Z", "2026-11-18T19:40:00Z"


def test_a_mark_keeps_one_key_for_each_family_of_statuses():
    db = FakeDynamo()
    h = DynamoHistory(db, TABLE)
    mark = {
        "waiting": (E_NEW, {"held_without_enrollment", "history_unreadable"}),
        "released_during_setup": (E_OLD, {"released_during_setup"}),
        "apps_missing": (E_NEW, {"apps_missing"}),
        "release": ("none", {"no_enrolled_date"}),
    }
    h.mark_notified("5512", mark, "2026-11-18T20:00:00Z")
    assert h.load_notified(["5512"]).marks == {
        "5512": {family: (key, frozenset(statuses)) for family, (key, statuses) in mark.items()}
    }


def test_every_needs_a_person_status_has_a_family_and_the_waiting_two_share_one():
    from jamf_automations.shared_ipad_release import release

    families = {status: mark_family(status) for status in release.NEEDS_PERSON}
    assert {s for s, f in families.items() if f == "waiting"} == release.WAITING_STATUSES
    assert families["released_during_setup"] == "released_during_setup"
    assert families["apps_missing"] == "apps_missing"
    rest = (
        release.NEEDS_PERSON - release.WAITING_STATUSES - {"released_during_setup", "apps_missing"}
    )
    assert {families[s] for s in rest} == {"release"}
    assert len(rest) == 8


def test_a_mark_written_with_one_key_for_the_ipad_reads_as_that_key_for_each_family():
    # The row shape before marks had families: one enrollment and every status emailed in it.
    db = FakeDynamo()
    db.items["notified#5512"] = {
        "device_id": {"S": "notified#5512"},
        "enrolled": {"S": E_OLD},
        "statuses": {"S": "apps_missing,held_without_enrollment,history_unreadable,refused"},
        "notified_at": {"S": "2026-11-18T20:00:00Z"},
        "expires": {"N": "1"},
    }
    assert DynamoHistory(db, TABLE).load_notified(["5512"]).marks == {
        "5512": {
            "waiting": (E_OLD, frozenset({"held_without_enrollment", "history_unreadable"})),
            "apps_missing": (E_OLD, frozenset({"apps_missing"})),
            "release": (E_OLD, frozenset({"refused"})),
        }
    }
    assert by_family(E_OLD, {"writes_off", "refused"}) == {
        "release": (E_OLD, frozenset({"writes_off", "refused"}))
    }


def families_item(families):
    return {
        "device_id": {"S": "notified#5512"},
        "families": {"M": families} if isinstance(families, dict) else {"S": families},
    }


@pytest.mark.parametrize(
    "item",
    [
        {"device_id": {"S": "notified#55 12"}, "enrolled": {"S": "none"}, "statuses": {"S": "x"}},
        {
            "device_id": {"S": "notified#5512"},
            "enrolled": {"S": "free text"},
            "statuses": {"S": "x"},
        },
        {"device_id": {"S": "notified#5512"}, "enrolled": {"S": "none"}, "statuses": {"S": "A b"}},
        {"device_id": {"S": "notified#5512"}, "enrolled": {"S": "none"}, "statuses": {"S": ""}},
        {"device_id": {"S": "notified#5512"}, "enrolled": {"S": "none"}},
        {"device_id": {"S": "notified#5512"}},
        families_item({}),
        families_item("release"),
        families_item({"release": {"S": "none"}}),
        families_item({"release": {"M": {"key": {"S": "none"}}}}),
        families_item({"release": {"M": {"statuses": {"S": "refused"}}}}),
        families_item({"release": {"M": {"key": {"S": "free text"}, "statuses": {"S": "x"}}}}),
        families_item({"release": {"M": {"key": {"S": "none"}, "statuses": {"S": "A b"}}}}),
        families_item({"release": {"M": {"key": {"S": "none"}, "statuses": {"S": ""}}}}),
        families_item({"Free Text": {"M": {"key": {"S": "none"}, "statuses": {"S": "x"}}}}),
        # One family of the wrong shape leaves the whole mark unread.
        families_item(
            {
                "release": {"M": {"key": {"S": "none"}, "statuses": {"S": "refused"}}},
                "waiting": {"M": {"key": {"S": "free text"}, "statuses": {"S": "x"}}},
            }
        ),
    ],
)
def test_a_mark_of_the_wrong_shape_is_set_aside_and_one_keyed_for_no_ipad_fails_the_read(item):
    db = FakeDynamo()
    key = item["device_id"]["S"]
    db.items[key] = item
    db.items["notified#5511"] = {
        "device_id": {"S": "notified#5511"},
        "enrolled": {"S": "none"},
        "statuses": {"S": "refused"},
    }
    got = set_aside(db, lambda h: h.load_notified(["5511", "5512", "55 12"]), key)
    assert (got is None) == (key == "notified#55 12")
    if got is not None:
        # The mark in shape is read, and the times with it.
        assert got == Notified(
            {"5511": {"release": ("none", frozenset({"refused"}))}}, {}, {}, frozenset({"5512"})
        )


def test_notified_failures_raise_history_error_with_the_code_only():
    db = FakeDynamo()
    db.fail = ClientError({"Error": {"Code": "AccessDeniedException", "Message": "x"}}, "Op")
    h = DynamoHistory(db, TABLE)
    with pytest.raises(HistoryError, match=r"^AccessDeniedException$"):
        h.load_notified(["5512"])
    with pytest.raises(HistoryError, match=r"^AccessDeniedException$"):
        h.mark_notified("5512", {"release": ("none", {"writes_off"})}, "2026-11-18T20:00:00Z")
    with pytest.raises(HistoryError, match=r"^AccessDeniedException$"):
        h.save_singles({"refused": ["2026-11-18T20:00:00Z"]}, {})


def test_notified_calls_respect_the_run_budget():
    h = DynamoHistory(FakeDynamo(), TABLE, time_left=lambda: CALL_SECONDS - 1)
    with pytest.raises(HistoryError, match="out_of_time"):
        h.load_notified(["5512"])
    with pytest.raises(HistoryError, match="out_of_time"):
        h.mark_notified("5512", {"release": ("none", {"writes_off"})}, "2026-11-18T20:00:00Z")
    with pytest.raises(HistoryError, match="out_of_time"):
        h.save_singles({"refused": ["2026-11-18T20:00:00Z"]}, {})


@pytest.mark.parametrize(
    "args",
    [
        ("55 12", {"release": ("none", {"writes_off"})}),
        ("5512", {"release": ("yesterday", {"writes_off"})}),
        ("5512", {"release": ("none", set())}),
        ("5512", {"release": ("none", {"Writes Off"})}),
        ("5512", {"Free Text": ("none", {"writes_off"})}),
        ("5512", {}),
        (
            "5512",
            {"release": ("none", {"writes_off"}), "waiting": ("yesterday", {"history_unreadable"})},
        ),
    ],
)
def test_a_mark_of_the_wrong_shape_is_never_written(args):
    db = FakeDynamo()
    with pytest.raises(ValueError, match="bad mark"):
        DynamoHistory(db, TABLE).mark_notified(*args, "2026-11-18T20:00:00Z")
    assert db.items == {}


S1, S2, S3 = "2026-11-18T19:50:00Z", "2026-11-18T19:55:00Z", "2026-11-18T20:00:00Z"


def test_the_times_of_single_emails_round_trip_by_status_and_come_with_the_marks():
    db = FakeDynamo()
    h = DynamoHistory(db, TABLE, epoch=lambda: 1_000_000)
    h.mark_notified("5512", {"release": ("none", {"writes_off"})}, S3)
    h.save_singles(
        {"held_without_enrollment": [S1, S2, S3], "refused": (S3,)}, {"apps_missing": S2}
    )
    assert db.items["notified#singles"] == {
        "device_id": {"S": "notified#singles"},
        "sent": {
            "M": {
                "held_without_enrollment": {"S": f"{S1},{S2},{S3}"},
                "refused": {"S": S3},
            }
        },
        "listed": {"M": {"apps_missing": {"S": S2}}},
        "expires": {"N": str(1_000_000 + TTL_DAYS * 86400)},
    }
    db.calls.clear()
    assert h.load_notified(["5512"]) == Notified(
        {"5512": {"release": ("none", frozenset({"writes_off"}))}},
        {"held_without_enrollment": (S1, S2, S3), "refused": (S3,)},
        {"apps_missing": S2},
    )
    # One read for the marks and the times together.
    assert [c[0] for c in db.calls] == ["batch_get_item"]
    keys = db.calls[0][1][TABLE]["Keys"]
    assert keys == [{"device_id": {"S": "notified#5512"}}, {"device_id": {"S": "notified#singles"}}]
    # The row is no send row and no run state: a read that asks for it as one fails.
    assert h.load(["5512"]) == {}
    with pytest.raises(HistoryError, match=r"^malformed_row:notified#singles$"):
        h.load(["notified#singles"])
    assert h.load_state(["5512"]) == RunState({}, None, ())
    h.save_singles({}, {})
    assert h.load_notified([]) == Notified({}, {}, {})


@pytest.mark.parametrize(
    "sent",
    [
        {"S": "refused"},
        {"M": {"refused": {"S": "yesterday"}}},
        {"M": {"refused": {"S": ""}}},
        {"M": {"refused": {"N": "3"}}},
        {"M": {"Free Text": {"S": S1}}},
        {"M": {"refused": {"S": S1}, "writes_off": {"S": f"{S1},soon"}}},
        {"M": {"refused": {"S": ",".join([S1] * 11)}}},
    ],
)
def test_a_singles_row_of_the_wrong_shape_is_a_failed_read(sent):
    db = FakeDynamo()
    db.items["notified#singles"] = {"device_id": {"S": "notified#singles"}, "sent": sent}
    failed_read(db, lambda h: h.load_notified([]), "notified#singles")


def test_a_singles_row_with_no_single_email_times_at_all_is_a_failed_read():
    db = FakeDynamo()
    db.items["notified#singles"] = {
        "device_id": {"S": "notified#singles"},
        "listed": {"M": {"refused": {"S": S1}}},
    }
    failed_read(db, lambda h: h.load_notified([]), "notified#singles")


@pytest.mark.parametrize(
    "sent",
    [
        {"Free Text": [S1]},
        {"refused": ["yesterday"]},
        {"refused": []},
        {"refused": [S1] * 11},
        {"refused": [S1], "writes_off": [S1, "soon"]},
    ],
)
def test_single_email_times_of_the_wrong_shape_are_never_written(sent):
    db = FakeDynamo()
    with pytest.raises(ValueError, match="bad singles"):
        DynamoHistory(db, TABLE).save_singles(sent, {})
    assert db.items == {}


def test_single_email_times_stored_with_no_list_time_read_back():
    db = FakeDynamo()
    h = DynamoHistory(db, TABLE, epoch=lambda: 1_000_000)
    h.save_singles({"refused": [S1, S2]}, {})
    assert db.items["notified#singles"]["listed"] == {"M": {}}
    assert h.load_notified([]) == Notified({}, {"refused": (S1, S2)}, {})
    h.save_singles({}, {"refused": S3})
    assert h.load_notified([]) == Notified({}, {}, {"refused": S3})


def test_a_singles_row_with_no_list_times_reads_as_no_list():
    db = FakeDynamo()
    db.items["notified#singles"] = {
        "device_id": {"S": "notified#singles"},
        "sent": {"M": {"refused": {"S": S1}}},
    }
    assert DynamoHistory(db, TABLE).load_notified([]) == Notified({}, {"refused": (S1,)}, {})


@pytest.mark.parametrize(
    "listed",
    [
        {"S": S1},
        {"M": {"Free Text": {"S": S1}}},
        {"M": {"refused": {"S": "yesterday"}}},
        {"M": {"refused": {"N": "5"}}},
        {"M": {"refused": {"S": f"{S1},{S2}"}}},
        {"M": {"writes_off": {"S": S1}, "refused": {"S": ""}}},
    ],
)
def test_list_times_of_the_wrong_shape_are_a_failed_read(listed):
    db = FakeDynamo()
    db.items["notified#singles"] = {
        "device_id": {"S": "notified#singles"},
        "sent": {"M": {"refused": {"S": S1}}},
        "listed": listed,
    }
    failed_read(db, lambda h: h.load_notified([]), "notified#singles")


@pytest.mark.parametrize(
    "lists",
    [{"Free Text": S1}, {"refused": "yesterday"}, {"refused": None}, {"refused": [S1]}],
)
def test_list_times_of_the_wrong_shape_are_never_written(lists):
    db = FakeDynamo()
    with pytest.raises(ValueError, match="bad singles"):
        DynamoHistory(db, TABLE).save_singles({"refused": [S1]}, lists)
    assert db.items == {}


# Run state: what the job accepted and released per iPad, the last good run, and recent sends


def seen_item(
    dev,
    enrolled="",
    released_for="",
    waiting_since="",
    waiting_seen="",
    held_seen="",
    early_for="",
    configured_at="",
    void_for="",
    history_mark="",
    read_at="",
    ready_at="",
    unread_at="",
):
    return {
        "device_id": {"S": "seen#" + dev},
        "enrolled": {"S": enrolled},
        "released_for": {"S": released_for},
        "waiting_since": {"S": waiting_since},
        "waiting_seen": {"S": waiting_seen},
        "held_seen": {"S": held_seen},
        "early_for": {"S": early_for},
        "configured_at": {"S": configured_at},
        "void_for": {"S": void_for},
        "history_mark": {"S": history_mark},
        "read_at": {"S": read_at},
        "ready_at": {"S": ready_at},
        "unread_at": {"S": unread_at},
        "expires": {"N": "1"},
    }


def tracked_item(sends):
    return {"device_id": {"S": "tracked#sends"}, "sends": {"S": sends}, "expires": {"N": "1"}}


E1 = "2026-11-18T19:29:00Z"
E2 = "2026-11-18T19:47:00Z"
T1 = "2026-11-18T19:45:00Z"
T2 = "2026-11-18T19:50:00Z"


def test_an_empty_table_reads_as_no_state():
    d = FakeDynamo()
    assert DynamoHistory(d, TABLE, sleep=no_sleep).load_state(["5001"]) == RunState({}, None, ())
    (call,) = d.calls
    assert [k["device_id"]["S"] for k in call[1][TABLE]["Keys"]] == [
        "seen#5001",
        "run#last",
        "tracked#sends",
    ]


def test_state_round_trips_through_the_table_in_one_read():
    d = FakeDynamo()
    h = DynamoHistory(d, TABLE, sleep=no_sleep, epoch=lambda: 1_000_000)
    h.save_seen("5001", SeenRecord(E1, "", "", ""))
    h.save_seen("5002", SeenRecord("", E1, T1, T2, T2, E2, T1, E1, "41", T2, E2, T1))
    h.save_tracked([Tracked("5001", E1, T1), Tracked("5002", E1, T2)])
    h.save_last_run(T2)
    assert d.items["seen#5002"] == {
        "device_id": {"S": "seen#5002"},
        "enrolled": {"S": ""},
        "released_for": {"S": E1},
        "waiting_since": {"S": T1},
        "waiting_seen": {"S": T2},
        "held_seen": {"S": T2},
        "early_for": {"S": E2},
        "configured_at": {"S": T1},
        "void_for": {"S": E1},
        "history_mark": {"S": "41"},
        "read_at": {"S": T2},
        "ready_at": {"S": E2},
        "unread_at": {"S": T1},
        "expires": {"N": str(1_000_000 + MARK_TTL_DAYS * 86400)},
    }
    assert d.items["seen#5001"]["held_seen"] == d.items["seen#5001"]["early_for"] == {"S": ""}
    assert d.items["seen#5001"]["configured_at"] == {"S": ""}
    # A row holds the record's fields and no other.
    assert sorted(d.items["seen#5001"]) == sorted(["device_id", "expires", *SeenRecord._fields])
    assert SeenRecord._fields == (
        "enrolled",
        "released_for",
        "waiting_since",
        "waiting_seen",
        "held_seen",
        "early_for",
        "configured_at",
        "void_for",
        "history_mark",
        "read_at",
        "ready_at",
        "unread_at",
    )
    for name in ("void_for", "history_mark", "read_at", "ready_at", "unread_at"):
        assert d.items["seen#5001"][name] == {"S": ""}
    assert d.items["run#last"] == {
        "device_id": {"S": "run#last"},
        "at": {"S": T2},
        "expires": {"N": str(1_000_000 + TTL_DAYS * 86400)},
    }
    assert d.items["tracked#sends"] == {
        "device_id": {"S": "tracked#sends"},
        "sends": {"S": f'[["5001","{E1}","{T1}"],["5002","{E1}","{T2}"]]'},
        "expires": {"N": str(1_000_000 + TTL_DAYS * 86400)},
    }
    d.calls.clear()
    assert h.load_state(["5001", "5002", "5003"]) == RunState(
        {
            "5001": SeenRecord(E1, "", "", "", "", ""),
            "5002": SeenRecord("", E1, T1, T2, T2, E2, T1, E1, "41", T2, E2, T1),
        },
        T2,
        (Tracked("5001", E1, T1), Tracked("5002", E1, T2)),
    )
    assert [c[0] for c in d.calls] == ["batch_get_item"]


def test_state_rows_never_read_as_send_rows_or_marks_and_the_other_way_round():
    d = FakeDynamo()
    h = DynamoHistory(d, TABLE, sleep=no_sleep)
    h.save_seen("5001", SeenRecord(E1, E1, "", ""))
    h.save_last_run(T1)
    h.save_tracked([Tracked("5001", E1, T1)])
    # Each read asks only for its own kind of key, and finds none of the state rows.
    assert h.load(["5001"]) == {}
    assert h.load_notified(["5001"]) == Notified({}, {}, {})
    # Asked for as a send row, a state row is a failed read.
    for key in ("seen#5001", "run#last", "tracked#sends"):
        with pytest.raises(HistoryError) as failure:
            h.load([key])
        assert str(failure.value) == f"malformed_row:{key}"
    d.items["5002"] = stored("5002", E1, 1, "sent")
    h.mark_notified("5002", {"release": (E1, {"writes_off"})}, T1)
    assert h.load_state(["5002"]) == RunState({}, T1, (Tracked("5001", E1, T1),))
    # And a send row stored under a seen key is no seen row: the state read sets 5002 aside.
    d.items["seen#5002"] = stored("seen#5002", E1, 1, "sent")
    assert h.load_state(["5002"]) == RunState(
        {}, T1, (Tracked("5001", E1, T1),), frozenset({"5002"})
    )


@pytest.mark.parametrize(
    "item",
    [
        seen_item("55 12", E1),
        seen_item("٥٥١٢", E1),
        seen_item("5512", "yesterday"),
        seen_item("5512", E1, "free text"),
        seen_item("5512", E1, "", "2026-11-18 19:45:00"),
        seen_item("5512", E1, "", T1, T1 + "\n"),
        seen_item("5512", "٢٠٢٦-11-18T19:29:00Z"),
        {k: v for k, v in seen_item("5512", E1).items() if k != "waiting_seen"},
        {k: v for k, v in seen_item("5512", E1).items() if k != "held_seen"},
        {k: v for k, v in seen_item("5512", E1).items() if k != "early_for"},
        {k: v for k, v in seen_item("5512", E1).items() if k != "configured_at"},
        seen_item("5512", E1, configured_at="true"),
        seen_item("5512", E1, configured_at=T1 + "\n"),
        {**seen_item("5512", E1), "configured_at": {"BOOL": True}},
        {k: v for k, v in seen_item("5512", E1).items() if k != "void_for"},
        {k: v for k, v in seen_item("5512", E1).items() if k != "history_mark"},
        {k: v for k, v in seen_item("5512", E1).items() if k != "read_at"},
        seen_item("5512", E1, read_at="41"),
        seen_item("5512", E1, read_at="last run"),
        seen_item("5512", E1, read_at=T1 + "\n"),
        {k: v for k, v in seen_item("5512", E1).items() if k != "ready_at"},
        seen_item("5512", E1, ready_at="soon"),
        seen_item("5512", E1, ready_at=T1 + "\n"),
        {k: v for k, v in seen_item("5512", E1).items() if k != "unread_at"},
        seen_item("5512", E1, unread_at="failed"),
        seen_item("5512", E1, unread_at=T1 + "\n"),
        seen_item("5512", E1, void_for="yes"),
        seen_item("5512", E1, history_mark="-1"),
        seen_item("5512", E1, history_mark="4.5"),
        seen_item("5512", E1, history_mark="many"),
        seen_item("5512", E1, history_mark="٤١"),
        seen_item("5512", E1, history_mark="41\n"),
        seen_item("5512", E1, history_mark="1234567"),
        {**seen_item("5512", E1), "history_mark": {"N": "41"}},
        seen_item("5512", E1, held_seen="every run"),
        seen_item("5512", E1, held_seen=T1 + " "),
        seen_item("5512", E1, early_for="yes"),
        {**seen_item("5512", E1), "held_seen": {"N": "7"}},
        {**seen_item("5512", E1), "released_for": {"N": "7"}},
        {**seen_item("5512", E1), "enrolled": {"S": 7}},
    ],
)
def test_a_seen_row_of_the_wrong_shape_is_set_aside_and_one_keyed_for_no_ipad_fails_the_read(
    item,
):
    d = FakeDynamo()
    key = item["device_id"]["S"]
    d.items[key] = item
    d.items["seen#5511"] = seen_item("5511", E1)
    d.items["run#last"] = {"device_id": {"S": "run#last"}, "at": {"S": T1}}
    ids = ["5511", "5512", "55 12", "٥٥١٢"]
    got = set_aside(d, lambda h: h.load_state(ids), key)
    assert (got is None) == (key != "seen#5512")
    if got is not None:
        # The row in shape is read, and the rest of the state with it.
        assert got == RunState({"5511": SeenRecord(E1, "", "", "")}, T1, (), frozenset({"5512"}))


@pytest.mark.parametrize(
    "at", [{"S": ""}, {"S": "yesterday"}, {"S": T1 + "\n"}, {"S": 7}, {"N": "7"}, None]
)
def test_a_last_run_row_of_the_wrong_shape_is_a_failed_read(at):
    d = FakeDynamo()
    d.items["run#last"] = {"device_id": {"S": "run#last"}}
    if at is not None:
        d.items["run#last"]["at"] = at
    failed_read(d, lambda h: h.load_state([]), "run#last")


@pytest.mark.parametrize(
    "sends",
    [
        "",
        "not json",
        "{}",
        '"5001"',
        "[7]",
        '[["5001"]]',
        f'[["5001","{E1}"]]',
        f'[["5001","{E1}","{T1}","x"]]',
        f'[[5001,"{E1}","{T1}"]]',
        f'[["50 01","{E1}","{T1}"]]',
        f'[["5001","","{T1}"]]',
        f'[["5001","{E1}","soon"]]',
        f'[["5001","{E1}","{T1}"],["5002","free text","{T1}"]]',
        "[" + ",".join([f'["5001","{E1}","{T1}"]'] * 501) + "]",
        "[" * 100_000,
    ],
)
def test_a_tracked_row_of_the_wrong_shape_is_a_failed_read(sends):
    d = FakeDynamo()
    d.items["tracked#sends"] = tracked_item(sends)
    failed_read(d, lambda h: h.load_state([]), "tracked#sends")


def test_a_tracked_row_with_no_sends_attribute_is_a_failed_read():
    d = FakeDynamo()
    d.items["tracked#sends"] = {"device_id": {"S": "tracked#sends"}, "sends": {"N": "1"}}
    failed_read(d, lambda h: h.load_state([]), "tracked#sends")


@pytest.mark.parametrize(
    ("dev", "record"),
    [
        ("55 12", SeenRecord(E1, "", "", "")),
        ("", SeenRecord(E1, "", "", "")),
        ("5512", SeenRecord("yesterday", "", "", "")),
        ("5512", SeenRecord(E1, "Cart 3 iPad 12", "", "")),
        ("5512", SeenRecord(E1, "", "none", "")),
        ("5512", SeenRecord(E1, "", "", T1 + "\n")),
        ("5512", SeenRecord(E1, "", "", None)),
        ("5512", SeenRecord(E1, "", "", "", "last run")),
        ("5512", SeenRecord(E1, "", "", "", None)),
        ("5512", SeenRecord(E1, "", "", "", T1, "reported")),
        ("5512", SeenRecord(E1, "", "", "", T1, 7)),
        ("5512", SeenRecord(E1, "", "", "", T1, "", "finished")),
        ("5512", SeenRecord(E1, "", "", "", T1, "", True)),
        ("5512", SeenRecord(E1, "", "", "", T1, "", "", "soon")),
        ("5512", SeenRecord(E1, "", "", "", T1, "", "", "", "SUCCESS|")),
        ("5512", SeenRecord(E1, "", "", "", T1, "", "", "", "Cart 3 iPad 12")),
        ("5512", SeenRecord(E1, "", "", "", T1, "", "", "", "SUCCESS|2026-11-18T19:29:41Z")),
        ("5512", SeenRecord(E1, "", "", "", T1, "", "", "", "A" * 41)),
        ("5512", SeenRecord(E1, "", "", "", T1, "", "", "", None)),
        ("5512", SeenRecord(E1, "", "", "", T1, "", "", "", "many")),
        ("5512", SeenRecord(E1, "", "", "", T1, "", "", "", 41)),
        ("5512", SeenRecord(E1, "", "", "", T1, "", "", "", "-1")),
        ("5512", (E1, "", "", "")),
        ("5512", (E1, "", "", "", "", "", "", "", "", "")),
    ],
)
def test_a_seen_record_of_the_wrong_shape_is_never_written(dev, record):
    d = FakeDynamo()
    with pytest.raises(ValueError, match="bad seen record"):
        DynamoHistory(d, TABLE).save_seen(dev, record)
    assert d.items == {}


@pytest.mark.parametrize(
    "items",
    [
        [Tracked("50 01", E1, T1)],
        [Tracked("5001", "", T1)],
        [Tracked("5001", E1, "soon")],
        [Tracked("5001", E1, T1), Tracked("5002", "free text", T1)],
        [Tracked("5001", E1, T1)] * 501,
    ],
)
def test_tracked_sends_of_the_wrong_shape_are_never_written(items):
    d = FakeDynamo()
    with pytest.raises(ValueError, match="bad tracked sends"):
        DynamoHistory(d, TABLE).save_tracked(items)
    assert d.items == {}


@pytest.mark.parametrize("at", ["", "now", T1 + "\n", "2026-11-18T19:45:00.5Z"])
def test_a_last_run_time_of_the_wrong_shape_is_never_written(at):
    d = FakeDynamo()
    with pytest.raises(ValueError, match="bad run time"):
        DynamoHistory(d, TABLE).save_last_run(at)
    assert d.items == {}


def test_an_empty_tracked_list_is_written_and_read_back_empty():
    d = FakeDynamo()
    h = DynamoHistory(d, TABLE, sleep=no_sleep)
    h.save_tracked([Tracked("5001", E1, T1)])
    h.save_tracked([])
    assert d.items["tracked#sends"]["sends"] == {"S": "[]"}
    assert h.load_state([]).tracked == ()


STATE_CALLS = {
    "load_state": lambda h: h.load_state(["5512"]),
    "save_seen": lambda h: h.save_seen("5512", SeenRecord(E1, "", "", "")),
    "save_tracked": lambda h: h.save_tracked([Tracked("5512", E1, T1)]),
    "save_last_run": lambda h: h.save_last_run(T1),
}


@pytest.mark.parametrize("method", sorted(STATE_CALLS))
def test_a_state_call_dynamodb_refuses_raises_a_history_error_naming_only_its_code(method):
    d = FakeDynamo()
    d.fail = ClientError(
        {"Error": {"Code": "AccessDeniedException", "Message": "arn:aws:iam::123:role/x"}}, "Op"
    )
    with pytest.raises(HistoryError, match=r"^AccessDeniedException$"):
        STATE_CALLS[method](DynamoHistory(d, TABLE, sleep=no_sleep))


@pytest.mark.parametrize("method", sorted(STATE_CALLS))
def test_no_state_call_starts_without_call_seconds_left_in_the_run(method):
    d = FakeDynamo()
    h = DynamoHistory(d, TABLE, sleep=no_sleep, time_left=lambda: CALL_SECONDS - 0.1)
    with pytest.raises(HistoryError, match=r"^out_of_time$"):
        STATE_CALLS[method](h)
    assert d.calls == []


def test_state_uses_only_the_two_table_actions_the_role_has():
    d = FakeDynamo()
    h = DynamoHistory(d, TABLE, sleep=no_sleep)
    for call in STATE_CALLS.values():
        call(h)
    assert {c[0] for c in d.calls} == {"batch_get_item", "put_item"}


def test_load_state_asks_once_for_an_id_listed_twice_and_pages_at_100_keys():
    d = FakeDynamo()
    h = DynamoHistory(d, TABLE, sleep=no_sleep)
    h.save_seen("5000", SeenRecord(E1, "", "", ""))
    d.calls.clear()
    ids = [str(5000 + i) for i in range(150)]
    assert h.load_state([*ids, "5000"]).seen == {"5000": SeenRecord(E1, "", "", "")}
    assert [len(c[1][TABLE]["Keys"]) for c in d.calls] == [100, 52]


@pytest.mark.parametrize("count", ["0", "1", "63", "999999", "007", ""])
def test_a_history_count_of_every_allowed_shape_round_trips(count):
    d = FakeDynamo()
    h = DynamoHistory(d, TABLE, sleep=no_sleep)
    record = SeenRecord(E1, "", "", "", T1, "", "", "", count)
    h.save_seen("5512", record)
    assert h.load_state(["5512"]).seen == {"5512": record}


def test_a_seen_row_with_an_attribute_the_job_does_not_keep_reads_by_its_own_fields():
    d = FakeDynamo()
    d.items["seen#5512"] = {**seen_item("5512", E1, history_mark="41"), "other": {"S": "x"}}
    got = DynamoHistory(d, TABLE, sleep=no_sleep).load_state(["5512"]).seen
    assert got == {"5512": SeenRecord(E1, "", "", "", "", "", "", "", "41")}
