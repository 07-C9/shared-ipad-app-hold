# ABOUTME: Tests for the release job's needs-a-person messages: one per held iPad per enrollment,
# ABOUTME: marked only after the topic took it, retried next run on any failure, never lost.
import json

import pytest
from botocore.exceptions import ClientError, EndpointConnectionError

from jamf_automations.shared_ipad_release.history import (
    CALL_SECONDS,
    HistoryError,
    Notified,
    by_family,
)
from jamf_automations.shared_ipad_release.notify import (
    KIND,
    LIST_EVERY_MINUTES,
    LIST_KIND,
    LIST_ROWS,
    MAX_PER_RUN,
    NEVER_HELD,
    SINGLE_LIMIT,
    SINGLE_WINDOW_MINUTES,
    notify,
)

NOW = "2026-11-18T20:00:00Z"


def needing(dev, status="read_back_mismatch", enrolled="2026-11-18T19:15:00Z"):
    return {
        "device_id": dev,
        "status": status,
        "enrolled": enrolled,
        "minutes_since_enrolled": 45 if enrolled else None,
        "serial": "TESTSERIAL01",
        "asset_tag": "10000000000001",
        "sends": 1,
        "first_sent": NOW,
        "last_sent": NOW,
    }


class Marks:
    """In-memory needs-a-person marks and single-email times; can fail its read or its writes.

    Seeded with one enrollment and its statuses per iPad, and shown that way by .marks, which
    is how a test with one enrollment per iPad reads; .families holds each iPad's mark by
    family, as the store keeps it."""

    def __init__(self, marks=None, *, singles=None, lists=None, fail_load=False, fail_mark=False):
        self.families = {d: by_family(key, said) for d, (key, said) in (marks or {}).items()}
        self.singles = dict(singles or {})
        self.lists = dict(lists or {})
        self.fail_load = fail_load
        self.fail_mark = fail_mark
        self.fail_singles = False
        self.singles_saves = 0
        self.other_shape = set()  # the iPads whose mark is stored in another shape
        self.marked = []  # the iPads a mark was written for, in order

    @property
    def marks(self):
        shown = {}
        for dev, mark in self.families.items():
            keys = {key for key, _said in mark.values()}
            assert len(keys) == 1, "more than one enrollment in this mark: read .families"
            shown[dev] = (keys.pop(), frozenset().union(*(said for _key, said in mark.values())))
        return shown

    def load_notified(self, ids):
        if self.fail_load:
            raise HistoryError("ProvisionedThroughputExceededException")
        unread = frozenset(self.other_shape & set(ids))
        marks = {d: dict(self.families[d]) for d in ids if d in self.families and d not in unread}
        return Notified(marks, dict(self.singles), dict(self.lists), unread)

    def mark_notified(self, dev, mark, at):
        if self.fail_mark:
            raise HistoryError("AccessDeniedException")
        self.marked.append(dev)
        self.families[dev] = {
            family: (key, frozenset(said)) for family, (key, said) in mark.items()
        }

    def save_singles(self, sent, lists):
        if self.fail_singles:
            raise HistoryError("AccessDeniedException")
        self.singles_saves += 1
        self.singles = {status: tuple(times) for status, times in sent.items()}
        self.lists = dict(lists)


class Topic:
    def __init__(self, fail_for=()):
        self.sent = []
        self.fail_for = set(fail_for)

    def __call__(self, message):
        body = json.loads(message)
        if body.get("device_id", body.get("status")) in self.fail_for:
            raise EndpointConnectionError(endpoint_url="https://sns.us-east-1.amazonaws.com")
        self.sent.append(body)


def mixed(n, first=5000):
    """n needing iPads with five statuses in turn, so none has more than three for n <= 15:
    each gets a message of its own."""
    five = ("read_back_mismatch", "refused", "writes_off", "sent_not_applied", "not_shared_ipad")
    return [needing(str(first + i), status=five[i % 5]) for i in range(n)]


def run(items, marks, topic, left=1000.0, now=NOW):
    lines = []
    out = notify(items, marks, topic, now, lines.append, time_left=lambda: left)
    return out, lines


def test_each_needing_ipad_is_sent_once_with_every_field_the_email_checks():
    topic, marks = Topic(), Marks()
    (sent, failed, waiting), lines = run([needing("5001"), needing("5002")], marks, topic)
    assert (sent, failed, waiting) == (2, 0, 0)
    assert topic.sent[0] == {"Kind": KIND, "SentAt": NOW, **needing("5001")}
    mark = ("2026-11-18T19:15:00Z", frozenset({"read_back_mismatch"}))
    assert marks.marks == {"5001": mark, "5002": mark}
    assert [x["event"] for x in lines] == ["needs_person_notified"] * 2
    assert {x["device_id"] for x in lines} == {"5001", "5002"}
    # The next run sends nothing for the same enrollments.
    topic2 = Topic()
    assert run([needing("5001"), needing("5002")], marks, topic2)[0] == (0, 0, 0)
    assert topic2.sent == []


def test_a_new_enrollment_of_the_same_ipad_is_sent_again():
    topic = Topic()
    marks = Marks({"5001": ("2026-11-17T19:15:00Z", frozenset({"read_back_mismatch"}))})
    assert run([needing("5001")], marks, topic)[0] == (1, 0, 0)
    # The new enrollment's mark starts over: the earlier enrollment's statuses are dropped.
    assert marks.marks["5001"] == ("2026-11-18T19:15:00Z", frozenset({"read_back_mismatch"}))


def test_a_new_status_in_the_same_enrollment_is_sent_once_and_a_flip_back_is_not():
    # writes_off says "turn writes back on"; sent_not_applied later says "set it by hand".
    marks = Marks()
    assert run([needing("5001", status="writes_off")], marks, Topic())[0] == (1, 0, 0)
    topic = Topic()
    assert run([needing("5001", status="sent_not_applied")], marks, topic)[0] == (1, 0, 0)
    assert topic.sent[0]["status"] == "sent_not_applied"
    assert marks.marks["5001"][1] == {"writes_off", "sent_not_applied"}
    for status in ("writes_off", "sent_not_applied", "writes_off"):
        assert run([needing("5001", status=status)], marks, Topic())[0] == (0, 0, 0)


def test_an_ipad_with_no_enrollment_time_is_marked_as_none():
    topic, marks = Topic(), Marks()
    run([needing("5001", status="no_enrolled_date", enrolled=None)], marks, topic)
    assert marks.marks == {"5001": ("none", frozenset({"no_enrolled_date"}))}
    assert run([needing("5001", status="no_enrolled_date", enrolled=None)], marks, Topic())[0] == (
        0,
        0,
        0,
    )


def test_a_failed_send_is_not_marked_so_the_next_run_sends_it():
    topic, marks = Topic(fail_for={"5001"}), Marks()
    (sent, failed, waiting), lines = run([needing("5001"), needing("5002")], marks, topic)
    assert (sent, failed, waiting) == (1, 1, 0)
    assert "5001" not in marks.marks
    failed_lines = [x for x in lines if x["event"] == "needs_person_notify_failed"]
    assert failed_lines == [
        {
            "event": "needs_person_notify_failed",
            "step": "publish",
            "device_id": "5001",
            "error": "EndpointConnectionError",
        }
    ]
    assert run([needing("5001")], marks, Topic())[0] == (1, 0, 0)


def test_a_topic_error_is_logged_by_its_code_only():
    def refuse(message):
        raise ClientError(
            {"Error": {"Code": "AuthorizationError", "Message": "arn:aws:sns:secret"}}, "Publish"
        )

    (_s, failed, _w), lines = run([needing("5001")], Marks(), refuse)
    assert failed == 1
    assert lines[-1]["error"] == "AuthorizationError"
    assert "secret" not in json.dumps(lines)


def test_unreadable_marks_send_nothing_and_count_one_failure():
    # Sending without the marks would email every needing iPad again each run.
    topic = Topic()
    (sent, failed, waiting), lines = run([needing("5001")], Marks(fail_load=True), topic)
    assert (sent, failed, waiting) == (0, 1, 1)
    assert topic.sent == []
    assert lines == [
        {
            "event": "needs_person_notify_failed",
            "step": "load",
            "error": "ProvisionedThroughputExceededException",
        }
    ]


def test_a_mark_that_fails_after_the_send_counts_a_failure_and_may_repeat_the_email():
    topic, marks = Topic(), Marks(fail_mark=True)
    (sent, failed, _w), lines = run([needing("5001")], marks, topic)
    assert (sent, failed) == (1, 1)
    assert lines[-1]["step"] == "mark"


def test_more_than_the_per_run_limit_waits_for_the_next_run():
    topic, marks = Topic(), Marks()
    items = mixed(MAX_PER_RUN + 3)
    assert run(items, marks, topic)[0] == (MAX_PER_RUN, 0, 3)
    # Two single emails of each status went out, so the three left get their own too.
    later = Topic()
    assert run(items, marks, later)[0] == (3, 0, 0)
    assert [m["Kind"] for m in later.sent] == [KIND] * 3
    assert len(marks.marks) == MAX_PER_RUN + 3


def test_no_time_for_the_marks_read_counts_a_failure_so_the_errors_alarm_fires():
    topic = Topic()
    (sent, failed, waiting), lines = run(
        [needing("5001"), needing("5002")], Marks(), topic, left=CALL_SECONDS - 1
    )
    assert (sent, failed, waiting) == (0, 1, 2)
    assert topic.sent == []
    assert lines == [
        {"event": "needs_person_notify_failed", "step": "time", "error": "out_of_time"}
    ]


def test_an_ipad_left_without_time_to_send_counts_a_failure_and_is_named():
    topic = Topic()
    (sent, failed, waiting), lines = run(
        [needing("5001")], Marks(), topic, left=2 * CALL_SECONDS - 1
    )
    assert (sent, failed, waiting) == (0, 1, 1)
    assert lines == [
        {
            "event": "needs_person_notify_failed",
            "step": "time",
            "device_id": "5001",
            "error": "out_of_time",
        }
    ]


def test_nothing_needing_makes_no_call():
    class Loud(Marks):
        def load_notified(self, ids):
            raise AssertionError("no read when nothing needs a person")

    assert run([], Loud(), Topic())[0] == (0, 0, 0)


def test_without_a_history_nothing_is_sent_and_it_counts_as_waiting():
    topic = Topic()
    assert run([needing("5001")], None, topic)[0] == (0, 0, 1)
    assert topic.sent == []


@pytest.mark.parametrize("dev", ["55 12", "", "5512\n"])
def test_an_id_of_the_wrong_shape_is_never_sent(dev):
    topic = Topic()
    (sent, failed, _w), _lines = run([needing(dev)], Marks(), topic)
    assert topic.sent == [] and sent == 0 and failed == 1


@pytest.mark.parametrize("status", [None, "", "Writes Off", 7])
def test_a_status_of_the_wrong_shape_is_never_sent(status):
    topic = Topic()
    (sent, failed, _w), lines = run([needing("5001", status=status)], Marks(), topic)
    assert topic.sent == [] and sent == 0 and failed == 1
    assert lines[-1]["step"] == "shape"


def test_a_mark_that_fails_uses_no_extra_slot_of_the_per_run_limit():
    class FailFirstMark(Marks):
        def mark_notified(self, dev, mark, at):
            if dev == "5000":
                raise HistoryError("ProvisionedThroughputExceededException")
            super().mark_notified(dev, mark, at)

    topic = Topic()
    assert run(mixed(MAX_PER_RUN), FailFirstMark(), topic)[0] == (MAX_PER_RUN, 1, 0)
    assert len(topic.sent) == MAX_PER_RUN


def test_failed_publishes_count_toward_the_per_run_limit():
    topic = Topic(fail_for={str(5000 + i) for i in range(MAX_PER_RUN + 2)})
    assert run(mixed(MAX_PER_RUN + 2), Marks(), topic)[0] == (0, MAX_PER_RUN, 2)


# One list message for many iPads with the same held status

WAIT = "2026-11-18T19:15:00Z"


def waiting_ipad(dev, minutes=45, status="held_without_enrollment", told_for=None):
    """An iPad held with no finished setup (or with an unreadable history) for this long;
    with told_for, its mark is kept under that in place of WAIT."""
    entry = {
        "device_id": dev,
        "status": status,
        "enrolled": WAIT,
        "minutes_since_enrolled": minutes,
        "serial": "TESTSERIAL01",
        "asset_tag": "10000000000001",
        "sends": 0,
        "first_sent": None,
        "last_sent": None,
    }
    return entry if told_for is None else {**entry, "told_for": told_for}


def listed(n):
    return {
        k: n[k] for k in ("device_id", "enrolled", "minutes_since_enrolled", "serial", "asset_tag")
    }


def test_the_list_constants_are_the_alert_email_limits():
    assert (LIST_KIND, LIST_ROWS, MAX_PER_RUN) == ("shared-ipad-needs-person-list", 25, 10)


@pytest.mark.parametrize("status", ["held_without_enrollment", "history_unreadable"])
def test_more_than_ten_ipads_with_one_held_status_get_one_list_message(status):
    items = [waiting_ipad(str(5001 + i), 40 + i, status) for i in range(11)]
    topic, marks = Topic(), Marks()
    (sent, failed, waiting), lines = run(items, marks, topic)
    assert (sent, failed, waiting) == (1, 0, 0)
    # Longest held first.
    assert topic.sent == [
        {
            "Kind": LIST_KIND,
            "SentAt": NOW,
            "status": status,
            "count": 11,
            "ipads": [listed(n) for n in reversed(items)],
        }
    ]
    # Each iPad is marked, so none is told again for this key, in a list or alone.
    assert marks.marks == {n["device_id"]: (WAIT, frozenset({status})) for n in items}
    assert lines[0] == {"event": "needs_person_list_notified", "status": status, "count": 11}
    assert lines[1:] == [
        {"event": "needs_person_notified", "device_id": n["device_id"], "status": status}
        for n in reversed(items)
    ]
    topic2 = Topic()
    assert run(items, marks, topic2)[0] == (0, 0, 0)
    assert topic2.sent == []


def test_three_ipads_with_one_status_get_an_email_each_and_four_get_one_list():
    items = [waiting_ipad(str(5001 + i)) for i in range(4)]
    topic = Topic()
    assert run(items[:3], Marks(), topic)[0] == (3, 0, 0)
    assert [m["Kind"] for m in topic.sent] == [KIND] * 3
    topic, marks = Topic(), Marks()
    assert run(items, marks, topic)[0] == (1, 0, 0)
    assert [(m["Kind"], m["count"]) for m in topic.sent] == [(LIST_KIND, 4)]
    assert len(marks.marks) == 4


def test_a_list_names_at_most_twenty_five_and_counts_and_marks_them_all():
    items = [waiting_ipad(str(5001 + i), 100 - i) for i in range(60)]
    topic, marks = Topic(), Marks()
    assert run(items, marks, topic)[0] == (1, 0, 0)
    (message,) = topic.sent
    assert (message["count"], len(message["ipads"])) == (60, LIST_ROWS)
    assert [i["device_id"] for i in message["ipads"]] == [str(5001 + i) for i in range(25)]
    assert len(marks.marks) == 60
    assert run(items, marks, Topic())[0] == (0, 0, 0)


def test_only_ipads_not_yet_told_count_toward_a_list():
    items = [waiting_ipad(str(5001 + i)) for i in range(6)]
    for told, kinds in ((3, [KIND] * 3), (2, [LIST_KIND])):
        marks = Marks(
            {str(5001 + i): (WAIT, frozenset({"held_without_enrollment"})) for i in range(told)}
        )
        topic = Topic()
        assert run(items, marks, topic)[0] == (len(kinds), 0, 0)
        assert [m["Kind"] for m in topic.sent] == kinds


def test_each_status_is_listed_on_its_own_and_three_or_fewer_are_sent_one_by_one():
    held = [waiting_ipad(str(5001 + i)) for i in range(11)]
    unread = [waiting_ipad(str(6001 + i), status="history_unreadable") for i in range(12)]
    few = [waiting_ipad(str(7001 + i), status="history_unreadable") for i in range(2)]
    others = mixed(11, 8001)
    topic, marks = Topic(), Marks()
    # Two lists, in the order the job listed the statuses, then one message each for the
    # others up to the run's ten messages.
    assert run([*others, *unread, *held], marks, topic)[0] == (10, 0, 3)
    assert [(m["Kind"], m["status"], m.get("count")) for m in topic.sent[:2]] == [
        (LIST_KIND, "history_unreadable", 12),
        (LIST_KIND, "held_without_enrollment", 11),
    ]
    assert [m["device_id"] for m in topic.sent[2:]] == [str(8001 + i) for i in range(8)]
    # Three or fewer of a status are never a list.
    topic = Topic()
    assert run([*others, *few], Marks(), topic)[0] == (10, 0, 3)
    assert {m["Kind"] for m in topic.sent} == {KIND}


@pytest.mark.parametrize(
    "status",
    [
        "apps_missing",
        "refused",
        "sent_not_applied",
        "read_back_mismatch",
        "released_during_setup",
        "released_still_in_group",
        "released_unknown",
        "not_shared_ipad",
        "writes_off",
    ],
)
def test_thirty_ipads_with_any_one_status_get_one_list_message(status):
    # Reviewer probe (p1.py): a cart whose writes Jamf refuses, or whose apps did not
    # install, got thirty emails over three runs.
    items = [needing(str(5001 + i), status=status) for i in range(30)]
    for i, n in enumerate(items):
        n["minutes_since_enrolled"] = 90 - i
    topic, marks = Topic(), Marks()
    for _ in range(4):
        (_sent, failed, waiting), _lines = run(items, marks, topic)
        assert (failed, waiting) == (0, 0)
    assert topic.sent == [
        {
            "Kind": LIST_KIND,
            "SentAt": NOW,
            "status": status,
            "count": 30,
            "ipads": [listed(n) for n in items[:LIST_ROWS]],
        }
    ]
    # Marked as a message of its own would mark it.
    mark = ("2026-11-18T19:15:00Z", frozenset({status}))
    assert marks.marks == {n["device_id"]: mark for n in items}


def test_a_list_for_ipads_with_no_enrollment_time_is_marked_as_none():
    items = [needing(str(5001 + i), status="no_enrolled_date", enrolled=None) for i in range(11)]
    topic, marks = Topic(), Marks()
    assert run(items, marks, topic)[0] == (1, 0, 0)
    assert (topic.sent[0]["status"], topic.sent[0]["ipads"][0]["enrolled"]) == (
        "no_enrolled_date",
        None,
    )
    assert marks.marks["5001"] == ("none", frozenset({"no_enrolled_date"}))
    assert run(items, marks, Topic())[0] == (0, 0, 0)


def test_a_list_keeps_the_statuses_an_ipad_was_already_emailed_for():
    items = [needing(str(5001 + i), status="refused") for i in range(11)]
    marks = Marks({"5001": ("2026-11-18T19:15:00Z", frozenset({"writes_off"}))})
    assert run(items, marks, Topic())[0] == (1, 0, 0)
    assert marks.marks["5001"][1] == {"writes_off", "refused"}
    assert marks.marks["5002"][1] == {"refused"}


def test_an_apps_missing_list_carries_no_app_names():
    items = [
        {**needing(str(5001 + i), status="apps_missing"), "apps_missing": ["Example App"]}
        for i in range(11)
    ]
    topic = Topic()
    assert run(items, Marks(), topic)[0] == (1, 0, 0)
    assert sorted(topic.sent[0]["ipads"][0]) == [
        "asset_tag",
        "device_id",
        "enrolled",
        "minutes_since_enrolled",
        "serial",
    ]


def test_a_list_the_topic_did_not_take_marks_nobody_and_goes_out_on_the_next_run():
    items = [waiting_ipad(str(5001 + i)) for i in range(11)]
    marks = Marks()
    (sent, failed, waiting), lines = run(items, marks, Topic(fail_for={"held_without_enrollment"}))
    assert (sent, failed, waiting, marks.marks) == (0, 1, 0, {})
    assert lines == [
        {
            "event": "needs_person_notify_failed",
            "step": "publish",
            "status": "held_without_enrollment",
            "count": 11,
            "error": "EndpointConnectionError",
        }
    ]
    topic = Topic()
    assert run(items, marks, topic)[0] == (1, 0, 0)
    assert len(marks.marks) == 11


def test_a_mark_that_fails_after_a_list_counts_a_failure_and_the_rest_are_still_marked():
    class FailOne(Marks):
        failed = False

        def mark_notified(self, dev, mark, at):
            if dev == "5003" and not self.failed:
                self.failed = True
                raise HistoryError("ProvisionedThroughputExceededException")
            super().mark_notified(dev, mark, at)

    items = [waiting_ipad(str(5001 + i)) for i in range(11)]
    marks = FailOne()
    (sent, failed, _w), lines = run(items, marks, Topic())
    assert (sent, failed, len(marks.marks)) == (1, 1, 10)
    assert [x for x in lines if x["event"] == "needs_person_notify_failed"] == [
        {
            "event": "needs_person_notify_failed",
            "step": "mark",
            "device_id": "5003",
            "error": "ProvisionedThroughputExceededException",
        }
    ]
    # The one iPad whose mark failed is told again, alone, once the list is 30 minutes old.
    topic = Topic()
    assert run(items, marks, topic)[0] == (0, 0, 0)
    assert run(items, marks, topic, now=at(60 + LIST_EVERY_MINUTES))[0] == (1, 0, 0)
    assert [(m["Kind"], m["device_id"]) for m in topic.sent] == [(KIND, "5003")]


def test_a_list_with_no_time_left_to_send_waits_and_counts_a_failure():
    items = [waiting_ipad(str(5001 + i)) for i in range(11)]
    topic, marks = Topic(), Marks()
    (sent, failed, waiting), lines = run(items, marks, topic, left=2 * CALL_SECONDS - 1)
    assert (sent, failed, waiting, topic.sent, marks.marks) == (0, 1, 11, [], {})
    assert lines == [
        {
            "event": "needs_person_notify_failed",
            "step": "time",
            "status": "held_without_enrollment",
            "count": 11,
            "error": "out_of_time",
        }
    ]


def test_marking_a_list_stops_when_the_run_has_no_time_for_another_write():
    left = [1000.0]

    class Slow(Marks):
        def mark_notified(self, dev, mark, at):
            super().mark_notified(dev, mark, at)
            if len(self.marks) == 4:
                left[0] = CALL_SECONDS - 1

    items = [waiting_ipad(str(5001 + i)) for i in range(11)]
    marks, lines = Slow(), []
    out = notify(items, marks, Topic(), NOW, lines.append, time_left=lambda: left[0])
    # Four were marked; the seven left are told again next run, and the run fails loudly.
    # Nor is there time to store the list's time, so the next run lists the seven at once.
    assert (out, len(marks.marks)) == ((1, 2, 0), 4)
    assert lines[-2:] == [
        {
            "event": "needs_person_notify_failed",
            "step": "time",
            "status": "held_without_enrollment",
            "count": 7,
            "error": "out_of_time",
        },
        {"event": "needs_person_notify_failed", "step": "singles", "error": "out_of_time"},
    ]
    left[0] = 1000.0
    topic = Topic()
    assert notify(items, marks, topic, NOW, lines.append, time_left=lambda: left[0])[0] == 1
    assert [(m["Kind"], m["count"]) for m in topic.sent] == [(LIST_KIND, 7)]


def test_a_list_takes_one_of_the_runs_ten_messages():
    others = mixed(12, 8001)
    held = [waiting_ipad(str(5001 + i)) for i in range(11)]
    topic = Topic()
    assert run([*others, *held], Marks(), topic)[0] == (10, 0, 3)
    assert [m["Kind"] for m in topic.sent] == [LIST_KIND, *[KIND] * 9]


def test_an_entry_of_the_wrong_shape_does_not_count_toward_a_list():
    items = [waiting_ipad(str(5001 + i)) for i in range(4)]
    items[2]["device_id"] = "50 03"
    topic = Topic()
    (sent, failed, _w), _lines = run(items, Marks(), topic)
    # Three of the right shape: no list, an email each.
    assert (sent, failed, [m["Kind"] for m in topic.sent]) == (3, 1, [KIND] * 3)


# One email for a wait, whichever held-and-waiting status the run finds

ENROLLED = "2026-11-18T19:05:00Z"
HELD, UNREADABLE = "held_without_enrollment", "history_unreadable"


def held_for_setup(dev="5001", minutes=45):
    """As the job lists an iPad waiting for the setup of an accepted enrollment: the email
    gives the wait (WAIT), the mark is kept under the enrollment."""
    return waiting_ipad(dev, minutes, told_for=ENROLLED)


def unreadable(dev="5001", minutes=55):
    """As the job lists the same iPad on a run whose read of its history failed."""
    return {**waiting_ipad(dev, minutes, UNREADABLE), "enrolled": ENROLLED}


def test_an_entry_with_told_for_is_marked_under_it_and_sent_without_it():
    topic, marks = Topic(), Marks()
    assert run([held_for_setup()], marks, topic)[0] == (1, 0, 0)
    assert marks.marks == {"5001": (ENROLLED, frozenset({HELD}))}
    assert topic.sent == [{"Kind": KIND, "SentAt": NOW, **waiting_ipad("5001")}]
    assert run([held_for_setup()], marks, Topic())[0] == (0, 0, 0)


@pytest.mark.parametrize("first", [HELD, UNREADABLE])
def test_an_ipad_that_goes_between_the_two_waiting_statuses_is_emailed_once(first):
    # Reviewer scenario (test_flapping_read_emails): a history that reads on one run and
    # fails on the next. Twenty-nine emails in two and a half hours, before.
    entries = {HELD: held_for_setup(), UNREADABLE: unreadable()}
    second = UNREADABLE if first == HELD else HELD
    topic, marks = Topic(), Marks()
    assert run([entries[first]], marks, topic)[0] == (1, 0, 0)
    for status in (second, first, second, first):
        assert run([entries[status]], marks, topic)[0] == (0, 0, 0)
    assert [m["status"] for m in topic.sent] == [first]
    assert marks.marks == {"5001": (ENROLLED, frozenset({first}))}


@pytest.mark.parametrize(
    "entry",
    [
        # Enrolled again and left in setup again; enrolled again and unreadable again.
        waiting_ipad("5001", told_for="2026-11-18T19:50:00Z"),
        {**waiting_ipad("5001", status=UNREADABLE), "enrolled": "2026-11-18T19:50:00Z"},
        # A wait with no accepted enrollment is marked under its own start.
        waiting_ipad("5001", told_for=WAIT),
    ],
    ids=["new_enrollment_held", "new_enrollment_unreadable", "new_wait"],
)
def test_a_new_enrollment_or_a_new_wait_is_emailed_again(entry):
    marks = Marks({"5001": (ENROLLED, frozenset({HELD, UNREADABLE}))})
    topic = Topic()
    assert run([entry], marks, topic)[0] == (1, 0, 0)
    assert marks.marks["5001"] == (entry.get("told_for") or entry["enrolled"], {entry["status"]})


def test_a_waiting_status_and_another_kind_of_status_are_each_emailed():
    # Sent three times and still held (set it by hand), then its history stops reading:
    # two things to do, two emails, and the mark keeps both.
    marks = Marks({"5001": (ENROLLED, frozenset({"sent_not_applied"}))})
    topic = Topic()
    assert run([unreadable()], marks, topic)[0] == (1, 0, 0)
    assert marks.marks["5001"] == (ENROLLED, {"sent_not_applied", UNREADABLE})
    not_applied = needing("5001", status="sent_not_applied", enrolled=ENROLLED)
    released_early = needing("5001", status="released_during_setup", enrolled=ENROLLED)
    assert run([held_for_setup(), not_applied], marks, topic)[0] == (0, 0, 0)
    # And a waiting status emailed does not keep another kind from going out.
    assert run([released_early], marks, topic)[0] == (1, 0, 0)
    assert [m["status"] for m in topic.sent] == [UNREADABLE, "released_during_setup"]


def test_two_waiting_entries_for_one_ipad_on_one_run_send_one_message():
    topic, marks = Topic(), Marks()
    assert run([unreadable(), held_for_setup()], marks, topic)[0] == (1, 0, 0)
    assert [m["status"] for m in topic.sent] == [UNREADABLE]
    assert marks.marks == {"5001": (ENROLLED, frozenset({UNREADABLE}))}


def test_a_cart_listed_for_one_waiting_status_is_not_listed_for_the_other():
    # Jamf fails every history read on every other run: twelve iPads left in Setup Assistant
    # are held_without_enrollment on one run and history_unreadable on the next.
    ids = [str(5001 + i) for i in range(12)]
    topic, marks = Topic(), Marks()
    assert run([held_for_setup(d) for d in ids], marks, topic)[0] == (1, 0, 0)
    assert marks.marks == {d: (ENROLLED, frozenset({HELD})) for d in ids}
    for _ in range(3):
        assert run([unreadable(d) for d in ids], marks, topic)[0] == (0, 0, 0)
        assert run([held_for_setup(d) for d in ids], marks, topic)[0] == (0, 0, 0)
    assert [(m["Kind"], m["status"], m["count"]) for m in topic.sent] == [(LIST_KIND, HELD, 12)]


def test_only_ipads_told_of_neither_waiting_status_count_toward_a_list():
    # Three of seven unreadable iPads were told of while they waited for their setup: four
    # are left, which is a list; with four told, three are left and get an email each.
    ids = [str(5001 + i) for i in range(7)]
    for told, kinds in ((3, [LIST_KIND]), (4, [KIND] * 3)):
        marks = Marks({d: (ENROLLED, frozenset({HELD})) for d in ids[:told]})
        topic = Topic()
        assert run([unreadable(d) for d in ids], marks, topic)[0] == (len(kinds), 0, 0)
        assert [m["Kind"] for m in topic.sent] == kinds
        assert marks.marks[ids[0]] == (ENROLLED, frozenset({HELD}))
        assert marks.marks[ids[6]] == (ENROLLED, frozenset({UNREADABLE}))


# One enrollment for each family of statuses in a mark

E1, E2 = "2026-11-18T19:05:00Z", "2026-11-18T19:25:00Z"


def test_two_statuses_of_one_ipad_under_different_enrollments_are_each_sent_once():
    # Released during setup is told under the enrollment it was reported for, and short of
    # apps under the enrollment the release was for: one iPad can have both on every run.
    early = needing("5001", "released_during_setup", E1)
    short = needing("5001", "apps_missing", E2)
    topic, marks = Topic(), Marks()
    assert [run([early, short], marks, topic)[0] for _ in range(4)] == [
        (2, 0, 0),
        (0, 0, 0),
        (0, 0, 0),
        (0, 0, 0),
    ]
    assert [m["status"] for m in topic.sent] == ["released_during_setup", "apps_missing"]
    assert marks.families == {
        "5001": {
            "released_during_setup": (E1, frozenset({"released_during_setup"})),
            "apps_missing": (E2, frozenset({"apps_missing"})),
        }
    }


@pytest.mark.parametrize(
    ("first", "second"),
    [
        (("held_without_enrollment", E2), ("released_during_setup", E1)),
        (("released_during_setup", E1), ("history_unreadable", E2)),
        (("apps_missing", E1), ("refused", E2)),
        (("no_enrolled_date", None), ("apps_missing", E1)),
        (("sent_not_applied", E2), ("released_during_setup", E1)),
    ],
)
def test_an_email_for_one_family_never_erases_the_mark_of_another(first, second):
    entries = [needing("5001", status, enrolled) for status, enrolled in (first, second)]
    topic, marks = Topic(), Marks()
    for _ in range(3):
        for entry in entries:
            run([entry], marks, topic)
    assert [m["status"] for m in topic.sent] == [first[0], second[0]]
    assert len(marks.families["5001"]) == 2


def test_a_new_enrollment_starts_one_family_over_and_leaves_the_others():
    marks = Marks()
    run([needing("5001", "refused", E1), needing("5001", "apps_missing", E1)], marks, Topic())
    topic = Topic()
    again = [needing("5001", "writes_off", E2), needing("5001", "apps_missing", E1)]
    assert run(again, marks, topic)[0] == (1, 0, 0)
    assert [m["status"] for m in topic.sent] == ["writes_off"]
    assert marks.families["5001"] == {
        "release": (E2, frozenset({"writes_off"})),
        "apps_missing": (E1, frozenset({"apps_missing"})),
    }


def test_a_mark_that_fails_is_not_carried_by_the_ipad_s_next_mark_so_its_email_repeats_once():
    class FailFirst(Marks):
        failed = False

        def mark_notified(self, dev, mark, at):
            if not self.failed:
                self.failed = True
                raise HistoryError("ProvisionedThroughputExceededException")
            super().mark_notified(dev, mark, at)

    early = needing("5001", "released_during_setup", E1)
    short = needing("5001", "apps_missing", E2)
    topic, marks = Topic(), FailFirst()
    assert run([early, short], marks, topic)[0] == (2, 1, 0)
    # The write that failed left the mark as it was read: the next write holds its own family.
    assert marks.families["5001"] == {"apps_missing": (E2, frozenset({"apps_missing"}))}
    assert run([early, short], marks, topic)[0] == (1, 0, 0)
    assert [m["status"] for m in topic.sent] == [
        "released_during_setup",
        "apps_missing",
        "released_during_setup",
    ]
    assert marks.families["5001"].keys() == {"released_during_setup", "apps_missing"}
    assert run([early, short], marks, topic)[0] == (0, 0, 0)


# Three single emails of a status an hour; past that, lists, one every 30 minutes


def at(minutes):
    """The run time `minutes` after 19:00."""
    return f"2026-11-18T{19 + minutes // 60:02d}:{minutes % 60:02d}:00Z"


def test_the_single_email_limit_is_three_in_sixty_minutes_and_a_list_every_thirty():
    assert (SINGLE_LIMIT, SINGLE_WINDOW_MINUTES, LIST_EVERY_MINUTES) == (3, 60, 30)


def trickle(per_run, runs):
    """A cart of 30 reaches one status per_run iPads a run, every 5 minutes from 19:00: each
    message as (minutes after 19:00, Kind, count), and the topic, marks and cart."""
    cart = [waiting_ipad(str(5001 + i)) for i in range(30)]
    topic, marks = Topic(), Marks()
    emails = []
    for n in range(runs):
        before = len(topic.sent)
        # Every iPad that has reached the status so far is listed on every run.
        reached = cart[: per_run * (n + 1)]
        (_sent, failed, waiting), _lines = run(reached, marks, topic, now=at(5 * n))
        assert (failed, waiting) == (0, 0)
        emails += [(5 * n, m["Kind"], m.get("count")) for m in topic.sent[before:]]
    return emails, topic, marks, cart


def named(topic):
    """The Jamf id of every iPad a message named, alone or in a list."""
    return sorted(i["device_id"] for m in topic.sent for i in m.get("ipads", [m]))


def test_a_cart_that_reaches_a_status_one_ipad_a_run_gets_three_emails_then_a_list_each_half_hour():
    emails, topic, marks, cart = trickle(1, 33)
    assert emails == [
        (0, KIND, None),
        (5, KIND, None),
        (10, KIND, None),
        # Thirty minutes after the third email, the six that reached the status since.
        (40, LIST_KIND, 6),
        (70, LIST_KIND, 6),
        (100, LIST_KIND, 6),
        (130, LIST_KIND, 6),
        (160, LIST_KIND, 3),
    ]
    # Each iPad is named once, alone or in a list.
    assert named(topic) == [n["device_id"] for n in cart]
    assert len(marks.marks) == 30
    assert run(cart, marks, Topic(), now=at(165))[0] == (0, 0, 0)


def test_a_cart_that_reaches_a_status_two_ipads_a_run_gets_two_emails_then_lists():
    emails, topic, marks, cart = trickle(2, 20)
    assert emails == [
        (0, KIND, None),
        (0, KIND, None),
        # One single email is left and two iPads are new: both go in one list at once.
        (5, LIST_KIND, 2),
        (35, LIST_KIND, 12),
        (65, LIST_KIND, 12),
        (95, LIST_KIND, 2),
    ]
    assert named(topic) == [n["device_id"] for n in cart]
    assert len(marks.marks) == 30


def test_a_cart_that_reaches_a_status_three_ipads_a_run_gets_three_emails_then_lists():
    emails, topic, _marks, cart = trickle(3, 14)
    assert emails == [*[(0, KIND, None)] * 3, (30, LIST_KIND, 18), (60, LIST_KIND, 9)]
    assert named(topic) == [n["device_id"] for n in cart]


def test_the_times_of_single_emails_are_kept_by_status_newest_three_in_the_hour():
    topic, marks = Topic(), Marks(singles={"refused": (at(0),), "writes_off": (at(0),)})
    items = [needing("5001"), needing("5002", "refused"), needing("5003", "refused")]
    assert run(items, marks, topic, now=at(10))[0] == (3, 0, 0)
    assert marks.singles == {
        "read_back_mismatch": (at(10),),
        "refused": (at(0), at(10), at(10)),
        "writes_off": (at(0),),
    }
    more = [needing(str(5004 + i), "writes_off") for i in range(3)]
    assert run(more, marks, topic, now=at(60))[0] == (3, 0, 0)
    # Times an hour old are dropped, and a status keeps its newest three.
    assert marks.singles == {
        "read_back_mismatch": (at(10),),
        "refused": (at(10), at(10)),
        "writes_off": (at(60),) * 3,
    }
    assert marks.singles_saves == 2
    # A status whose times are all an hour old leaves the store.
    assert run([needing("5010")], marks, topic, now=at(75))[0] == (1, 0, 0)
    assert marks.singles == {"read_back_mismatch": (at(75),), "writes_off": (at(60),) * 3}
    assert marks.lists == {}


@pytest.mark.parametrize(
    ("had", "new", "kinds"),
    [
        (0, 3, [KIND] * 3),
        (0, 4, [(LIST_KIND, 4)]),
        (1, 2, [KIND] * 2),
        (1, 3, [(LIST_KIND, 3)]),
        (2, 1, [KIND]),
        (2, 2, [(LIST_KIND, 2)]),
    ],
)
def test_a_run_with_more_new_ipads_than_single_emails_left_sends_them_in_one_list(had, new, kinds):
    marks = Marks(singles={"refused": (at(0), at(5))[:had]} if had else None)
    topic = Topic()
    items = [needing(str(5001 + i), "refused") for i in range(new)]
    assert run(items, marks, topic, now=at(10))[0] == (len(kinds), 0, 0)
    assert [m["Kind"] if "ipads" not in m else (m["Kind"], m["count"]) for m in topic.sent] == (
        kinds
    )
    assert len(marks.marks) == new
    # A list starts the status's 30 minutes; single emails are kept as single emails.
    listed_now = {"refused": at(10)} if kinds[0] != KIND else {}
    assert marks.lists == listed_now
    assert len(marks.singles.get("refused", ())) == had + (0 if listed_now else new)


def test_single_emails_of_one_status_do_not_hold_another_status():
    marks = Marks(singles={"refused": (at(0), at(5), at(5))})
    topic = Topic()
    items = [needing("5001", "refused"), needing("5002", "refused")]
    items += [needing("5003", "writes_off"), needing("5004", "writes_off")]
    (sent, failed, waiting), lines = run(items, marks, topic, now=at(10))
    assert (sent, failed, waiting) == (2, 0, 0)
    assert [(m["Kind"], m["status"]) for m in topic.sent] == [(KIND, "writes_off")] * 2
    assert marks.marks.keys() == {"5003", "5004"}
    assert marks.singles == {"refused": (at(0), at(5), at(5)), "writes_off": (at(10), at(10))}
    # The two held are logged by status and count, and are in none of the counts.
    assert lines[0] == {"event": "needs_person_held_for_list", "status": "refused", "count": 2}


@pytest.mark.parametrize(("minutes", "kinds"), [(59, [LIST_KIND]), (60, [KIND, KIND])])
def test_single_emails_count_for_sixty_minutes(minutes, kinds):
    marks = Marks(singles={"refused": (at(0), at(0), at(0))})
    topic = Topic()
    items = [needing("5001", "refused"), needing("5002", "refused")]
    assert run(items, marks, topic, now=at(minutes))[0] == (len(kinds), 0, 0)
    assert [m["Kind"] for m in topic.sent] == kinds


def test_one_held_ipad_alone_gets_its_own_email_which_counts_as_the_list():
    # The email for one iPad names it in the subject; a list is worded for several.
    marks = Marks(singles={"refused": (at(0), at(5), at(5))})
    topic = Topic()
    for minutes in (10, 30):
        (sent, _failed, _waiting), lines = run(
            [needing("5001", "refused")], marks, topic, now=at(minutes)
        )
        assert (sent, topic.sent, marks.marks) == (0, [], {})
        assert lines == [{"event": "needs_person_held_for_list", "status": "refused", "count": 1}]
    assert run([needing("5001", "refused")], marks, topic, now=at(35))[0] == (1, 0, 0)
    assert [m["Kind"] for m in topic.sent] == [KIND]
    assert marks.singles == {"refused": (at(0), at(5), at(5))}
    assert marks.lists == {"refused": at(35)}
    # The next one waits 30 minutes from that email, as it would from a list.
    again = [needing("5002", "refused")]
    assert run(again, marks, topic, now=at(60))[0] == (0, 0, 0)
    assert run(again, marks, topic, now=at(65))[0] == (1, 0, 0)
    assert [m["device_id"] for m in topic.sent] == ["5001", "5002"]


@pytest.mark.parametrize(
    ("minutes", "new", "kinds"),
    [
        # The list of 19:40 is under 30 minutes old: held.
        (69, 2, []),
        # The three single emails are over an hour old, and the list keeps the status limited.
        (75, 2, [LIST_KIND]),
        (75, 1, [KIND]),
        (99, 2, [LIST_KIND]),
        # The list is an hour old: the status starts over with three single emails.
        (100, 2, [KIND, KIND]),
        (100, 4, [LIST_KIND]),
    ],
)
def test_a_list_keeps_its_status_limited_for_sixty_minutes(minutes, new, kinds):
    marks = Marks(singles={"refused": (at(0), at(5), at(10))}, lists={"refused": at(40)})
    topic = Topic()
    items = [needing(str(5001 + i), "refused") for i in range(new)]
    assert run(items, marks, topic, now=at(minutes))[0] == (len(kinds), 0, 0)
    assert [m["Kind"] for m in topic.sent] == kinds
    if minutes == 75:
        # The single emails over an hour old leave the store; the list's time is the newest.
        assert (marks.singles, marks.lists) == ({}, {"refused": at(75)})


def test_a_list_starts_its_status_s_thirty_minutes_whatever_made_it_a_list():
    items = [needing(str(5001 + i), "refused") for i in range(5)]
    topic, marks = Topic(), Marks()
    assert run(items[:4], marks, topic, now=at(0))[0] == (1, 0, 0)
    assert (marks.singles, marks.lists) == ({}, {"refused": at(0)})
    assert run(items, marks, topic, now=at(25))[0] == (0, 0, 0)
    assert run(items, marks, topic, now=at(30))[0] == (1, 0, 0)
    assert [(m["Kind"], m.get("count")) for m in topic.sent] == [(LIST_KIND, 4), (KIND, None)]


def test_a_list_the_topic_did_not_take_past_the_limit_goes_out_on_the_next_run():
    marks = Marks(singles={"refused": (at(0), at(5), at(5))})
    items = [needing("5001", "refused"), needing("5002", "refused")]
    (sent, failed, waiting), lines = run(items, marks, Topic(fail_for={"refused"}), now=at(40))
    assert (sent, failed, waiting, marks.marks, marks.lists) == (0, 1, 0, {}, {})
    assert marks.singles_saves == 0
    assert [(x["event"], x["step"], x["count"]) for x in lines] == [
        ("needs_person_notify_failed", "publish", 2)
    ]
    topic = Topic()
    assert run(items, marks, topic, now=at(45))[0] == (1, 0, 0)
    assert [(m["Kind"], m["count"]) for m in topic.sent] == [(LIST_KIND, 2)]
    assert marks.lists == {"refused": at(45)}
    assert marks.marks.keys() == {"5001", "5002"}


def test_an_email_for_one_held_ipad_the_topic_did_not_take_goes_out_on_the_next_run():
    marks = Marks(singles={"refused": (at(0), at(5), at(5))})
    items = [needing("5001", "refused")]
    assert run(items, marks, Topic(fail_for={"5001"}), now=at(40))[0] == (0, 1, 0)
    assert (marks.lists, marks.singles_saves) == ({}, 0)
    assert run(items, marks, Topic(), now=at(45))[0] == (1, 0, 0)
    assert marks.lists == {"refused": at(45)}


def test_a_run_that_sends_nothing_writes_no_times_and_a_list_writes_its_own():
    marks = Marks(singles={"refused": (at(0), at(5), at(5))})
    items = [needing("5001", "refused"), needing("5002", "refused")]
    assert run(items, marks, Topic(), now=at(10))[0] == (0, 0, 0)
    assert marks.singles_saves == 0
    assert run(items, marks, Topic(), now=at(35))[0] == (1, 0, 0)
    assert (marks.singles_saves, marks.lists) == (1, {"refused": at(35)})
    assert marks.singles == {"refused": (at(0), at(5), at(5))}
    assert run(items, marks, Topic(), now=at(40))[0] == (0, 0, 0)
    assert marks.singles_saves == 1


def test_a_list_s_time_that_cannot_be_saved_counts_a_failure():
    marks = Marks()
    marks.fail_singles = True
    items = [needing(str(5001 + i), "refused") for i in range(4)]
    (sent, failed, waiting), lines = run(items, marks, Topic())
    assert (sent, failed, waiting, len(marks.marks)) == (1, 1, 0, 4)
    assert lines[-1] == {
        "event": "needs_person_notify_failed",
        "step": "singles",
        "error": "AccessDeniedException",
    }


def test_a_single_email_the_topic_did_not_take_is_not_counted():
    marks = Marks()
    out, _lines = run([needing("5001"), needing("5002")], marks, Topic(fail_for={"5001"}))
    assert out == (1, 1, 0)
    assert marks.singles == {"read_back_mismatch": (NOW,)}


def test_times_that_cannot_be_saved_count_a_failure_and_the_emails_still_went():
    topic, marks = Topic(), Marks()
    marks.fail_singles = True
    (sent, failed, waiting), lines = run([needing("5001")], marks, topic)
    assert (sent, failed, waiting, len(topic.sent)) == (1, 1, 0, 1)
    assert marks.marks.keys() == {"5001"}
    assert lines[-1] == {
        "event": "needs_person_notify_failed",
        "step": "singles",
        "error": "AccessDeniedException",
    }


def test_no_time_left_to_save_the_times_counts_a_failure():
    left = [1000.0]

    class Slow(Marks):
        def mark_notified(self, dev, mark, at):
            super().mark_notified(dev, mark, at)
            left[0] = CALL_SECONDS - 1

    marks, lines = Slow(), []
    out = notify([needing("5001")], marks, Topic(), NOW, lines.append, time_left=lambda: left[0])
    assert (out, marks.singles_saves) == ((1, 1, 0), 0)
    assert lines[-1] == {
        "event": "needs_person_notify_failed",
        "step": "singles",
        "error": "out_of_time",
    }


def test_a_list_past_the_limit_takes_one_of_the_runs_ten_messages_and_goes_first():
    marks = Marks(singles={"refused": (at(0), at(5), at(5))})
    four = ("writes_off", "sent_not_applied", "not_shared_ipad", "read_back_mismatch")
    others = [needing(str(8001 + i), four[i % 4]) for i in range(10)]
    listed_two = [needing("5001", "refused"), needing("5002", "refused")]
    topic = Topic()
    assert run([*others, *listed_two], marks, topic, now=at(40))[0] == (10, 0, 1)
    assert [m["Kind"] for m in topic.sent] == [LIST_KIND, *[KIND] * 9]


def test_a_run_time_of_the_wrong_shape_is_refused_before_anything_is_read_or_sent():
    class Loud(Marks):
        def load_notified(self, ids):
            raise AssertionError("no read with a run time of the wrong shape")

    topic = Topic()
    with pytest.raises(ValueError, match="does not match format"):
        run([needing("5001")], Loud(), topic, now="2026-11-18 20:00")
    assert topic.sent == []


def test_an_ipad_released_during_setup_is_never_held_for_a_list():
    # The job lists such an iPad only while it still checks the send, 30 minutes at most
    # (release.TRACK_FOR): held as long, it would never be told.
    from jamf_automations.shared_ipad_release.release import NEEDS_PERSON, TRACK_FOR

    assert NEVER_HELD == {"released_during_setup"} <= NEEDS_PERSON
    assert TRACK_FOR.total_seconds() <= LIST_EVERY_MINUTES * 60
    early = [needing(str(5001 + i), "released_during_setup") for i in range(6)]
    topic, marks = Topic(), Marks()
    seen = []
    for n, upto in enumerate((3, 4, 6, 6)):
        before = len(topic.sent)
        assert run(early[:upto], marks, topic, now=at(5 * n))[0][1:] == (0, 0)
        seen.append([(m["Kind"], m.get("count")) for m in topic.sent[before:]])
    # Three single emails, then each run's new ones at once: one alone, then two in a list.
    assert seen == [[(KIND, None)] * 3, [(KIND, None)], [(LIST_KIND, 2)], []]
    assert named(topic) == [n["device_id"] for n in early]
    assert marks.singles == {"released_during_setup": (at(0),) * 3}
    assert marks.lists == {"released_during_setup": at(10)}


# One iPad's mark of another shape than the job writes


def test_a_mark_of_another_shape_holds_its_own_ipads_email_and_the_rest_go_out():
    topic, marks = Topic(), Marks()
    marks.other_shape.add("5002")
    items = [needing("5001"), needing("5002"), needing("5002", status="refused"), needing("5003")]
    (sent, failed, waiting), lines = run(items, marks, topic)
    # One failure for the mark; both of 5002's entries wait for a run that can read it.
    assert (sent, failed, waiting) == (2, 1, 2)
    assert [m["device_id"] for m in topic.sent] == ["5001", "5003"]
    assert (marks.marked, marks.singles_saves) == (["5001", "5003"], 1)
    assert lines[0] == {
        "event": "needs_person_notify_failed",
        "step": "load",
        "device_id": "5002",
        "error": "malformed_row:notified#5002",
    }
    assert [x for x in lines if x.get("device_id") == "5002"] == [lines[0]]
    # The same on the next run: 5002 still waits, and nobody is emailed twice.
    again = Topic()
    assert run(items, marks, again)[0] == (0, 1, 2)
    assert (again.sent, marks.marked) == ([], ["5001", "5003"])


def test_an_ipad_whose_mark_is_of_another_shape_is_in_no_list_email():
    topic, marks = Topic(), Marks()
    marks.other_shape.add("5003")
    items = [needing(str(5001 + n)) for n in range(SINGLE_LIMIT + 2)]
    (sent, failed, waiting), _lines = run(items, marks, topic)
    assert (sent, failed, waiting) == (1, 1, 1)
    (listed,) = topic.sent
    assert listed["Kind"] == LIST_KIND
    assert (listed["count"], [x["device_id"] for x in listed["ipads"]]) == (
        SINGLE_LIMIT + 1,
        ["5001", "5002", "5004", "5005"],
    )
    assert marks.marked == ["5001", "5002", "5004", "5005"]
