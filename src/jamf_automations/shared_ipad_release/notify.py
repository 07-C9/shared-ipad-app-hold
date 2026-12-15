# ABOUTME: Sends one needs-a-person message to the alerts topic per iPad per status, once for
# ABOUTME: each enrollment or wait (the two waiting statuses as one); past three an hour, lists.
from __future__ import annotations

import json
import re
from collections.abc import Callable
from datetime import datetime, timedelta
from typing import Any, NamedTuple

from jamf_automations.shared_ipad_release.history import (
    CALL_SECONDS,
    MALFORMED_ROW,
    NOTIFIED_PREFIX,
    History,
    HistoryError,
    Mark,
    mark_family,
)
from jamf_automations.shared_ipad_release.release import WAITING_STATUSES

# The forwarder reads a message with this Kind as one held iPad that needs a person
# (alerting/forwarder.py NEEDS_PERSON_KIND); anything else on the topic is an alarm.
KIND = "shared-ipad-needs-person"
# Messages a run sends at most; the rest go out on the next run, 5 minutes later. Each send is one
# topic call plus one mark write, each bounded by CALL_SECONDS.
MAX_PER_RUN = 10
# One cause puts a cart's iPads in the same status: left in Setup Assistant, a Jamf that
# returns no management history or refuses every write, apps that did not install, writes turned
# off. They reach it on one run or a few iPads a run (they pass the overdue time minutes apart).
# So a status, whichever it is, gets at most SINGLE_LIMIT messages that name one iPad each within
# SINGLE_WINDOW_MINUTES. A run with more iPads not yet told of a status than the status has such
# messages left sends them all in one list message (this Kind; alerting/forwarder.py
# NEEDS_PERSON_LIST_KIND) in place of an email each: their count, and the LIST_ROWS held longest
# (25 rows an email, as the forwarder's MAX_ROWS). Every iPad the list counts is marked as
# told, shown or not, as its own message would mark it, so each is still told once per
# enrollment; the log names each by id (needs_person_notified).
LIST_KIND = "shared-ipad-needs-person-list"
LIST_ROWS = 25
SINGLE_LIMIT = 3
SINGLE_WINDOW_MINUTES = 60
# A status that has had SINGLE_LIMIT single messages, or a list, within SINGLE_WINDOW_MINUTES is
# limited. Its iPads not yet told are held, unmarked, until its newest message is
# LIST_EVERY_MINUTES old, and then go out together in one list: a limited status gets at most
# one message every LIST_EVERY_MINUTES, and each list keeps it limited. One held iPad alone goes
# out as its own message, which names it in the subject, and counts as the list. Holding changes
# nothing the release step counts or logs: a held iPad is in the run's needs_person lines on
# every run. The times are kept by status in the history table (history.py SINGLES_KEY).
LIST_EVERY_MINUTES = 30
# The job lists an iPad released during setup only while it still checks that send
# (release.TRACK_FOR, 30 minutes from the send), which a hold of LIST_EVERY_MINUTES can outlast,
# and a held iPad it no longer lists would never be told. So that status is never held: while
# it is limited, a run's iPads not yet told of it go out on that run, in one list or, for one
# iPad, its own message. Every other status is listed on each run for as long as it lasts
# (apps_missing for app_check.KEEP_FOR, 3 hours from the release, or 2 hours from the run that
# told of it when the iPad had been unconfirmed first).
NEVER_HELD = frozenset({"released_during_setup"})
_LIST_FIELDS = ("device_id", "enrolled", "minutes_since_enrolled", "serial", "asset_tag")
_DIGITS = re.compile(r"[0-9]+", re.ASCII)
_STATUS = re.compile(r"[a-z_]{1,40}", re.ASCII)
_FIELDS = (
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
# App check hook (app_check.py): an apps_missing entry adds these; other messages leave them out.
_APP_FIELDS = ("apps_installed", "apps_expected", "apps_missing")


def notify(
    needing: list[dict[str, Any]],
    history: History | None,
    publish: Callable[[str], None],
    now: str,
    log: Callable[[dict[str, Any]], None],
    *,
    time_left: Callable[[], float],
) -> tuple[int, int, int]:
    """Send a message for each needing iPad whose status has not been emailed this enrollment.

    One message per iPad per status per enrollment: a status that changes to another
    needs-a-person status (a new fix) sends again; a status already emailed in that enrollment,
    flipped back to or not, never does. "Enrollment" is the entry's mark key: its "told_for"
    value when it has one, else its "enrolled" value (the iPad's enrollment time, and for an
    iPad released during setup the enrollment time that was reported for). An iPad's mark
    keeps one key for each family of statuses (history.mark_family), so two statuses of one
    iPad that go by different enrollments are each sent once; a new key starts its own family
    over and leaves the others.

    The statuses of an iPad that is held and waiting (release.WAITING_STATUSES) count as one:
    an iPad emailed for either under a key gets no message for the other under that key, so a
    history that reads on one run and fails on the next sends once. Their entries carry the
    same key: the enrollment time Jamf shows for the iPad, whether the job accepted it or the
    iPad waits for a new one. A wait that starts over while Jamf shows that enrollment sends
    nothing more; a new enrollment sends again.

    A status gets at most SINGLE_LIMIT messages naming one iPad each within
    SINGLE_WINDOW_MINUTES: a run with more iPads not yet emailed for a status than the status
    has such messages left sends them all in one list message for that status (LIST_KIND). A
    status that has had SINGLE_LIMIT single messages, or a list, in the last
    SINGLE_WINDOW_MINUTES is limited: its iPads not yet emailed are held (logged
    needs_person_held_for_list, unmarked, in none of the counts returned) until its newest
    message is LIST_EVERY_MINUTES old, and then share one list; one held iPad alone gets its
    own message, which counts as that list. A status in NEVER_HELD is not held: while it is
    limited, each run's iPads go out on that run. The lists go out before the per-iPad messages, in
    the order needing first has their statuses, each counts as one of the run's MAX_PER_RUN,
    and each marks every iPad it counts. A run that sends a single message or a list stores
    the times by status after the last one.

    A message is marked only after the topic took it, so a failed publish goes out on the next
    run; a mark that fails after the publish can repeat that one message. Without a readable
    history nothing is sent, so a run never repeats every message. The stored times of another
    shape than the job writes are an unreadable history (history.MALFORMED_ROW, logged with
    the row's key): nothing is sent and the row is never written over. One iPad's mark of
    another shape holds that iPad's messages and no other's: sent without it, the iPad would
    be emailed again on every run and its mark written over. It is logged with the mark's key
    and the iPad's Jamf id and counted as one failure, its entries are in no message and
    wait, and its mark is not written. An iPad left without time to send counts as a failure,
    so a slow run is never silent.

    Args:
        needing: release.Summary.needing: one dict per iPad that needs a person.
        history: Where the marks live (the send history table), or None.
        publish: Hands one message (JSON text) to the alerts topic; raises botocore errors.
        now: The run's time (UTC, ISO), sent as SentAt and stored with the mark.
        log: Takes one dict per event line.
        time_left: Seconds left before the run's deadline; no call starts with less than
            CALL_SECONDS.

    Returns:
        (sent, failed, waiting): messages the topic took; publishes, mark writes, the mark read,
        marks of another shape, the write of the messages' times, wrong-shaped entries, and
        iPads or lists left without time, which failed; iPads left for the next run (the
        per-run limit, no time left, the mark read failed, or no history), with the entries
        of an iPad whose mark is of another shape.

    Raises:
        ValueError: now is not a UTC time to the second.
        Exception: Whatever publish raises other than a botocore error (a coding fault); the
            handler logs it by type, counts it as NotifyFailed and raises NotifyFailed after the
            run's metrics line, so the run still counts as completed.
    """
    from botocore.exceptions import BotoCoreError, ClientError

    if not needing:
        return 0, 0, 0
    if history is None:
        return 0, 0, len(needing)
    if time_left() < CALL_SECONDS:
        log({"event": "needs_person_notify_failed", "step": "time", "error": "out_of_time"})
        return 0, 1, len(needing)
    run_at = datetime.strptime(now, _TIME)
    since = (run_at - timedelta(minutes=SINGLE_WINDOW_MINUTES)).strftime(_TIME)
    list_since = (run_at - timedelta(minutes=LIST_EVERY_MINUTES)).strftime(_TIME)
    try:
        told = history.load_notified(
            [n["device_id"] for n in needing if _is_id(n.get("device_id"))]
        )
    except HistoryError as e:
        log({"event": "needs_person_notify_failed", "step": "load", "error": str(e)})
        return 0, 1, len(needing)
    marks, singles, lists = told.marks, told.singles, told.lists
    # By status, the single messages of the last SINGLE_WINDOW_MINUTES, oldest first.
    recent = {status: [at for at in times if at > since] for status, times in singles.items()}
    # By status, its list message of the last SINGLE_WINDOW_MINUTES.
    listed_at = {status: at for status, at in lists.items() if at > since}
    # The limited statuses with one held iPad to send on this run as its own message.
    alone: set[str] = set()
    sent = failed = waiting = published = 0
    for device_id in sorted(told.malformed, key=int):
        failed += 1
        log(_failed("load", device_id, f"{MALFORMED_ROW}:{NOTIFIED_PREFIX}{device_id}"))
    stored = False
    unsent: list[_Unsent] = []
    # The iPads with a held-and-waiting entry to send on this run: one each.
    held: set[str] = set()
    for n in needing:
        device_id = n.get("device_id")
        status = n.get("status")
        if not _is_id(device_id) or not (isinstance(status, str) and _STATUS.fullmatch(status)):
            failed += 1
            log({"event": "needs_person_notify_failed", "step": "shape"})
            continue
        if device_id in told.malformed:
            waiting += 1
            continue
        key = n.get("told_for") or n.get("enrolled") or "none"
        emailed = _emailed(marks, device_id, status, key)
        if status in emailed:
            continue
        if status in WAITING_STATUSES:
            if emailed or device_id in held:
                continue
            held.add(device_id)
        unsent.append(_Unsent(n, device_id, status, key))

    def mark(u: _Unsent) -> None:
        """Write u's iPad's mark with u's status added under its key; the other families of
        the mark stay as they are, and a write that fails leaves the mark as it was read."""
        family = mark_family(u.status)
        told = {
            **marks.get(u.device_id, {}),
            family: (u.key, _emailed(marks, u.device_id, u.status, u.key) | {u.status}),
        }
        history.mark_notified(u.device_id, told, now)
        marks[u.device_id] = told

    for listed in list(dict.fromkeys(u.status for u in unsent)):
        group = sorted((u for u in unsent if u.status == listed), key=_longest_held)
        had = recent.get(listed, [])
        if len(had) >= SINGLE_LIMIT or listed in listed_at:
            if listed not in NEVER_HELD and max([*had, listed_at.get(listed, "")]) > list_since:
                unsent = [u for u in unsent if u.status != listed]
                waits = {"status": listed, "count": len(group)}
                log({"event": "needs_person_held_for_list", **waits})
                continue
            if len(group) == 1:
                alone.add(listed)
                continue
        elif len(group) <= SINGLE_LIMIT - len(had):
            continue
        unsent = [u for u in unsent if u.status != listed]
        about = {"status": listed, "count": len(group)}
        if time_left() < 2 * CALL_SECONDS:
            waiting += len(group)
            failed += 1
            log(_list_failed("time", listed, len(group), "out_of_time"))
            continue
        published += 1
        message = json.dumps(
            {
                "Kind": LIST_KIND,
                "SentAt": now,
                **about,
                "ipads": [{k: u.entry.get(k) for k in _LIST_FIELDS} for u in group[:LIST_ROWS]],
            }
        )
        try:
            publish(message)
        except (ClientError, BotoCoreError) as e:
            failed += 1
            error = _code(e) if isinstance(e, ClientError) else type(e).__name__
            log(_list_failed("publish", listed, len(group), error))
            continue
        sent += 1
        listed_at[listed] = now
        stored = True
        log({"event": "needs_person_list_notified", **about})
        for at, u in enumerate(group):
            if time_left() < CALL_SECONDS:
                # The rest stay unmarked and are told again by the next run.
                failed += 1
                log(_list_failed("time", listed, len(group) - at, "out_of_time"))
                break
            log({"event": "needs_person_notified", "device_id": u.device_id, "status": listed})
            try:
                mark(u)
            except (HistoryError, ValueError) as e:
                failed += 1
                error = str(e) if isinstance(e, HistoryError) else "shape"
                log(_failed("mark", u.device_id, error))
    for u in unsent:
        n, device_id, status = u.entry, u.device_id, u.status
        if published >= MAX_PER_RUN:
            waiting += 1
            continue
        if time_left() < 2 * CALL_SECONDS:
            waiting += 1
            failed += 1
            log(_failed("time", device_id, "out_of_time"))
            continue
        published += 1
        message = json.dumps(
            {
                "Kind": KIND,
                "SentAt": now,
                **{k: n.get(k) for k in _FIELDS},
                **{k: n[k] for k in _APP_FIELDS if k in n},  # App check hook
            }
        )
        try:
            publish(message)
        except ClientError as e:
            failed += 1
            log(_failed("publish", device_id, _code(e)))
            continue
        except BotoCoreError as e:
            failed += 1
            log(_failed("publish", device_id, type(e).__name__))
            continue
        sent += 1
        stored = True
        if status in alone:
            listed_at[status] = now
        else:
            recent.setdefault(status, []).append(now)
        log({"event": "needs_person_notified", "device_id": device_id, "status": status})
        try:
            mark(u)
        except (HistoryError, ValueError) as e:
            failed += 1
            log(_failed("mark", device_id, str(e) if isinstance(e, HistoryError) else "shape"))
    if stored:
        error = "out_of_time" if time_left() < CALL_SECONDS else None
        try:
            if error is None:
                history.save_singles(
                    {status: at for status, at in recent.items() if at},
                    listed_at,
                )
        except (HistoryError, ValueError) as e:
            error = str(e) if isinstance(e, HistoryError) else "shape"
        if error is not None:
            # Later runs count fewer messages than went out, so a status is limited later.
            failed += 1
            log({"event": "needs_person_notify_failed", "step": "singles", "error": error})
    return sent, failed, waiting


# A run's time and the times of single messages, as the handler writes them.
_TIME = "%Y-%m-%dT%H:%M:%SZ"


class _Unsent(NamedTuple):
    """A needing entry of the right shape whose status has not been emailed under its mark
    key."""

    entry: dict[str, Any]
    device_id: str
    status: str
    key: str


def _emailed(marks: dict[str, Mark], device_id: str, status: str, key: str) -> frozenset[str]:
    """The statuses of status's family that device_id has been emailed for under key."""
    prior = marks.get(device_id, {}).get(mark_family(status))
    return prior[1] if prior is not None and prior[0] == key else frozenset()


def _longest_held(u: _Unsent) -> tuple[int, int]:
    minutes = u.entry.get("minutes_since_enrolled")
    known = isinstance(minutes, int) and not isinstance(minutes, bool)
    return (-minutes if known else 1, int(u.device_id))


def _list_failed(step: str, status: str, count: int, error: str) -> dict[str, Any]:
    return {
        "event": "needs_person_notify_failed",
        "step": step,
        "status": status,
        "count": count,
        "error": error,
    }


def _is_id(value: Any) -> bool:
    return isinstance(value, str) and _DIGITS.fullmatch(value) is not None


def _failed(step: str, device_id: str, error: str) -> dict[str, Any]:
    return {
        "event": "needs_person_notify_failed",
        "step": step,
        "device_id": device_id,
        "error": error,
    }


def _code(e: Any) -> str:
    code = (getattr(e, "response", None) or {}).get("Error", {}).get("Code")
    if isinstance(code, str) and code.isascii() and code.isalnum() and len(code) <= 64:
        return code
    return type(e).__name__
