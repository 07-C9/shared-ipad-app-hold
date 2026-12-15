# ABOUTME: The release job's DynamoDB store: per-iPad send history and needs-a-person marks, plus
# ABOUTME: the run state (enrollments accepted and released, the last good run, recent sends).
from __future__ import annotations

import json
import re
import time
from collections.abc import Callable, Collection, Mapping, Sequence
from typing import Any, NamedTuple, Protocol

# A row outlives any hold (minutes) by days, then DynamoDB's TTL removes it.
TTL_DAYS = 7
# How long a needs-a-person mark lives: a stuck iPad can wait on a person for more than a week,
# and a mark that expired would email it again for the same status. A re-enrollment starts a new
# mark whatever its age.
MARK_TTL_DAYS = 90
# The boto3 client's limits for the history table (botocore Config; its defaults are 60 s connect
# and 60 s read). total_max_attempts counts the first request, so one retry.
CLIENT_CONFIG: dict[str, Any] = {
    "connect_timeout": 2,
    "read_timeout": 2,
    "retries": {"total_max_attempts": 2, "mode": "standard"},
}
# The longest one call can take at those limits: two attempts of 2 + 2 s, plus standard mode's
# backoff before the retry (at most 1 s for throttling, raised by up to 5 s for a retry-after
# header; boto3 retries guide). No call starts with less than this left in the run.
CALL_SECONDS = 15
# BatchGetItem takes at most 100 keys a call (DynamoDB API reference, BatchGetItem).
BATCH_KEYS = 100
# BatchGetItem may return UnprocessedKeys; AWS documents asking again for them with exponential
# backoff. Three more asks, then the run reports the history as unavailable.
UNPROCESSED_RETRIES = 3
# A Jamf id: ASCII digits only, as release.py and handler.py check them.
_DIGITS = re.compile(r"[0-9]+", re.ASCII)
OUTCOMES = frozenset({"sent", "refused", "mismatch", "released"})
# A needs-a-person email mark shares the table under its own key, so a send-row read never
# returns one (_record wants a bare Jamf id) and a mark read never returns a send row.
NOTIFIED_PREFIX = "notified#"
# A mark's statuses: the needs-a-person statuses already emailed for that enrollment, sorted and
# joined with commas (release.py NEEDS_PERSON names are lowercase words and underscores).
_STATUS = re.compile(r"[a-z_]{1,40}", re.ASCII)
# A mark's enrollment: the iPad's last enrollment time, or "none" when Jamf reports none.
_MARK_ENROLLED = re.compile(
    r"none|[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", re.ASCII
)
# A mark keeps one enrollment for each family of statuses, because one iPad's statuses can go
# by different enrollments on the same run: an iPad released during setup is marked under the
# enrollment that was reported for, one short of apps under the enrollment it was released
# for, and a held one under the enrollment time Jamf shows. With one enrollment for the whole
# mark, each of two such statuses would erase the other's and both would be emailed again on
# every run. The two waiting statuses are one family (release.py WAITING_STATUSES; a test
# keeps them equal), and every other status is in RELEASE_FAMILY.
WAITING_FAMILY = "waiting"
RELEASE_FAMILY = "release"
_FAMILY = {
    "held_without_enrollment": WAITING_FAMILY,
    "history_unreadable": WAITING_FAMILY,
    "released_during_setup": "released_during_setup",
    "apps_missing": "apps_missing",
}
# The times of the newest needs-a-person emails that named one iPad each, by status, and of
# each status's newest list email, share the table under a key no mark has (a mark's key ends
# in a Jamf id): notify.py reads them to hold an iPad for a list email once its status has had
# SINGLE_LIMIT single emails, or a list, within the hour.
SINGLES_KEY = NOTIFIED_PREFIX + "singles"
# The most times the row holds for one status; notify.py sends SINGLE_LIMIT (3) within the hour.
SINGLES_MAX = 10
# The run state shares the table under three more kinds of key, none of them a bare Jamf id or a
# mark key, so no read ever takes one kind of row for another: one row per iPad the job has seen
# held (SeenRecord), one row for the last good run, and one row listing the recent sends.
SEEN_PREFIX = "seen#"
LAST_RUN_KEY = "run#last"
TRACKED_KEY = "tracked#sends"
# Every time in the run state: UTC to the second, as release.py writes them.
_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", re.ASCII)
# A seen row's history mark: a count of management commands.
_COUNT = re.compile(r"[0-9]{1,6}", re.ASCII)
# The most sends the tracked row holds. A run tracks at most 10 sends Jamf took (refused writes
# are not tracked) and they are kept 30 minutes (release.py MAX_UNANSWERED_SENDS and TRACK_FOR),
# so about 70; a longer list is not the job's.
TRACKED_MAX = 500
# Why a row DynamoDB returned could not be read: some part of it has another shape than the
# job writes. Read as no row, the run would decide without what the row held, and its next
# write would put a row without it in the row's place. So a read never gives such a row as no
# row. A row that is one iPad's own (its send row, its seen row, its mark) is set aside: the
# read names that iPad (the malformed field of what it returns) and gives every other row,
# and the caller leaves that iPad alone. A row every iPad shares (the last run, the recent
# sends, the email times) fails the read.
MALFORMED_ROW = "malformed_row"
# The Jamf id in the key of a row that is one iPad's own.
_OWN_ID = re.compile(r"[0-9]{1,20}", re.ASCII)
# The keys the job writes, which a failed read may name: a Jamf id, a seen row's or a mark's
# key, and the keys of the one-row lists.
_ROW_KEY = re.compile(
    rf"(?:{SEEN_PREFIX}|{NOTIFIED_PREFIX})?[0-9]{{1,20}}"
    rf"|{LAST_RUN_KEY}|{TRACKED_KEY}|{SINGLES_KEY}",
    re.ASCII,
)


class HistoryError(RuntimeError):
    """The history could not be read or written. The message is an AWS error code, or
    MALFORMED_ROW for a stored row of another shape than the job writes, followed by a colon
    and the row's key when the key is one the job writes. It never holds a stored value."""


class SendRecord(NamedTuple):
    """Release writes to one iPad for one enrollment."""

    enrolled: str  # the iPad's last enrollment time (UTC, ISO), the sends belong to
    sends: int  # writes sent for that enrollment, refused ones included
    first_sent: str  # UTC, ISO
    last_sent: str  # UTC, ISO
    last_outcome: str  # one of OUTCOMES
    accepted: int  # of those, writes Jamf did not refuse (sent, mismatch or released)


class SeenRecord(NamedTuple):
    """What the job knows about one iPad's enrollments. Each field is a time (UTC, ISO) or "",
    but for the history mark."""

    enrolled: str  # the enrollment time the job accepted for this iPad
    released_for: str  # the enrollment time a release was confirmed for
    waiting_since: str  # when its wait for an enrollment to finish began
    waiting_seen: str  # the last run that saw it waiting
    held_seen: str = ""  # the last run that saw it held and not Released
    early_for: str = ""  # the enrollment time a release during setup was reported for
    # When the setup after the accepted enrollment finished: the time its DeviceConfigured
    # command completed, as a run last read it from the management history. "" until one did.
    configured_at: str = ""
    void_for: str = ""  # the enrollment time whose acceptance a restarted setup made void
    # The count of management commands completed since the accepted enrollment, as a run last
    # read it (digits), to tell a setup that started again. "" when not taken.
    history_mark: str = ""
    # The last run that read its management history at its turn (answered or failed), for the
    # order of the turns that do not go by enrollment. "" when none has since the enrollment
    # was accepted.
    read_at: str = ""
    # From when the iPad can be released, as the last read of its management history showed:
    # release.SETTLE_AFTER_SETUP after the DeviceConfigured of a finished setup. "" when that
    # read showed no finished setup. An iPad with one waits for that time or for a send,
    # and for no setup.
    ready_at: str = ""
    # The run whose read of its management history at its turn failed, while that is the
    # last read made of it. "" once Jamf answers a read with the history. An iPad with one
    # is read after the sends of the others.
    unread_at: str = ""


class Tracked(NamedTuple):
    """One release write the job checks again after it has landed."""

    device_id: str  # the Jamf id
    enrolled: str  # the enrollment time the write was for (UTC, ISO)
    sent_at: str  # the start of the run that sent it (UTC, ISO)


# One iPad's mark: for each family with an email on record, the enrollment the emails were
# for and the statuses emailed in it.
Mark = dict[str, tuple[str, frozenset[str]]]


class SendRows(dict[str, SendRecord]):
    """The send rows a read found, by Jamf id, and the iPads whose send row it set aside."""

    # The Jamf ids whose stored send row has another shape than the job writes (MALFORMED_ROW).
    malformed: frozenset[str]

    def __init__(
        self, rows: Mapping[str, SendRecord] | None = None, malformed: Collection[str] = ()
    ) -> None:
        """Hold rows, and the ids in malformed as the iPads set aside."""
        super().__init__(rows or {})
        self.malformed = frozenset(malformed)


class Notified(NamedTuple):
    """What the needs-a-person step has on record."""

    # The mark of each iPad that has one, by Jamf id.
    marks: dict[str, Mark]
    # By status, when its newest emails naming one iPad each went out (UTC, ISO), oldest first.
    singles: dict[str, tuple[str, ...]]
    # By status, when its newest list email went out (UTC, ISO).
    lists: dict[str, str]
    # The Jamf ids whose stored mark has another shape than the job writes (MALFORMED_ROW).
    malformed: frozenset[str] = frozenset()


class RunState(NamedTuple):
    """What a run reads before it decides anything."""

    seen: dict[str, SeenRecord]  # by Jamf id, for the ids asked for that have a row
    last_run: str | None  # the start of the last run whose state writes all succeeded
    tracked: tuple[Tracked, ...]  # the recent sends
    # The Jamf ids whose stored seen row has another shape than the job writes (MALFORMED_ROW).
    malformed: frozenset[str] = frozenset()


class History(Protocol):
    """Where the release job keeps its send history and its run state."""

    def load(self, device_ids: list[str]) -> SendRows:
        """The stored record for each id that has one.

        Args:
            device_ids: Jamf ids.

        Returns:
            One SendRecord per id that has a stored one in the shape the store writes, and the
            ids whose stored record has another shape (SendRows.malformed).

        Raises:
            HistoryError: The store could not be read.
        """
        ...

    def record(
        self, device_id: str, enrolled: str, outcome: str, at: str, previous: SendRecord | None
    ) -> SendRecord:
        """Count one more write to device_id and return its new record.

        Args:
            device_id: The Jamf id.
            enrolled: The iPad's last enrollment time the write belongs to (UTC, ISO).
            outcome: How the write ended (OUTCOMES).
            at: When it was sent (UTC, ISO).
            previous: The record read at the start of the run, or None.

        Returns:
            The new record.

        Raises:
            ValueError: outcome is not one of OUTCOMES.
            HistoryError: The store refused the write.
        """
        ...

    def load_notified(self, device_ids: list[str]) -> Notified:
        """The mark of each id that has one, the times of the newest single emails, and the
        ids whose stored mark has another shape than the store writes (Notified.malformed).

        Raises:
            HistoryError: The store could not be read, or the stored times have another shape
                than the store writes (MALFORMED_ROW).
        """
        ...

    def mark_notified(
        self, device_id: str, mark: Mapping[str, tuple[str, Collection[str]]], at: str
    ) -> None:
        """Remember device_id's whole mark: each family's enrollment and statuses emailed.

        Raises:
            ValueError: A value has a shape the store does not keep.
            HistoryError: The store refused the write.
        """
        ...

    def save_singles(self, sent: Mapping[str, Sequence[str]], lists: Mapping[str, str]) -> None:
        """Remember, by status, when its newest emails naming one iPad each went out and when
        its newest list email did.

        Raises:
            ValueError: A value has a shape the store does not keep.
            HistoryError: The store refused the write.
        """
        ...

    def load_state(self, device_ids: list[str]) -> RunState:
        """The run state: the seen record of each id that has one, the last good run's start
        and the recent sends.

        Args:
            device_ids: Jamf ids.

        Returns:
            The state; a store with nothing in it gives RunState({}, None, ()). The ids whose
            stored seen record has another shape than the store writes are in its malformed
            field, with no seen record.

        Raises:
            HistoryError: The store could not be read, or the stored last run or recent sends
                have another shape than the store writes (MALFORMED_ROW).
        """
        ...

    def save_seen(self, device_id: str, record: SeenRecord) -> None:
        """Store device_id's seen record whole, in place of any earlier one.

        Raises:
            ValueError: A value has a shape the store does not keep.
            HistoryError: The store refused the write.
        """
        ...

    def save_tracked(self, items: Collection[Tracked]) -> None:
        """Store the recent sends whole, in place of the earlier list.

        Raises:
            ValueError: A value has a shape the store does not keep.
            HistoryError: The store refused the write.
        """
        ...

    def save_last_run(self, at: str) -> None:
        """Store the start (UTC, ISO) of a run whose state writes all succeeded.

        Raises:
            ValueError: A value has a shape the store does not keep.
            HistoryError: The store refused the write.
        """
        ...


class DynamoHistory:
    """The send history and run state in one DynamoDB table keyed on device_id (a Jamf id, or a
    prefixed key for a mark or a state row).

    One run writes at a time (the function's reserved concurrency is 1), so a row is written
    whole with PutItem from the record the run read at its start.
    """

    def __init__(
        self,
        client: Any,
        table: str,
        *,
        sleep: Callable[[float], None] = time.sleep,
        epoch: Callable[[], float] = time.time,
        time_left: Callable[[], float] = lambda: float("inf"),
    ) -> None:
        """Args:
        client: A boto3 DynamoDB client, made with CLIENT_CONFIG.
        table: The table name.
        sleep: Waits between asks for unprocessed keys.
        epoch: Seconds since 1970, for the row's TTL.
        time_left: Seconds left before the run's deadline; no call starts with less than
            CALL_SECONDS.
        """
        self._client = client
        self._table = table
        self._sleep = sleep
        self._epoch = epoch
        self._time_left = time_left

    def _budget(self) -> None:
        if self._time_left() < CALL_SECONDS:
            raise HistoryError("out_of_time")

    def load(self, device_ids: list[str]) -> SendRows:
        """Read the rows for device_ids with strongly consistent reads.

        Args:
            device_ids: Jamf ids; a repeated id is asked for once.

        Returns:
            One SendRecord per id that has a row in the shape the job writes, and the ids
            whose row has another shape (SendRows.malformed).

        Raises:
            HistoryError: DynamoDB refused, keys stayed unprocessed after UNPROCESSED_RETRIES,
                the run had less than CALL_SECONDS left before a call ("out_of_time"), or a
                row it returned has a key that is no Jamf id (MALFORMED_ROW).
        """
        found: dict[str, SendRecord] = {}
        malformed: set[str] = set()
        for item in self._batch_get(device_ids):
            rec = _record(item)
            if rec is None:
                malformed.add(_own(item, ""))
                continue
            found[rec[0]] = rec[1]
        return SendRows(found, malformed)

    def load_notified(self, device_ids: list[str]) -> Notified:
        """Read the needs-a-person marks for device_ids and the times of the newest single
        emails, in one read, as load reads send rows.

        Args:
            device_ids: Jamf ids.

        Returns:
            Each mark, by Jamf id: for each family (mark_family), the enrollment its emails
            were for ("none" when Jamf reported none) and the statuses emailed in it. A row
            written with one enrollment for the whole iPad (the shape before marks had
            families) reads as that enrollment for each family its statuses are in
            (by_family), so no status emailed under it is emailed again. And the single-email
            times and the newest list time by status; a row with no list times reads as no
            list. And the ids whose mark has any part of another shape (Notified.malformed):
            read as no mark, such an iPad would be emailed again and its mark written over.

        Raises:
            HistoryError: As load; MALFORMED_ROW and the row's key for a row of times with
                any part of another shape, and MALFORMED_ROW for a row whose key is no
                mark's.
        """
        marks: dict[str, Mark] = {}
        singles: dict[str, tuple[str, ...]] = {}
        lists: dict[str, str] = {}
        malformed: set[str] = set()
        for item in self._batch_get([*(NOTIFIED_PREFIX + d for d in device_ids), SINGLES_KEY]):
            if _text(item, "device_id") == SINGLES_KEY:
                times = _singles(item)
                if times is None:
                    raise _malformed(item)
                singles, lists = times
                continue
            mark = _mark(item)
            if mark is None:
                malformed.add(_own(item, NOTIFIED_PREFIX))
                continue
            marks[mark[0]] = mark[1]
        return Notified(marks, singles, lists, frozenset(malformed))

    def mark_notified(
        self, device_id: str, mark: Mapping[str, tuple[str, Collection[str]]], at: str
    ) -> None:
        """Write device_id's needs-a-person mark, every family of it (the write replaces the
        row, so a family left out is forgotten).

        Args:
            device_id: The Jamf id.
            mark: For each family with an email on record: the enrollment its emails were for
                (UTC, ISO), or "none", and every status emailed in it, the newest included.
            at: When the newest email was handed to the topic (UTC, ISO).

        Raises:
            ValueError: A value has the wrong shape, or mark or a family's statuses is empty.
            HistoryError: As record.
        """
        if not _DIGITS.fullmatch(device_id) or not mark:
            raise ValueError("bad mark")
        for family, (enrolled, statuses) in mark.items():
            if (
                not _STATUS.fullmatch(family)
                or not _MARK_ENROLLED.fullmatch(enrolled)
                or not statuses
                or not all(isinstance(x, str) and _STATUS.fullmatch(x) for x in statuses)
            ):
                raise ValueError("bad mark")
        self._put(
            {
                "device_id": {"S": NOTIFIED_PREFIX + device_id},
                "families": {
                    "M": {
                        family: {
                            "M": {
                                "key": {"S": enrolled},
                                "statuses": {"S": ",".join(sorted(statuses))},
                            }
                        }
                        for family, (enrolled, statuses) in mark.items()
                    }
                },
                "notified_at": {"S": at},
                "expires": {"N": str(int(self._epoch()) + MARK_TTL_DAYS * 86400)},
            }
        )

    def save_singles(self, sent: Mapping[str, Sequence[str]], lists: Mapping[str, str]) -> None:
        """Write the times of the newest single emails and of the newest list email, every
        status of them (the write replaces the row).

        Args:
            sent: By status, when its newest emails naming one iPad each went out (UTC, ISO),
                oldest first: 1 to SINGLES_MAX times each. Empty when no status has one.
            lists: By status, when its newest list email went out (UTC, ISO). Empty when no
                status has one.

        Raises:
            ValueError: A status or a time has the wrong shape, or a status has no time or
                more than SINGLES_MAX.
            HistoryError: As record.
        """
        for status, times in sent.items():
            if (
                not _STATUS.fullmatch(status)
                or not 1 <= len(times) <= SINGLES_MAX
                or not all(isinstance(x, str) and _TIME.fullmatch(x) for x in times)
            ):
                raise ValueError("bad singles")
        for status, at in lists.items():
            if not _STATUS.fullmatch(status) or not (isinstance(at, str) and _TIME.fullmatch(at)):
                raise ValueError("bad singles")
        self._put(
            {
                "device_id": {"S": SINGLES_KEY},
                "sent": {"M": {status: {"S": ",".join(times)} for status, times in sent.items()}},
                "listed": {"M": {status: {"S": at} for status, at in lists.items()}},
                "expires": {"N": str(int(self._epoch()) + TTL_DAYS * 86400)},
            }
        )

    def load_state(self, device_ids: list[str]) -> RunState:
        """Read the run state in one strongly consistent batch, as load reads send rows.

        Args:
            device_ids: Jamf ids whose seen rows the run needs.

        Returns:
            The seen rows by Jamf id, the last good run's start (None when there is no row)
            and the recent sends (empty when there is no row). And the ids whose seen row has
            any part of another shape (RunState.malformed): read as no row, the run would
            release such an iPad without what the row held and write a row over it.

        Raises:
            HistoryError: As load; MALFORMED_ROW and the row's key for a last run row or a
                row of recent sends with any part of another shape, and MALFORMED_ROW for a
                row whose key is no seen row's.
        """
        seen: dict[str, SeenRecord] = {}
        malformed: set[str] = set()
        last_run: str | None = None
        tracked: tuple[Tracked, ...] = ()
        keys = [SEEN_PREFIX + d for d in device_ids]
        for item in self._batch_get([*keys, LAST_RUN_KEY, TRACKED_KEY]):
            key = _text(item, "device_id")
            if key == LAST_RUN_KEY:
                at = _text(item, "at")
                if at is None or not _TIME.fullmatch(at):
                    raise _malformed(item)
                last_run = at
            elif key == TRACKED_KEY:
                sends = _tracked(item)
                if sends is None:
                    raise _malformed(item)
                tracked = sends
            else:
                row = _seen(item)
                if row is None:
                    malformed.add(_own(item, SEEN_PREFIX))
                    continue
                seen[row[0]] = row[1]
        return RunState(seen, last_run, tracked, frozenset(malformed))

    def save_seen(self, device_id: str, record: SeenRecord) -> None:
        """Write device_id's seen row whole.

        Args:
            device_id: The Jamf id.
            record: Its record; each field a time (UTC, ISO) or "", the marks in their
                own shapes.

        Raises:
            ValueError: The id or a field has the wrong shape.
            HistoryError: As record.
        """
        if (
            not (isinstance(device_id, str) and _DIGITS.fullmatch(device_id))
            or not isinstance(record, SeenRecord)
            or not _seen_shaped(record)
        ):
            raise ValueError("bad seen record")
        self._put(
            {
                "device_id": {"S": SEEN_PREFIX + device_id},
                **{name: {"S": value} for name, value in record._asdict().items()},
                "expires": {"N": str(int(self._epoch()) + MARK_TTL_DAYS * 86400)},
            }
        )

    def save_tracked(self, items: Collection[Tracked]) -> None:
        """Write the recent sends whole, as one JSON list of [id, enrolled, sent_at].

        Args:
            items: Every send to keep; an empty collection clears the list.

        Raises:
            ValueError: An entry has the wrong shape, or there are more than TRACKED_MAX.
            HistoryError: As record.
        """
        rows = [list(t) for t in items]
        if len(rows) > TRACKED_MAX or not all(_is_tracked(r) for r in rows):
            raise ValueError("bad tracked sends")
        self._put(
            {
                "device_id": {"S": TRACKED_KEY},
                "sends": {"S": json.dumps(rows, separators=(",", ":"))},
                "expires": {"N": str(int(self._epoch()) + TTL_DAYS * 86400)},
            }
        )

    def save_last_run(self, at: str) -> None:
        """Write the start of a run whose state writes all succeeded.

        Args:
            at: The run's start (UTC, ISO).

        Raises:
            ValueError: at is not a time of that shape.
            HistoryError: As record.
        """
        if not (isinstance(at, str) and _TIME.fullmatch(at)):
            raise ValueError("bad run time")
        self._put(
            {
                "device_id": {"S": LAST_RUN_KEY},
                "at": {"S": at},
                "expires": {"N": str(int(self._epoch()) + TTL_DAYS * 86400)},
            }
        )

    def _batch_get(self, keys_wanted: list[str]) -> list[dict[str, Any]]:
        from botocore.exceptions import BotoCoreError, ClientError

        # BatchGetItem refuses a request that names one key twice.
        ids = list(dict.fromkeys(keys_wanted))
        items: list[dict[str, Any]] = []
        try:
            for start in range(0, len(ids), BATCH_KEYS):
                keys = [{"device_id": {"S": d}} for d in ids[start : start + BATCH_KEYS]]
                request = {self._table: {"Keys": keys, "ConsistentRead": True}}
                for attempt in range(UNPROCESSED_RETRIES + 1):
                    self._budget()
                    out = self._client.batch_get_item(RequestItems=request)
                    items.extend((out.get("Responses") or {}).get(self._table) or [])
                    left = (out.get("UnprocessedKeys") or {}).get(self._table)
                    if not left or not left.get("Keys"):
                        break
                    if attempt == UNPROCESSED_RETRIES:
                        raise HistoryError("unprocessed keys")
                    request = {self._table: left}
                    self._sleep(0.05 * 2**attempt)
        except ClientError as e:
            raise HistoryError(_code(e)) from None
        except BotoCoreError as e:
            raise HistoryError(type(e).__name__) from None
        return items

    def _put(self, item: dict[str, Any]) -> None:
        from botocore.exceptions import BotoCoreError, ClientError

        self._budget()
        try:
            self._client.put_item(TableName=self._table, Item=item)
        except ClientError as e:
            raise HistoryError(_code(e)) from None
        except BotoCoreError as e:
            raise HistoryError(type(e).__name__) from None

    def record(
        self, device_id: str, enrolled: str, outcome: str, at: str, previous: SendRecord | None
    ) -> SendRecord:
        """Write the row for one more release write to device_id.

        Args:
            device_id: The Jamf id.
            enrolled: The iPad's last enrollment time this write belongs to.
            outcome: How the write ended (OUTCOMES).
            at: When it was sent (UTC, ISO).
            previous: The record read at the start of the run, or None.

        Returns:
            The new record. A previous record for another enrollment starts over at 1.

        Raises:
            ValueError: outcome is not one of OUTCOMES.
            HistoryError: DynamoDB refused the write, or the run had less than CALL_SECONDS left
                ("out_of_time").
        """
        if outcome not in OUTCOMES:
            raise ValueError("unknown outcome")
        new = next_record(previous, enrolled, outcome, at)
        item = {
            "device_id": {"S": device_id},
            "enrolled": {"S": new.enrolled},
            "sends": {"N": str(new.sends)},
            "first_sent": {"S": new.first_sent},
            "last_sent": {"S": new.last_sent},
            "last_outcome": {"S": new.last_outcome},
            "accepted": {"N": str(new.accepted)},
            "expires": {"N": str(int(self._epoch()) + TTL_DAYS * 86400)},
        }
        self._put(item)
        return new


def next_record(previous: SendRecord | None, enrolled: str, outcome: str, at: str) -> SendRecord:
    """The record after one more send to an iPad.

    Args:
        previous: The iPad's record before this send, or None.
        enrolled: The iPad's last enrollment time this send belongs to (UTC, ISO).
        outcome: How the send ended (OUTCOMES).
        at: When it was sent (UTC, ISO).

    Returns:
        previous with one more send; a previous record for another enrollment starts over at 1.
    """
    same = previous is not None and previous.enrolled == enrolled
    took = 0 if outcome == "refused" else 1
    return SendRecord(
        enrolled,
        previous.sends + 1 if same and previous else 1,
        previous.first_sent if same and previous else at,
        at,
        outcome,
        previous.accepted + took if same and previous else took,
    )


def _record(item: dict[str, Any]) -> tuple[str, SendRecord] | None:
    try:
        rec = SendRecord(
            item["enrolled"]["S"],
            _whole(item["sends"]["N"]),
            item["first_sent"]["S"],
            item["last_sent"]["S"],
            item["last_outcome"]["S"],
            _whole(item["accepted"]["N"]),
        )
        device_id = item["device_id"]["S"]
    except (KeyError, TypeError, ValueError):
        return None
    if rec.last_outcome not in OUTCOMES or rec.sends < 1 or not 0 <= rec.accepted <= rec.sends:
        return None
    if not _DIGITS.fullmatch(device_id):
        return None
    return device_id, rec


def _whole(value: Any) -> int:
    """The count a DynamoDB number attribute holds, which DynamoDB returns as text.

    Raises:
        TypeError: value is not text (a bool is the int 1 to Python, and no count).
        ValueError: The text is no whole number.
    """
    if not isinstance(value, str):
        raise TypeError("a number attribute is text")
    return int(value)


def mark_family(status: str) -> str:
    """The family of a needs-a-person status: the statuses that share one enrollment in a mark.

    Args:
        status: A needs-a-person status (release.py NEEDS_PERSON).

    Returns:
        WAITING_FAMILY for the two waiting statuses, the status itself for an iPad released
        during setup or short of apps, and RELEASE_FAMILY for every other.
    """
    return _FAMILY.get(status, RELEASE_FAMILY)


def by_family(enrolled: str, statuses: Collection[str]) -> Mark:
    """The mark that holds statuses under one enrollment, each in its family.

    Args:
        enrolled: The enrollment the emails were for (UTC, ISO), or "none".
        statuses: The statuses emailed in it.

    Returns:
        For each family one of statuses is in: enrolled and the statuses of that family.
    """
    return {
        family: (enrolled, frozenset(x for x in statuses if mark_family(x) == family))
        for family in {mark_family(x) for x in statuses}
    }


def _emailed(enrolled: str | None, joined: str | None) -> tuple[str, frozenset[str]] | None:
    """One enrollment and its statuses as a mark row stores them, or None for a wrong shape."""
    if enrolled is None or joined is None or not _MARK_ENROLLED.fullmatch(enrolled):
        return None
    statuses = joined.split(",")
    if not all(_STATUS.fullmatch(x) for x in statuses):
        return None
    return enrolled, frozenset(statuses)


def _mark(item: dict[str, Any]) -> tuple[str, Mark] | None:
    key = _text(item, "device_id")
    if key is None or not key.startswith(NOTIFIED_PREFIX):
        return None
    device_id = key[len(NOTIFIED_PREFIX) :]
    if not _DIGITS.fullmatch(device_id):
        return None
    if "families" not in item:
        # The shape before marks had families: one enrollment for all the iPad's statuses.
        whole = _emailed(_text(item, "enrolled"), _text(item, "statuses"))
        return None if whole is None else (device_id, by_family(*whole))
    families = _map(item, "families")
    if not families:
        return None
    mark: Mark = {}
    for family, value in families.items():
        inner = _map({"value": value}, "value")
        emailed = None if inner is None else _emailed(_text(inner, "key"), _text(inner, "statuses"))
        if emailed is None or not _STATUS.fullmatch(family):
            return None
        mark[family] = emailed
    return device_id, mark


def _singles(
    item: dict[str, Any],
) -> tuple[dict[str, tuple[str, ...]], dict[str, str]] | None:
    """The single-email times and the newest list times a SINGLES_KEY row holds, or None when
    any part has another shape; a row with no list times has no list."""
    sent = _map(item, "sent")
    if sent is None:
        return None
    found: dict[str, tuple[str, ...]] = {}
    for status, value in sent.items():
        joined = _text({"value": value}, "value")
        times = tuple(joined.split(",")) if joined is not None else ()
        if (
            not _STATUS.fullmatch(status)
            or not 1 <= len(times) <= SINGLES_MAX
            or not all(_TIME.fullmatch(x) for x in times)
        ):
            return None
        found[status] = times
    listed = _map(item, "listed") if "listed" in item else {}
    if listed is None:
        return None
    lists: dict[str, str] = {}
    for status, value in listed.items():
        at = _text({"value": value}, "value")
        if not _STATUS.fullmatch(status) or at is None or not _TIME.fullmatch(at):
            return None
        lists[status] = at
    return found, lists


def _map(item: Any, name: str) -> dict[str, Any] | None:
    """The map attribute name of a DynamoDB item, or None when it is missing or not a map with
    string keys."""
    try:
        value = item[name]["M"]
    except (KeyError, TypeError):
        return None
    if not isinstance(value, dict) or not all(isinstance(k, str) for k in value):
        return None
    return value


def _text(item: Any, name: str) -> str | None:
    """The string attribute name of a DynamoDB item, or None when it is missing or not a string."""
    try:
        value = item[name]["S"]
    except (KeyError, TypeError):
        return None
    return value if isinstance(value, str) else None


def _time_or_empty(value: Any) -> bool:
    return isinstance(value, str) and (value == "" or _TIME.fullmatch(value) is not None)


def _seen_shaped(values: Any) -> bool:
    """True when values are a SeenRecord's fields, each in its own shape."""
    for name, value in zip(SeenRecord._fields, values, strict=True):
        if not isinstance(value, str):
            return False
        if name == "history_mark":
            ok = value == "" or _COUNT.fullmatch(value) is not None
        else:
            ok = _time_or_empty(value)
        if not ok:
            return False
    return True


def _seen(item: dict[str, Any]) -> tuple[str, SeenRecord] | None:
    key = _text(item, "device_id")
    if key is None or not key.startswith(SEEN_PREFIX):
        return None
    device_id = key[len(SEEN_PREFIX) :]
    fields = [_text(item, name) for name in SeenRecord._fields]
    if not _DIGITS.fullmatch(device_id) or not _seen_shaped(fields):
        return None
    return device_id, SeenRecord(*(x or "" for x in fields))


def _is_tracked(row: Any) -> bool:
    return (
        isinstance(row, list)
        and len(row) == 3
        and all(isinstance(x, str) for x in row)
        and _DIGITS.fullmatch(row[0]) is not None
        and _TIME.fullmatch(row[1]) is not None
        and _TIME.fullmatch(row[2]) is not None
    )


def _tracked(item: dict[str, Any]) -> tuple[Tracked, ...] | None:
    """The recent sends a TRACKED_KEY row holds, or None when any part has another shape."""
    text = _text(item, "sends")
    if text is None:
        return None
    try:
        rows = json.loads(text)
    except (ValueError, RecursionError):
        # Not JSON, or nested too deep for the parser: not a list this job wrote.
        return None
    if not isinstance(rows, list) or len(rows) > TRACKED_MAX:
        return None
    if not all(_is_tracked(r) for r in rows):
        return None
    return tuple(Tracked(*r) for r in rows)


def _malformed(item: Any) -> HistoryError:
    """The failed read of a stored row of another shape than the job writes, naming its key
    when the key is one the job writes."""
    key = _text(item, "device_id")
    if key is not None and _ROW_KEY.fullmatch(key):
        return HistoryError(f"{MALFORMED_ROW}:{key}")
    return HistoryError(MALFORMED_ROW)


def _own(item: Any, prefix: str) -> str:
    """The Jamf id of the iPad a stored row of another shape is the own row of: the row's key
    is prefix and a Jamf id.

    Raises:
        HistoryError: The key is no such key, so the row can't be set aside for one iPad
            (MALFORMED_ROW, and the key when it is one the job writes).
    """
    key = _text(item, "device_id")
    if key is not None and key.startswith(prefix) and _OWN_ID.fullmatch(key[len(prefix) :]):
        return key[len(prefix) :]
    raise _malformed(item)


def _code(e: Any) -> str:
    code = (getattr(e, "response", None) or {}).get("Error", {}).get("Code")
    if isinstance(code, str) and code.isascii() and code.isalnum() and len(code) <= 64:
        return code
    return type(e).__name__
