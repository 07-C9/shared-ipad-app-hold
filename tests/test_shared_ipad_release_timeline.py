# ABOUTME: End-to-end timeline tests for the Shared iPad release job, written from its contract:
# ABOUTME: a simulated Jamf with slow EA writes, an in-memory history, and a run every 300 seconds.
from __future__ import annotations

import heapq
import itertools
import json
import random
import re
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, NamedTuple
from urllib.parse import parse_qs, urlsplit

import pytest

from jamf_automations.jamf import TIMEOUT_SECONDS, HttpError
from jamf_automations.shared_ipad_release import history as history_module
from jamf_automations.shared_ipad_release import release as release_module
from jamf_automations.shared_ipad_release.history import (
    HistoryError,
    Mark,
    Notified,
    SendRecord,
    SendRows,
    next_record,
)
from jamf_automations.shared_ipad_release.notify import LIST_KIND, notify
from jamf_automations.shared_ipad_release.release import (
    RELEASED,
    WRITE_TIMEOUT_SECONDS,
    Config,
    run_release,
)

# The contract's values, written here from the contract and not read from the job, so a job that
# changes one fails test_the_contract_names_exist_with_their_values.
ACCEPT_MARGIN = timedelta(minutes=5)
FIRST_RUN_LOOKBACK = timedelta(minutes=15)
WAIT_GAP = timedelta(minutes=15)
TRACK_FOR = timedelta(minutes=30)
SETTLE_AFTER_SETUP = timedelta(minutes=5)
# The settings infra/aws/example.tfvars suggests: release at 10 minutes, overdue at 40, 10 per run.
RELEASE_AFTER = timedelta(minutes=10)
OVERDUE_AFTER = timedelta(minutes=40)
MAX_RELEASES = 10

EA = "Shared iPad App Release"
EA_ID = "7"
HOLD_GROUP = "900"
RUN_EVERY = 300
# No run in these tests lasts this long: ten unanswered writes wait 5 s each.
RUN_WINDOW = 60
# Measured on 12 reads of an iPad's management history: 0.27 to 0.43 s, one 1.76 s.
READ_TAKES = 0.43
SLOW_READ_TAKES = 1.76
# Simulated second 0. Every time in this file is seconds from here.
BASE = datetime(2026, 12, 8, 23, 0, 0, tzinfo=UTC)
# Jamf reports enrollment times with a fraction of a second; the job stores whole seconds.
FRACTION = timedelta(milliseconds=250)
SIX_DAYS = 6 * 86400
# A typical setup: Setup Assistant ends about a minute and a half after enrollment, and Jamf
# shows awaitingConfiguration false about three minutes after that.
SETUP_TAKES = 88
JAMF_LAG = 183
# A typical attestation: the attempt is dated about 25 s after enrollment, Jamf shows the attempt
# and awaitingConfiguration true together, and the attempt's result about 10 s later.
ATTEMPT_LAG = 25
RESULT_LAG = 36
# A setup start left 0 or 1 command in the iPad's management history (from 28 to 63), the one
# left dated the day before; after the enrollment it held 2 within 30 s and about 30 within 2
# minutes. The command named DeviceConfigured completed within a second of the iPad's own
# record of it, 2 s before Setup Assistant ended (three setups, iPadOS 18 and 27).
REFILL_STARTS = 15
REFILLED = 30
# Observed setups had 20 or more commands completed between the enrollment time and the
# DeviceConfigured.
SETUP_SHOWS = 20
CONFIGURED = "DeviceConfigured"
A_DAY = 86400
# What a 7th generation iPad's attestation rests at; Jamf gives it no attempt date.
UNSUPPORTED = "MDA_UNSUPPORTED_DUE_TO_HARDWARE"
ISO = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", re.ASCII)
DIGITS = re.compile(r"[0-9]+", re.ASCII)
# A seen row's history mark, as the contract shapes it: a count of commands.
COUNT = re.compile(r"[0-9]{1,6}", re.ASCII)
HISTORY_PATH = re.compile(
    r"/JSSResource/mobiledevicehistory/id/([0-9]+)/subset/ManagementCommands", re.ASCII
)


class _SeenRecord(NamedTuple):
    enrolled: str
    released_for: str
    waiting_since: str
    waiting_seen: str


class _Tracked(NamedTuple):
    device_id: str
    enrolled: str
    sent_at: str


class _RunState(NamedTuple):
    seen: dict[str, Any]
    last_run: str | None
    tracked: tuple[Any, ...]


# The job's own tuples once it has them. Until then the stand-ins above (the contract's exact
# field names) keep the simulator's self-tests runnable against a job that never calls them.
SeenRecord = getattr(history_module, "SeenRecord", _SeenRecord)
Tracked = getattr(history_module, "Tracked", _Tracked)
RunState = getattr(history_module, "RunState", _RunState)


def moment(seconds: float) -> datetime:
    """The UTC time that is this many simulated seconds after BASE."""
    return BASE + timedelta(seconds=seconds)


def iso(value: float | datetime) -> str:
    """A time as the contract stores it: UTC, whole seconds."""
    when = value if isinstance(value, datetime) else moment(value)
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(value: str) -> datetime:
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)


def jamf_date(when: datetime) -> str:
    """A time as Jamf reports lastEnrolledDate: three fraction digits."""
    return when.strftime("%Y-%m-%dT%H:%M:%S.") + f"{when.microsecond // 1000:03d}Z"


def epoch_ms(seconds: float) -> int:
    """A simulated time as Jamf dates a management command: epoch milliseconds."""
    return round((moment(seconds) - datetime(1970, 1, 1, tzinfo=UTC)).total_seconds() * 1000)


# The simulated Jamf


@dataclass(eq=False)
class Patch:
    """One EA write the job sent."""

    device_id: str
    sent: float
    value: str
    enrolled: datetime  # the iPad's lastEnrolledDate as Jamf held it when the write was sent
    latency: float
    lands: float
    answered: bool  # False: the job got no reply inside its wait
    landed: bool = False
    run: float | None = None  # start of the run that sent it; None for a write by hand
    # What Jamf showed of the iPad's setup when the write was sent.
    awaiting: bool | None = False
    attestation: str = "SUCCESS"
    # The last read of the iPad's management history before the send, as (when, commands
    # completed since its enrollment); None when it was never read.
    checked: tuple[float, int] | None = None
    # When Setup Assistant ended on the iPad, if it had since its last setup start.
    setup_ended: float | None = None


@dataclass(eq=False)
class Ipad:
    device_id: str
    enrolled: datetime
    value: str  # "" is blank
    written_by: Patch | None = None  # the write whose value is in effect, if one is
    # Sign-ins, enrollments and ends of setup applied, in order.
    events: list[tuple[float, str]] = field(default_factory=list)
    # False for a model Jamf reports no setup for (a 7th generation iPad on iPadOS 18):
    # awaitingConfiguration null, no attestation result, no attempt date.
    reports_setup: bool = True
    awaiting: bool | None = False  # general.awaitingConfiguration
    attestation: str = "SUCCESS"  # security.attestationStatus
    attempted: datetime | None = None  # security.lastAttestationAttemptDate
    # Its management history: the enrollment whose commands fill it, one older command a
    # setup start left in it, and each end of Setup Assistant since the last setup start.
    refills_from: float | None = None
    survivor: float | None = None
    setup_ended: list[float] = field(default_factory=list)

    def configured(self) -> bool:
        """True when Jamf reports the iPad not awaiting configuration; never for a model it
        reports no setup for."""
        return self.awaiting is False


class JamfSim:
    """A Jamf that behaves as measured: an erased iPad's EA is cleared when it
    signs in during setup (its enrollment date unchanged, its attestation pending with no
    attempt date, its management history emptied but for one older command on some iPads)
    and again when enrollment finishes (the date then set, the history filling again, the
    attestation attempt dated ATTEMPT_LAG later and its result shown RESULT_LAG later, and the
    iPad awaiting configuration from the attempt until JAMF_LAG after Setup Assistant ends on
    it), and an EA write lands some time after it is sent. The end of Setup Assistant shows in
    the history at once, on every model: a completed DeviceConfigured dated the iPad's own
    time. For a model Jamf reports no setup for, the attestation goes from UNSUPPORTED to
    pending and back with no attempt date, and awaitingConfiguration is null throughout.

    It is the job's transport: call it as (method, path, body, timeout=, not_found_ok=).
    """

    def __init__(
        self, *, latency: float | Callable[[str, float], float] = 0, read_takes: float = 0
    ) -> None:
        """Args:
        latency: Seconds from a write's send to its landing, or a function of (device id, send
            time) giving them.
        read_takes: Seconds Jamf takes to answer a read of one management history.
        """
        self.now = 0.0
        self.latency = latency
        self.read_takes = read_takes
        self.ipads: dict[str, Ipad] = {}
        self.patches: list[Patch] = []
        # Each read of an iPad's management history: (when, device id, commands completed
        # since the enrollment date Jamf then held).
        self.history_reads: list[tuple[float, str, int]] = []
        # device id -> from when Jamf answers a read of its management history with a 500
        self.unreadable: dict[str, float] = {}
        # (when, order pushed, kind, device id, the write that lands, the enrollment a setup
        # end belongs to)
        self._queue: list[tuple[float, int, str, str, Patch | None, float | None]] = []
        self._pushed = 0

    def add(
        self,
        device_id: str,
        *,
        value: str = RELEASED,
        enrolled: float = -SIX_DAYS,
        reports_setup: bool = True,
    ) -> None:
        """Add a Shared iPad, by default released six days ago, its setup long finished.

        Args:
            reports_setup: False for a model Jamf reports no setup for.
        """
        when = moment(enrolled) + FRACTION
        if reports_setup:
            attempted = when + timedelta(seconds=ATTEMPT_LAG)
            ipad = Ipad(device_id, when, value, attempted=attempted)
        else:
            ipad = Ipad(
                device_id, when, value, reports_setup=False, awaiting=None, attestation=UNSUPPORTED
            )
        ipad.refills_from, ipad.setup_ended = enrolled, [enrolled + SETUP_TAKES]
        self.ipads[device_id] = ipad

    def completed(self, device_id: str) -> list[tuple[str, float]]:
        """The completed commands the iPad's management history lists now: (name, when)."""
        ipad = self.ipads[device_id]
        done = [] if ipad.survivor is None else [("Profile List", ipad.survivor)]
        if ipad.refills_from is not None:
            start = ipad.refills_from + REFILL_STARTS
            quick = 0 if self.now < start else min(REFILLED, 1 + int((self.now - start) // 4))
            done += [("Settings", start + 4 * n) for n in range(quick)]
            if ipad.setup_ended:
                # However soon Setup Assistant ends, the setup's own commands completed
                # before it did.
                ended = ipad.setup_ended[0]
                short = SETUP_SHOWS - sum(at < ended for _name, at in done[-quick:] if quick)
                done += [("Settings", max(ended - 1, ipad.refills_from + 1))] * max(0, short)
            slow = int((self.now - ipad.refills_from) // 900)
            done += [("Device Information", ipad.refills_from + 900 * (n + 1)) for n in range(slow)]
        return done + [(CONFIGURED, at) for at in ipad.setup_ended]

    def commands(self, device_id: str) -> int:
        """How many of them completed at or after the enrollment date Jamf holds now."""
        enrolled = self.ipads[device_id].enrolled
        return sum(moment(at) >= enrolled for _name, at in self.completed(device_id))

    def authenticate(self, device_id: str, at: float) -> None:
        """Schedule: the erased iPad signs in during setup."""
        self._push(at, "authenticate", device_id, None)

    def complete(self, device_id: str, at: float, *, setup: float | None = SETUP_TAKES) -> None:
        """Schedule: the iPad's enrollment finishes.

        Args:
            setup: Seconds from then to the end of Setup Assistant on the iPad (finish_setup),
                or None for an iPad left in Setup Assistant.
        """
        self._push(at, "complete", device_id, None)
        if setup is not None:
            self.finish_setup(device_id, at + setup, enrolled=at)

    def finish_setup(self, device_id: str, at: float, *, enrolled: float | None = None) -> None:
        """Schedule: Setup Assistant ends on the iPad. Its DeviceConfigured completes then, and
        Jamf shows it not awaiting configuration JAMF_LAG later, unless the iPad signed in or
        enrolled again in between.

        Args:
            enrolled: The enrollment whose setup it is: an iPad erased and enrolled again
                before then never ends that setup. None for the last enrollment before it.
        """
        self._push(at, "end_setup", device_id, None, enrolled)
        self._push(at + JAMF_LAG, "finish_setup", device_id, None, enrolled)

    def _push(
        self,
        at: float,
        kind: str,
        device_id: str,
        patch: Patch | None,
        setup_of: float | None = None,
    ) -> None:
        assert at >= self.now, f"{kind} at {at} is in the past ({self.now})"
        assert device_id in self.ipads, device_id
        heapq.heappush(self._queue, (at, self._pushed, kind, device_id, patch, setup_of))
        self._pushed += 1

    def advance(self, to: float) -> None:
        """Move time forward, applying every event and landing due by then, in time order."""
        while self._queue and self._queue[0][0] <= to:
            at, _n, kind, device_id, patch, setup_of = heapq.heappop(self._queue)
            ipad = self.ipads[device_id]
            last = ipad.events[-1] if ipad.events else (None, None)
            # A setup ends only while its enrollment is the iPad's last event.
            ends = last[1] == "complete" and setup_of in (None, last[0])
            if patch is not None:
                # A landing write overwrites whatever value is there.
                ipad.value, ipad.written_by, patch.landed = patch.value, patch, True
                continue
            if kind == "end_setup":
                # Only the setup of the last enrollment can end. Not an event of the iPad's
                # record: Jamf shows nothing of it but the command in its history.
                if ends:
                    ipad.setup_ended.append(at)
                continue
            if kind == "finish_setup":
                # Applied when Jamf shows it. Only the setup of the last enrollment can end:
                # not one the iPad has signed in again since, or enrolled again after.
                ended = at - JAMF_LAG
                if ipad.awaiting and ends and last[0] <= ended:
                    ipad.awaiting = False
                    ipad.events.append((at, kind))
                continue
            if kind in ("attempt", "result"):
                # The attestation of one enrollment, if the iPad has not signed in or enrolled
                # again since.
                lag = ATTEMPT_LAG if kind == "attempt" else RESULT_LAG
                if ipad.events[-1:] != [(at - lag, "complete")]:
                    continue
                if kind == "result":
                    ipad.attestation = "SUCCESS" if ipad.reports_setup else UNSUPPORTED
                elif ipad.reports_setup:
                    ipad.attempted, ipad.awaiting = moment(at), True
                continue
            # A setup start, which an enrollment with no sign-in seen before it is as well.
            ipad.value, ipad.written_by = "", None
            ipad.attestation, ipad.attempted = "PENDING", None
            # Its history is emptied; on some iPads one command from the day before stays.
            ipad.refills_from, ipad.setup_ended = None, []
            ipad.survivor = at - A_DAY if int(device_id) % 2 else None
            if kind == "complete":
                ipad.enrolled = moment(at) + FRACTION
                ipad.refills_from = at
                self._push(at + ATTEMPT_LAG, "attempt", device_id, None)
                self._push(at + RESULT_LAG, "result", device_id, None)
            ipad.events.append((at, kind))
        self.now = max(self.now, to)

    def held(self) -> list[str]:
        """The hold group's members: every iPad whose value is not Released, by numeric id."""
        return sorted((d for d, i in self.ipads.items() if i.value != RELEASED), key=int)

    def last_event(self, device_id: str, kind: str, by: float) -> float | None:
        """When the newest event of this kind was applied to the iPad at or before a time."""
        times = [at for at, k in self.ipads[device_id].events if k == kind and at <= by]
        return times[-1] if times else None

    def _record(self, ipad: Ipad, sections: set[str]) -> dict[str, Any]:
        rec: dict[str, Any] = {"mobileDeviceId": ipad.device_id, "deviceType": "iOS"}
        if "GENERAL" in sections:
            rec["general"] = {
                "sharedIpad": True,
                "lastEnrolledDate": jamf_date(ipad.enrolled),
                "awaitingConfiguration": ipad.awaiting,
                "extensionAttributes": [],
                "assetTag": "99" + ipad.device_id,
                "displayName": "Sim cart iPad " + ipad.device_id,
            }
        if "EXTENSION_ATTRIBUTES" in sections:
            value = [ipad.value] if ipad.value else []
            rec["extensionAttributes"] = [
                {"id": EA_ID, "name": EA, "type": "STRING", "value": value}
            ]
        if "HARDWARE" in sections:
            rec["hardware"] = {"serialNumber": "SIMPAD" + ipad.device_id[-3:]}
        if "SECURITY" in sections:
            attempted = None if ipad.attempted is None else jamf_date(ipad.attempted)
            rec["security"] = {
                "attestationStatus": ipad.attestation,
                "lastAttestationAttemptDate": attempted,
            }
        return rec

    def __call__(
        self,
        method: str,
        path: str,
        body: Any = None,
        *,
        timeout: float | None = None,
        not_found_ok: bool = True,
    ) -> Any:
        url = urlsplit(path)
        query = parse_qs(url.query)
        if method == "GET" and url.path == "/api/v1/mobile-device-extension-attributes":
            name = query["filter"][0].split("==", 1)[1].strip('"')
            hits = [{"id": EA_ID, "name": EA, "dataType": "STRING"}] if name == EA else []
            return {"totalCount": len(hits), "results": hits}
        if method == "GET" and url.path == "/api/v2/mobile-devices/detail":
            flt = query["filter"][0]
            if flt.startswith("groupId"):
                assert flt == f'groupId=="{HOLD_GROUP}"', flt
                ids = self.held()
            elif flt.startswith("mobileDeviceId"):
                # One id (mobileDeviceId=="7001") or a list (mobileDeviceId=in=(7001,7002)).
                asked = set(DIGITS.findall(flt))
                ids = sorted((d for d in self.ipads if d in asked), key=int)
            else:
                raise AssertionError(f"unexpected filter {flt}")
            page = int(query.get("page", ["0"])[0])
            size = int(query.get("page-size", ["100"])[0])
            sections = set(query.get("section", []))
            results = [self._record(self.ipads[d], sections) for d in ids]
            return {"totalCount": len(ids), "results": results[page * size : (page + 1) * size]}
        found = HISTORY_PATH.fullmatch(url.path)
        if method == "GET" and found:
            device_id = found.group(1)
            if device_id not in self.ipads:
                return None
            if self.now >= self.unreadable.get(device_id, float("inf")):
                raise HttpError(f"GET {url.path} failed: 500", status=500)
            self.history_reads.append((self.now, device_id, self.commands(device_id)))
            done = [
                {"name": name, "date_time_completed_epoch": epoch_ms(at)}
                for name, at in self.completed(device_id)
            ]
            lists = {"completed": done, "pending": [], "failed": []}
            self.advance(self.now + self.read_takes)
            return {"mobile_device_history": {"management_commands": lists}}
        found = re.fullmatch(r"/api/v2/mobile-devices/([0-9]+)", url.path)
        if method == "PATCH" and found:
            return self._patch(found.group(1), body, timeout, not_found_ok)
        raise AssertionError(f"unexpected call {method} {path}")

    def _patch(self, device_id: str, body: Any, timeout: float | None, not_found_ok: bool) -> Any:
        if device_id not in self.ipads:
            if not_found_ok:
                return None
            raise HttpError(f"PATCH /api/v2/mobile-devices/{device_id} failed: 404", status=404)
        (entry,) = body["updatedExtensionAttributes"]
        assert entry["name"] == EA and entry["type"] == "STRING", entry
        (value,) = entry["value"]
        latency = self.latency(device_id, self.now) if callable(self.latency) else self.latency
        wait = TIMEOUT_SECONDS if timeout is None else timeout
        patch = Patch(
            device_id,
            self.now,
            value,
            self.ipads[device_id].enrolled,
            latency,
            self.now + latency,
            answered=latency <= wait,
            awaiting=self.ipads[device_id].awaiting,
            attestation=self.ipads[device_id].attestation,
            checked=next(
                ((at, n) for at, d, n in reversed(self.history_reads) if d == device_id), None
            ),
            setup_ended=max(self.ipads[device_id].setup_ended, default=None),
        )
        self.patches.append(patch)
        self._push(patch.lands, "land", device_id, patch)
        if patch.answered:
            # Jamf answers a write when it has applied it.
            self.advance(patch.lands)
            return {"id": device_id}
        self.advance(patch.sent + wait)
        raise HttpError(
            f"PATCH /api/v2/mobile-devices/{device_id} failed: TimeoutError",
            status=None,
            no_reply=True,
        )


# The in-memory history


def _time_or_empty(value: Any, what: str, *, empty_ok: bool = True) -> str:
    ok = isinstance(value, str) and ((empty_ok and value == "") or ISO.fullmatch(value))
    assert ok, f"contract shape: {what} is {value!r}, not a UTC ISO time"
    return value


def _seen_field(record: Any, name: str) -> str:
    """One field of a seen record, checked: a time or "", or the mark in its own shape."""
    value = getattr(record, name)
    if name != "history_mark":
        return _time_or_empty(value, "seen." + name)
    ok = isinstance(value, str) and (value == "" or COUNT.fullmatch(value))
    assert ok, f"contract shape: seen.{name} is {value!r}"
    return value


class MemoryHistory:
    """The History protocol in memory: the send rows and needs-a-person marks the job has today,
    plus the contract's state (seen rows, run#last, tracked sends), with switches that fail the
    state load, the send-row load, or the next state writes for one run, and a set of iPads
    whose seen row is stored in another shape than the job writes (other_shape).
    """

    def __init__(self) -> None:
        self.rows: dict[str, SendRecord] = {}
        self.marks: dict[str, Mark] = {}
        self.singles: dict[str, tuple[str, ...]] = {}
        self.lists: dict[str, str] = {}
        self.seen: dict[str, Any] = {}
        self.tracked: tuple[Any, ...] = ()
        self.last_run: str | None = None
        # The iPads whose seen row reads as one of another shape, until taken out of the set.
        self.other_shape: set[str] = set()
        self.fail_load_state = False
        self.fail_load = False
        self.fail_state_writes = 0  # how many of the next state writes raise
        self.state_writes_failed = 0
        self.state_writes_after_a_failure = 0

    def faults(self, *, load_state: bool = False, load: bool = False, writes: int = 0) -> None:
        """Set the switches for the next run and zero the counts of the last one."""
        self.fail_load_state, self.fail_load, self.fail_state_writes = load_state, load, writes
        self.state_writes_failed = self.state_writes_after_a_failure = 0

    def load(self, device_ids: list[str]) -> SendRows:
        if self.fail_load:
            raise HistoryError("ProvisionedThroughputExceededException")
        return SendRows({d: self.rows[d] for d in device_ids if d in self.rows})

    def record(
        self, device_id: str, enrolled: str, outcome: str, at: str, previous: SendRecord | None
    ) -> SendRecord:
        assert device_id not in self.other_shape, f"contract: a send to {device_id} was stored"
        self.rows[device_id] = next_record(previous, enrolled, outcome, at)
        return self.rows[device_id]

    def load_notified(self, device_ids: list[str]) -> Notified:
        marks = {d: dict(self.marks[d]) for d in device_ids if d in self.marks}
        return Notified(marks, dict(self.singles), dict(self.lists))

    def mark_notified(
        self, device_id: str, mark: dict[str, tuple[str, Iterable[str]]], at: str
    ) -> None:
        self.marks[device_id] = {f: (key, frozenset(said)) for f, (key, said) in mark.items()}

    def save_singles(self, sent: dict[str, Iterable[str]], lists: dict[str, str]) -> None:
        self.singles = {status: tuple(times) for status, times in sent.items()}
        self.lists = dict(lists)

    def load_state(self, device_ids: list[str]) -> Any:
        if self.fail_load_state:
            raise HistoryError("ProvisionedThroughputExceededException")
        unread = self.other_shape & set(device_ids)
        seen = {d: self.seen[d] for d in device_ids if d in self.seen and d not in unread}
        return RunState(seen, self.last_run, self.tracked, frozenset(unread))

    def _state_write(self) -> None:
        if self.state_writes_failed:
            self.state_writes_after_a_failure += 1
        if self.fail_state_writes > 0:
            self.fail_state_writes -= 1
            self.state_writes_failed += 1
            raise HistoryError("ProvisionedThroughputExceededException")

    def save_seen(self, device_id: str, record: Any) -> None:
        assert isinstance(device_id, str) and DIGITS.fullmatch(device_id), device_id
        kept = SeenRecord(*(_seen_field(record, name) for name in SeenRecord._fields))
        assert device_id not in self.other_shape, (
            f"contract: the seen row of {device_id} was written over"
        )
        self._state_write()
        self.seen[device_id] = kept

    def save_tracked(self, items: Iterable[Any]) -> None:
        kept = []
        for item in items:
            assert isinstance(item.device_id, str) and DIGITS.fullmatch(item.device_id), item
            kept.append(
                Tracked(
                    item.device_id,
                    _time_or_empty(item.enrolled, "tracked.enrolled", empty_ok=False),
                    _time_or_empty(item.sent_at, "tracked.sent_at", empty_ok=False),
                )
            )
        self._state_write()
        self.tracked = tuple(kept)

    def save_last_run(self, at: str) -> None:
        _time_or_empty(at, "run#last at", empty_ok=False)
        self._state_write()
        self.last_run = at


# The scheduler


@dataclass(eq=False)
class Run:
    """One run of the job and what the simulator knew around it."""

    at: float
    faults: frozenset[str]
    held: dict[str, datetime]  # each held iPad's Jamf date when the run started
    configured: dict[str, bool]  # whether Jamf then reported it not awaiting configuration
    seen_before: dict[str, Any]
    last_run_before: str | None
    summary: Any
    lines: list[dict[str, Any]]
    emails: list[dict[str, Any]]
    patches: list[Patch]
    reads: list[tuple[float, str, int]]  # its reads of management histories
    last_run_after: str | None = None


class Timeline:
    """Advances simulated time, applies events and landings, and runs the job against one
    MemoryHistory, then the needs-a-person step as the handler does.

    Contract rules 6 and 7 are checked after every run and kept in rule_breaks, for the tests
    that are about them.
    """

    def __init__(
        self, sim: JamfSim, *, max_releases: int = MAX_RELEASES, window: float = RUN_WINDOW
    ) -> None:
        self.sim = sim
        self.window = window
        self.history = MemoryHistory()
        self.config = Config(
            hold_group_id=HOLD_GROUP,
            ea_name=EA,
            ea_id=None,
            release_after=RELEASE_AFTER,
            overdue_after=OVERDUE_AFTER,
            writes=True,
            max_releases=max_releases,
        )
        self.runs: list[Run] = []
        self.rule_breaks: list[str] = []

    def run(self, at: float, faults: Iterable[str] = ()) -> Run:
        """One run starting at this time.

        Args:
            at: The run's start, in simulated seconds.
            faults: Any of "load_state" (the state load raises), "load" (the send-row load
                raises) and "state_write" (the run's first state write raises).
        """
        sim, history = self.sim, self.history
        faults = frozenset(faults)
        assert faults <= {"load_state", "load", "state_write"}, faults
        sim.advance(at)
        history.faults(
            load_state="load_state" in faults,
            load="load" in faults,
            writes=1 if "state_write" in faults else 0,
        )
        held = {d: sim.ipads[d].enrolled for d in sim.held()}
        configured = {d: sim.ipads[d].configured() for d in held}
        seen_before, last_run_before = dict(history.seen), history.last_run
        lines: list[dict[str, Any]] = []
        emails: list[dict[str, Any]] = []
        first_patch, first_read = len(sim.patches), len(sim.history_reads)
        summary = run_release(
            sim,
            self.config,
            moment(at),
            lines.append,
            clock=lambda: sim.now,
            started=sim.now,
            history=history,
        )
        notify(
            summary.needing,
            history,
            lambda message: emails.append(json.loads(message)),
            iso(at),
            lines.append,
            time_left=lambda: 600.0,
        )
        assert sim.now - at < self.window, f"the run at {at} took {sim.now - at} s"
        patches = sim.patches[first_patch:]
        for patch in patches:
            patch.run = at
        run = Run(
            at,
            faults,
            held,
            configured,
            seen_before,
            last_run_before,
            summary,
            lines,
            emails,
            patches,
            sim.history_reads[first_read:],
        )
        self.runs.append(run)
        self._check_rules(run)
        run.last_run_after = history.last_run
        history.faults()
        return run

    def _check_rules(self, run: Run) -> None:
        history, breaks = self.history, self.rule_breaks
        if run.faults & {"load_state", "load"} and run.patches:
            breaks.append(
                f"rule 6: the run at {run.at} sent {len(run.patches)} release(s) although its "
                f"{' and '.join(sorted(run.faults))} failed"
            )
        if not run.faults and history.last_run != iso(run.at):
            breaks.append(
                f"rule 7: run#last is {history.last_run!r} after the clean run at {iso(run.at)}"
            )
        if "state_write" in run.faults:
            if not history.state_writes_failed:
                breaks.append(f"rule 7: the run at {run.at} tried no state write at all")
            if history.state_writes_after_a_failure:
                breaks.append(
                    f"rule 6: the run at {run.at} made {history.state_writes_after_a_failure} "
                    "more state write(s) after one failed"
                )
            if history.last_run != run.last_run_before:
                breaks.append(
                    f"rule 6: the run at {run.at} moved run#last although a state write failed"
                )

    def run_every(
        self,
        first: float,
        last: float,
        *,
        faults: dict[float, Iterable[str]] | None = None,
    ) -> None:
        """A run every RUN_EVERY seconds from first through last."""
        at = first
        while at <= last:
            self.run(at, (faults or {}).get(at, ()))
            at += RUN_EVERY

    def sends(self, device_id: str | None = None) -> list[Patch]:
        """Every write the job sent, or those to one iPad, in send order."""
        return [
            p for p in self.sim.patches if p.run is not None and device_id in (None, p.device_id)
        ]

    def lines(self, event: str, device_id: str | None = None, **fields: Any) -> list[float]:
        """The start of each run that logged this event (for this iPad, with these fields),
        once per matching line."""
        return [
            run.at
            for run in self.runs
            for line in run.lines
            if line.get("event") == event
            and device_id in (None, line.get("device_id"))
            and all(line.get(k) == v for k, v in fields.items())
        ]

    def emails(self, status: str | None = None, device_id: str | None = None) -> list[Any]:
        """(run start, message) for each needs-a-person message handed to the topic."""
        return [
            (run.at, m)
            for run in self.runs
            for m in run.emails
            if status in (None, m.get("status")) and device_id in (None, m.get("device_id"))
        ]

    def run_at(self, at: float) -> Run:
        (run,) = (r for r in self.runs if r.at == at)
        return run


def world(
    *,
    latency: float | Callable[[str, float], float] = 0,
    max_releases: int = MAX_RELEASES,
    read_takes: float = 0,
) -> tuple[JamfSim, Timeline]:
    sim = JamfSim(latency=latency, read_takes=read_takes)
    # With reads that take time a run may use the job's whole Jamf deadline.
    window = release_module.JAMF_DEADLINE_SECONDS if read_takes else RUN_WINDOW
    return sim, Timeline(sim, max_releases=max_releases, window=window)


PAD = "7001"


def write(sim: JamfSim, device_id: str, value: str = RELEASED) -> Any:
    body = {"updatedExtensionAttributes": [{"name": EA, "type": "STRING", "value": [value]}]}
    return sim(
        "PATCH",
        f"/api/v2/mobile-devices/{device_id}",
        body,
        timeout=WRITE_TIMEOUT_SECONDS,
        not_found_ok=False,
    )


def detail(sim: JamfSim, flt: str, *sections: str) -> list[dict[str, Any]]:
    query = "&".join([*(f"section={s}" for s in sections), f"filter={flt}", "page=0"])
    return sim("GET", f"/api/v2/mobile-devices/detail?{query}")["results"]


# The simulator proves itself (these pass whatever the release code does)


def test_sim_writes_land_in_landing_time_order_and_the_last_to_land_wins():
    latencies = iter([200, 20])
    sim = JamfSim(latency=lambda _device_id, _sent: next(latencies))
    sim.add(PAD, value="")
    with pytest.raises(HttpError):
        write(sim, PAD, "sent first")
    assert sim.now == WRITE_TIMEOUT_SECONDS
    with pytest.raises(HttpError):
        write(sim, PAD, "sent second")
    assert [(p.sent, p.lands) for p in sim.patches] == [(0, 200), (5, 25)]
    sim.advance(24)
    assert sim.ipads[PAD].value == ""
    sim.advance(25)
    assert sim.ipads[PAD].value == "sent second"
    sim.advance(199)
    assert sim.ipads[PAD].value == "sent second"
    sim.advance(200)
    # The write sent first landed last and replaced the value that was there.
    assert sim.ipads[PAD].value == "sent first"
    assert sim.ipads[PAD].written_by is sim.patches[0]
    assert [p.landed for p in sim.patches] == [True, True]


def test_sim_authenticate_clears_the_value_and_keeps_the_date():
    sim = JamfSim()
    sim.add(PAD)
    before = sim.ipads[PAD].enrolled
    assert before == moment(-SIX_DAYS) + FRACTION and sim.held() == []
    sim.authenticate(PAD, 40)
    sim.advance(39)
    assert (sim.ipads[PAD].value, sim.held()) == (RELEASED, [])
    sim.advance(40)
    assert (sim.ipads[PAD].value, sim.ipads[PAD].enrolled) == ("", before)
    assert sim.held() == [PAD]
    assert sim.last_event(PAD, "authenticate", 40) == 40
    assert sim.last_event(PAD, "authenticate", 39) is None


def test_sim_complete_clears_the_value_again_and_sets_the_date():
    sim = JamfSim(latency=3)
    sim.add(PAD)
    sim.authenticate(PAD, 10)
    sim.complete(PAD, 295)
    sim.advance(20)
    write(sim, PAD)
    assert (sim.now, sim.ipads[PAD].value, sim.held()) == (23, RELEASED, [])
    sim.advance(295)
    assert sim.ipads[PAD].value == "" and sim.ipads[PAD].written_by is None
    assert sim.ipads[PAD].enrolled == moment(295) + FRACTION
    assert sim.held() == [PAD]
    (rec,) = detail(sim, f'groupId=="{HOLD_GROUP}"', "GENERAL", "EXTENSION_ATTRIBUTES")
    assert rec["general"]["lastEnrolledDate"] == "2026-12-08T23:04:55.250Z"
    assert rec["extensionAttributes"][0]["value"] == []


def setup_shown(sim: JamfSim, device_id: str) -> tuple[Any, Any, Any]:
    """What Jamf shows of the iPad's setup: awaiting configuration, attestation, its attempt."""
    (rec,) = detail(sim, f'mobileDeviceId=="{device_id}"', "GENERAL", "SECURITY")
    security = rec["security"]
    return (
        rec["general"]["awaitingConfiguration"],
        security["attestationStatus"],
        security["lastAttestationAttemptDate"],
    )


def history_shown(sim: JamfSim, device_id: str) -> list[tuple[str, int]]:
    """The completed commands Jamf lists in the iPad's management history: (name, epoch ms)."""
    got = sim("GET", f"/JSSResource/mobiledevicehistory/id/{device_id}/subset/ManagementCommands")
    lists = got["mobile_device_history"]["management_commands"]
    assert (lists["pending"], lists["failed"]) == ([], [])
    assert all(sorted(c) == ["date_time_completed_epoch", "name"] for c in lists["completed"])
    return [(c["name"], c["date_time_completed_epoch"]) for c in lists["completed"]]


def commands_shown(sim: JamfSim, device_id: str) -> int:
    """How many completed commands Jamf lists in the iPad's management history."""
    return len(history_shown(sim, device_id))


def test_sim_shows_a_setup_pending_then_awaiting_configuration_then_finished_after_the_lag():
    sim = JamfSim()
    sim.add(PAD)
    assert setup_shown(sim, PAD) == (False, "SUCCESS", "2026-12-02T23:00:25.250Z")
    assert "security" not in detail(sim, f'mobileDeviceId=="{PAD}"', "GENERAL")[0]
    sim.authenticate(PAD, 40)
    sim.complete(PAD, 60, setup=None)
    sim.advance(40)
    assert setup_shown(sim, PAD) == (False, "PENDING", None)
    # Enrolled: nothing more shows until the attestation attempt, and its result after that.
    sim.advance(60 + ATTEMPT_LAG - 1)
    assert setup_shown(sim, PAD) == (False, "PENDING", None)
    assert sim.ipads[PAD].enrolled == moment(60) + FRACTION
    sim.advance(60 + ATTEMPT_LAG)
    assert setup_shown(sim, PAD) == (True, "PENDING", "2026-12-08T23:01:25.000Z")
    sim.advance(60 + RESULT_LAG - 1)
    assert setup_shown(sim, PAD) == (True, "PENDING", "2026-12-08T23:01:25.000Z")
    sim.advance(60 + RESULT_LAG)
    assert setup_shown(sim, PAD) == (True, "SUCCESS", "2026-12-08T23:01:25.000Z")
    assert sim.ipads[PAD].configured() is False
    # Setup Assistant ends at 500; Jamf shows it JAMF_LAG later.
    sim.finish_setup(PAD, 500)
    sim.advance(500 + JAMF_LAG - 1)
    assert setup_shown(sim, PAD)[0] is True and sim.ipads[PAD].configured() is False
    sim.advance(500 + JAMF_LAG)
    assert setup_shown(sim, PAD) == (False, "SUCCESS", "2026-12-08T23:01:25.000Z")
    assert sim.ipads[PAD].configured() is True
    assert sim.last_event(PAD, "finish_setup", 500 + JAMF_LAG) == 500 + JAMF_LAG


def test_sim_a_setup_that_started_again_is_not_shown_finished_by_the_one_before():
    sim = JamfSim()
    sim.add(PAD)
    # By default a setup ends SETUP_TAKES after the enrollment. This iPad is erased and
    # enrolled again before Jamf shows that, and left in Setup Assistant.
    sim.complete(PAD, 100)
    sim.complete(PAD, 100 + SETUP_TAKES + 10, setup=None)
    sim.advance(5000)
    assert setup_shown(sim, PAD)[0] is True
    assert [kind for _at, kind in sim.ipads[PAD].events] == ["complete", "complete"]
    assert sim.ipads[PAD].setup_ended == []
    # Nor by an end of setup that comes after the iPad has signed in again.
    sim.authenticate(PAD, 5100)
    sim.finish_setup(PAD, 5200)
    sim.advance(6000)
    assert setup_shown(sim, PAD) == (True, "PENDING", None)
    assert sim.last_event(PAD, "finish_setup", 6000) is None
    assert sim.ipads[PAD].setup_ended == []
    sim.complete(PAD, 6100, setup=None)
    sim.advance(6100 + RESULT_LAG)
    # A write records what Jamf showed of the setup when it was sent.
    write(sim, PAD)
    assert (sim.patches[0].awaiting, sim.patches[0].attestation) == (True, "SUCCESS")


def test_sim_an_attestation_is_not_shown_for_an_enrollment_the_ipad_has_signed_in_again_since():
    sim = JamfSim()
    sim.add(PAD)
    sim.complete(PAD, 100, setup=None)
    sim.authenticate(PAD, 100 + ATTEMPT_LAG - 5)
    sim.advance(1000)
    assert setup_shown(sim, PAD) == (False, "PENDING", None)
    # Nor a result for an enrollment whose attempt it did show.
    sim.complete(PAD, 2000, setup=None)
    sim.authenticate(PAD, 2000 + RESULT_LAG - 5)
    sim.advance(3000)
    assert setup_shown(sim, PAD) == (True, "PENDING", None)


def test_sim_an_ipad_jamf_reports_no_setup_for_shows_no_attempt_and_no_awaiting():
    sim = JamfSim()
    sim.add(PAD, reports_setup=False)
    assert setup_shown(sim, PAD) == (None, UNSUPPORTED, None)
    sim.authenticate(PAD, 40)
    sim.complete(PAD, 60)
    sim.advance(40)
    assert setup_shown(sim, PAD) == (None, "PENDING", None)
    sim.advance(60 + RESULT_LAG - 1)
    assert setup_shown(sim, PAD) == (None, "PENDING", None)
    sim.advance(60 + RESULT_LAG)
    assert setup_shown(sim, PAD) == (None, UNSUPPORTED, None)
    # The end of its setup shows nowhere.
    sim.advance(5000)
    assert setup_shown(sim, PAD) == (None, UNSUPPORTED, None)
    assert sim.ipads[PAD].configured() is False
    assert [kind for _at, kind in sim.ipads[PAD].events] == ["authenticate", "complete"]


def test_sim_a_setup_start_empties_the_management_history_and_an_enrollment_fills_it_again():
    sim = JamfSim()
    odd, even = "7001", "7002"
    sim.add(odd)
    sim.add(even, reports_setup=False)
    # Six days of commands: 30 in the minutes after the enrollment and one more of the
    # setup's own before its end (SETUP_SHOWS), one each quarter hour since, and the
    # DeviceConfigured that ended its setup.
    assert (commands_shown(sim, odd), commands_shown(sim, even)) == (608, 608)
    assert history_shown(sim, odd)[-1] == (CONFIGURED, epoch_ms(-SIX_DAYS + SETUP_TAKES))
    sim.authenticate(odd, 40)
    sim.complete(even, 40, setup=300)
    sim.advance(39)
    assert (commands_shown(sim, odd), commands_shown(sim, even)) == (608, 608)
    sim.advance(40)
    # One command left on one iPad, dated the day before, and none on the other, as measured.
    assert (history_shown(sim, odd), history_shown(sim, even)) == (
        [("Profile List", epoch_ms(40 - A_DAY))],
        [],
    )
    sim.advance(40 + REFILL_STARTS - 1)
    assert (commands_shown(sim, odd), commands_shown(sim, even)) == (1, 0)
    sim.advance(40 + REFILL_STARTS)
    assert history_shown(sim, even) == [("Settings", epoch_ms(55))]
    sim.advance(40 + 30)
    assert commands_shown(sim, even) == 4
    sim.advance(40 + 120)
    assert commands_shown(sim, even) == 27
    # Setup Assistant ends on it at 340: its DeviceConfigured is listed from that second.
    sim.advance(339)
    assert CONFIGURED not in [name for name, _at in history_shown(sim, even)]
    sim.advance(340)
    assert history_shown(sim, even)[-1] == (CONFIGURED, epoch_ms(340))
    sim.advance(40 + 600)
    assert commands_shown(sim, even) == REFILLED + 1
    sim.advance(40 + 1800)
    # The iPad that only signed in has what the setup start left; the other grows slowly.
    assert (commands_shown(sim, odd), commands_shown(sim, even)) == (1, 33)
    sim.authenticate(even, 2000)
    sim.advance(2000)
    assert commands_shown(sim, even) == 0
    assert sim("GET", "/JSSResource/mobiledevicehistory/id/7999/subset/ManagementCommands") is None
    # A read is recorded with the commands completed since the enrollment date Jamf then held:
    # the one left on the first iPad is newer than its date of six days ago.
    assert sim.history_reads[:2] == [(0, odd, 608), (0, even, 608)]
    assert sim.history_reads[-3:] == [(1840, odd, 1), (1840, even, 33), (2000, even, 0)]


def test_sim_the_command_a_setup_start_leaves_is_older_than_the_enrollment_that_follows():
    sim = JamfSim()
    sim.add(PAD)
    sim.complete(PAD, 100)
    sim.advance(100)
    assert history_shown(sim, PAD) == [("Profile List", epoch_ms(100 - A_DAY))]
    # Not one of the commands completed since the new enrollment.
    assert sim.history_reads[-1] == (100, PAD, 0)
    sim.advance(100 + SETUP_TAKES)
    assert 1 + (SETUP_TAKES - REFILL_STARTS) // 4 == SETUP_SHOWS - 1
    assert sim.commands(PAD) == SETUP_SHOWS + 1
    assert commands_shown(sim, PAD) == sim.commands(PAD) + 1


def test_sim_setup_ends_only_for_the_last_enrollment_and_a_write_records_when():
    sim = JamfSim()
    sim.add(PAD, value="")
    write(sim, PAD)
    assert sim.patches[-1].setup_ended == -SIX_DAYS + SETUP_TAKES
    # Erased and enrolled twice: the end of the first setup comes after the second began.
    sim.complete(PAD, 100, setup=None)
    sim.complete(PAD, 150, setup=None)
    sim.finish_setup(PAD, 160)
    sim.advance(170)
    write(sim, PAD)
    assert (sim.ipads[PAD].setup_ended, sim.patches[-1].setup_ended) == ([160], 160)
    # A setup start empties it, and an end of setup with no enrollment since shows nowhere.
    sim.authenticate(PAD, 200)
    sim.finish_setup(PAD, 210)
    sim.advance(220)
    write(sim, PAD)
    assert (sim.ipads[PAD].setup_ended, sim.patches[-1].setup_ended) == ([], None)
    assert [kind for _at, kind in sim.ipads[PAD].events] == ["complete", "complete", "authenticate"]


def test_sim_a_write_records_the_last_read_of_the_ipads_management_history():
    sim = JamfSim()
    sim.add(PAD, value="")
    sim.add("7002", value="")
    write(sim, PAD)
    sim.advance(50)
    commands_shown(sim, PAD)
    sim.authenticate(PAD, 60)
    sim.advance(70)
    commands_shown(sim, PAD)
    commands_shown(sim, "7002")
    sim.advance(80)
    write(sim, PAD)
    assert [p.checked for p in sim.patches] == [None, (70, 1)]


def test_sim_slow_patch_gets_the_jobs_no_reply_error_and_lands_later():
    sim = JamfSim(latency=lambda device_id, _sent: 180 if device_id == PAD else 5)
    sim.add(PAD, value="")
    sim.add("7002", value="")
    with pytest.raises(HttpError) as raised:
        write(sim, PAD)
    assert (raised.value.no_reply, raised.value.status) == (True, None)
    assert not raised.value.deadline_reached and not raised.value.token_failure
    assert sim.now == WRITE_TIMEOUT_SECONDS and sim.ipads[PAD].value == ""
    # A write that lands inside the job's wait is answered, and applied when it is.
    assert write(sim, "7002") == {"id": "7002"}
    assert (sim.now, sim.ipads["7002"].value) == (10, RELEASED)
    assert [p.answered for p in sim.patches] == [False, True]
    sim.advance(179)
    assert sim.ipads[PAD].value == ""
    sim.advance(180)
    assert sim.ipads[PAD].value == RELEASED


def test_sim_detail_queries_list_the_held_and_read_current_values():
    sim = JamfSim()
    sim.add("7003", value="")
    sim.add("7001", value="")
    sim.add("7002")
    held = detail(sim, f'groupId=="{HOLD_GROUP}"', "GENERAL", "EXTENSION_ATTRIBUTES", "HARDWARE")
    assert [r["mobileDeviceId"] for r in held] == ["7001", "7003"]
    assert all(r["general"]["sharedIpad"] is True and "hardware" in r for r in held)
    (one,) = detail(sim, 'mobileDeviceId=="7002"', "GENERAL", "EXTENSION_ATTRIBUTES")
    assert one["extensionAttributes"][0]["value"] == [RELEASED] and "hardware" not in one
    listed = detail(sim, "mobileDeviceId=in=(7003,7002,7999)", "GENERAL", "EXTENSION_ATTRIBUTES")
    assert [(r["mobileDeviceId"], r["extensionAttributes"][0]["value"]) for r in listed] == [
        ("7002", [RELEASED]),
        ("7003", []),
    ]
    with pytest.raises(HttpError) as raised:
        write(sim, "7999")
    assert raised.value.status == 404


def test_memory_history_keeps_state_and_fails_on_each_switch():
    history = MemoryHistory()
    assert history.load_state([PAD]) == RunState({}, None, ())
    seen = SeenRecord(iso(100), "", "", "")
    history.save_seen(PAD, seen)
    history.save_tracked([Tracked(PAD, iso(100), iso(900))])
    history.save_last_run(iso(900))
    assert history.load_state([PAD, "7002"]) == RunState(
        {PAD: seen}, iso(900), (Tracked(PAD, iso(100), iso(900)),)
    )
    assert history.load_state(["7002"]).seen == {}
    history.faults(load_state=True)
    with pytest.raises(HistoryError):
        history.load_state([PAD])
    assert history.load([PAD]) == {}
    history.faults(load=True)
    with pytest.raises(HistoryError):
        history.load([PAD])
    history.faults(writes=1)
    with pytest.raises(HistoryError):
        history.save_last_run(iso(1200))
    history.save_last_run(iso(1500))
    assert (history.state_writes_failed, history.state_writes_after_a_failure) == (1, 1)
    with pytest.raises(AssertionError, match="contract shape"):
        history.save_last_run("2026-12-08 23:00:00")
    with pytest.raises(AssertionError, match="contract shape"):
        history.save_seen(PAD, SeenRecord(None, "", "", ""))
    # The history mark has its own shape, and no other field takes it.
    marked = seen._replace(history_mark="30", configured_at=iso(188))
    history.save_seen(PAD, marked)
    history.save_seen("7002", seen._replace(history_mark="0"))
    assert history.load_state([PAD]).seen == {PAD: marked}
    for bad in (
        seen._replace(history_mark="SUCCESS"),
        seen._replace(history_mark=None),
        seen._replace(history_mark="many"),
        seen._replace(history_mark=30),
        seen._replace(history_mark="-1"),
        seen._replace(void_for="SUCCESS"),
        seen._replace(configured_at="30"),
        seen._replace(configured_at="SUCCESS"),
    ):
        with pytest.raises(AssertionError, match="contract shape"):
            history.save_seen(PAD, bad)
    # A seen row in another shape is not read, is named, and takes no write.
    history.other_shape.add(PAD)
    assert history.load_state([PAD, "7002"]) == RunState(
        {"7002": seen._replace(history_mark="0")},
        iso(1500),
        (Tracked(PAD, iso(100), iso(900)),),
        frozenset({PAD}),
    )
    assert history.load_state(["7002"]).malformed == frozenset()
    with pytest.raises(AssertionError, match="contract: the seen row of 7001 was written over"):
        history.save_seen(PAD, seen)
    with pytest.raises(AssertionError, match="contract: a send to 7001 was stored"):
        history.record(PAD, iso(100), "sent", iso(900), None)


def test_timeline_runs_the_job_every_300_seconds_against_one_history():
    sim, timeline = world(latency=180)
    sim.add(PAD)
    sim.complete(PAD, 100)
    timeline.run_every(0, 1200)
    assert [run.at for run in timeline.runs] == [0, 300, 600, 900, 1200]
    assert [run.summary.held_seen for run in timeline.runs] == [0, 1, 1, 1, 0]
    assert timeline.run_at(300).held == {PAD: moment(100) + FRACTION}
    # Ten minutes after it enrolled, at the first run that sees that: sent, not answered.
    (patch,) = timeline.sends()
    assert (patch.device_id, patch.sent, patch.run, patch.answered) == (PAD, 900, 900, False)
    assert (patch.lands, patch.landed, sim.ipads[PAD].value) == (1080, True, RELEASED)
    assert timeline.lines("release_sent", PAD, reason="no_reply") == [900]
    assert timeline.history.rows[PAD].sends == 1


# The contract's names


def test_the_contract_names_exist_with_their_values():
    for name, fields in (
        (
            "SeenRecord",
            (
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
            ),
        ),
        ("Tracked", ("device_id", "enrolled", "sent_at")),
        ("RunState", ("seen", "last_run", "tracked", "malformed")),
    ):
        assert getattr(getattr(history_module, name, None), "_fields", None) == fields, name
    for owner in (history_module.History, history_module.DynamoHistory):
        for method in ("load_state", "save_seen", "save_tracked", "save_last_run"):
            assert callable(getattr(owner, method, None)), (owner.__name__, method)
    for name, value in (
        ("ACCEPT_MARGIN", ACCEPT_MARGIN),
        ("FIRST_RUN_LOOKBACK", FIRST_RUN_LOOKBACK),
        ("WAIT_GAP", WAIT_GAP),
        ("TRACK_FOR", TRACK_FOR),
        ("SETTLE_AFTER_SETUP", SETTLE_AFTER_SETUP),
        ("CONFIGURED", CONFIGURED),
    ):
        assert getattr(release_module, name, None) == value, name
    assert not hasattr(release_module, "SETUP_SHOWS_AFTER")
    assert {"held_without_enrollment", "released_during_setup"} <= release_module.NEEDS_PERSON
    assert {
        "EnrollmentNotComplete",
        "ReleasedEarly",
        "SetupNotFinished",
    } <= set(release_module.COUNT_NAMES)
    assert "SetupUnreported" not in release_module.COUNT_NAMES


# Timelines


def test_today_replay_sends_nothing_until_ten_minutes_after_enrollment_finishes():
    # Measured: the erased iPad signed in during setup and Jamf cleared its value
    # while its enrollment date still read six days old; a run 17 s later released it. Its
    # enrollment finished at +285 s. A release write took about 180 s to land.
    sim, timeline = world(latency=180)
    sim.add(PAD)
    sim.authenticate(PAD, 0)
    sim.complete(PAD, 285)
    timeline.run_every(17, 17 + 12 * RUN_EVERY)

    due_from = 285 + RELEASE_AFTER.total_seconds()
    sends = timeline.sends(PAD)
    assert [p.sent for p in sends if p.sent < due_from] == [], "released on a stale date"
    assert timeline.lines("overdue") == []
    # 917 is the first run at least ten minutes after 285.
    assert [p.run for p in sends] == [917]
    assert sim.ipads[PAD].value == RELEASED and sends[0].lands == 917 + 180
    assert 17 in timeline.lines("release_deferred", PAD, reason="enrollment_not_complete")
    assert timeline.run_at(17).summary.counts().get("EnrollmentNotComplete") == 1
    assert timeline.lines("released_early") == []
    assert timeline.emails() == []
    assert timeline.lines("release_sent", PAD) == [917]
    assert timeline.lines("setup_restarted") == []
    # Setup Assistant ended on it at 285 + SETUP_TAKES = 373. The run at 317 accepted the
    # enrollment. No run read its history before its ten minutes: the run at 917 read the
    # end of setup there, once, just before its write, and each run after that read it while
    # the send was tracked.
    assert sends[0].setup_ended == 373
    assert [run.at for run in timeline.runs if run.reads] == list(range(917, 3017, RUN_EVERY))
    assert timeline.run_at(917).reads == [(917, PAD, 32)]
    assert timeline.run_at(917).seen_before[PAD].configured_at == ""
    assert timeline.run_at(1217).seen_before[PAD].configured_at == iso(373)


@pytest.mark.parametrize(("setup", "released"), [(SETUP_TAKES, 917), (632, 1217), (633, 1517)])
def test_an_ipad_jamf_reports_no_setup_for_is_released_five_minutes_after_its_setup_ends(
    setup, released
):
    # A 7th generation iPad on iPadOS 18: awaitingConfiguration null, an attestation that
    # rests at unsupported with no attempt date. Its management history shows the end of its
    # setup like any other iPad's, and it goes five minutes after that and ten after it
    # enrolled, at the first run that reads both: the run at 1217 for a setup that ended at
    # 917, and the one after it for a setup that ended a second later.
    sim, timeline = world(latency=2)
    sim.add(PAD, reports_setup=False)
    sim.authenticate(PAD, 0)
    sim.complete(PAD, 285, setup=setup)
    timeline.run_every(17, 17 + 12 * RUN_EVERY)

    (patch,) = timeline.sends(PAD)
    assert (patch.run, patch.setup_ended) == (released, 285 + setup), "released too soon"
    # A release like any other: nothing on its line, and no count of its own.
    assert timeline.lines("released", PAD) == [released]
    assert [line for run in timeline.runs for line in run.lines if "setup_signal" in line] == []
    assert not any("SetupUnreported" in run.summary.counts() for run in timeline.runs)
    waits = timeline.lines("release_deferred", PAD, reason="setup_not_finished")
    assert waits == list(range(917, released, RUN_EVERY))
    # Accepted 32 s after it enrolled, its attestation still pending. The result that
    # followed says nothing to the job: nothing is void.
    assert timeline.lines("setup_restarted") == []
    assert timeline.lines("released_early") == [] and timeline.emails() == []
    assert sim.ipads[PAD].value == RELEASED


KIND = pytest.mark.parametrize(
    "reports", [True, False], ids=["Jamf reports its setup", "Jamf reports no setup for it"]
)


@KIND
def test_an_ipad_erased_again_before_its_release_waits_for_the_new_enrollment(reports):
    # Enrolled at 400 and accepted by the run at 600. Erased again, it signs in during setup
    # at 800 and sits at a setup screen until 2000: Jamf shows a blank value and the date
    # from 400, ten minutes old at the run at 1200. Jamf does not report it awaiting
    # configuration before it enrolls again. Its management history, emptied at 800 and
    # first read at 1200, shows no end of setup, so it waits for its setup: no run had read
    # anything a restart could be told by.
    sim, timeline = world(latency=2)
    sim.add(PAD, reports_setup=reports)
    sim.complete(PAD, 400)
    sim.authenticate(PAD, 800)
    sim.complete(PAD, 2000)
    timeline.run_every(0, 3600)

    assert [p.run for p in timeline.sends(PAD)] == [2700], "released on a stale date"
    assert timeline.lines("setup_restarted") == []
    waits = timeline.lines("release_deferred", PAD, reason="setup_not_finished")
    assert waits == list(range(1200, 2100, RUN_EVERY))
    assert timeline.lines("release_deferred", PAD, reason="enrollment_not_complete") == []
    reads = [run.at for run in timeline.runs if run.reads and run.at < 2700]
    assert reads == list(range(1200, 2100, RUN_EVERY))
    assert timeline.lines("overdue") == [] and timeline.emails() == []
    assert timeline.lines("released_early") == []
    assert sim.ipads[PAD].value == RELEASED


@pytest.mark.parametrize("pad", ["7001", "7002"], ids=["one command left", "no command left"])
def test_an_ipad_erased_again_seconds_after_it_was_accepted_waits_for_an_end_of_setup(pad):
    # Nothing but the management history tells this one. Jamf reports no setup for the iPad.
    # It enrolls at 290 and the run at 300 accepts it. Erased again, it signs in at 400 and
    # sits at a setup screen until 2000: the same date and no DeviceConfigured since it. The
    # run at 900, ten minutes after 290, is the first to read its history.
    sim, timeline = world(latency=2)
    sim.add(pad, reports_setup=False)
    sim.complete(pad, 290)
    sim.authenticate(pad, 400)
    sim.complete(pad, 2000)
    timeline.run_every(0, 3600)

    # The command the setup start left on one of them is older than the enrollment: not
    # counted.
    assert timeline.run_at(900).seen_before[pad].history_mark == ""
    assert timeline.run_at(1200).seen_before[pad].history_mark == "0"
    assert [p.run for p in timeline.sends(pad)] == [2700], "released on a stale date"
    held_back = timeline.lines("release_deferred", pad, reason="setup_not_finished")
    assert held_back == list(range(900, 2100, RUN_EVERY))
    assert [run.summary.setup_not_finished for run in timeline.runs[3:7]] == [1, 1, 1, 1]
    assert timeline.lines("setup_restarted") == []
    assert timeline.lines("released_early") == [] and timeline.emails() == []


@KIND
def test_a_setup_that_starts_after_the_runs_read_and_before_the_ipads_turn_is_not_released(
    reports,
):
    # Both iPads are due at the run at 1200. The run sends to the one enrolled earlier first
    # and waits 5 s for a reply that does not come. The other is erased and signs in one second
    # after the run read the hold group: the read of its management history, made just before
    # its write, finds the history emptied, and the write is not sent. It is the first read of
    # that history, so the job sees a setup that has not finished, not one that started again.
    first, erased = "7001", "7002"
    slow = {first: 240, erased: 2}
    sim, timeline = world(latency=lambda device_id, _sent: slow[device_id])
    sim.add(first)
    sim.complete(first, 380)
    sim.add(erased, reports_setup=reports)
    sim.authenticate(erased, 70)
    sim.complete(erased, 430)
    sim.authenticate(erased, 1201)
    sim.complete(erased, 1202)
    timeline.run_every(0, 3900)

    assert [p.run for p in timeline.sends(first)] == [1200]
    assert (1205.0, erased, 0) in timeline.run_at(1200).reads
    assert [d for _at, d, _n in timeline.run_at(1200).reads] == [first, erased]
    assert timeline.lines("release_deferred", erased, reason="setup_not_finished") == [1200]
    assert timeline.run_at(1200).summary.counts()["Due"] == 1
    assert timeline.lines("setup_restarted") == []
    # Ten minutes after the enrollment at 1202, at the first run that sees that.
    assert [p.run for p in timeline.sends(erased)] == [2100], "released on a stale date"
    assert timeline.lines("released_early") == [] and timeline.emails() == []


@KIND
def test_an_ipad_left_in_setup_assistant_is_released_five_minutes_after_its_setup_ends(reports):
    # Enrolled at 285 and left at a Setup Assistant screen until 3400. Its DeviceConfigured
    # completes then, and Jamf shows it not awaiting configuration at 3400 + JAMF_LAG = 3583.
    # The run at 3617 reads its setup finished 217 s ago; the release goes on the run after
    # it, which reads it finished five minutes ago.
    sim, timeline = world(latency=2)
    sim.add(PAD, reports_setup=reports)
    sim.authenticate(PAD, 0)
    sim.complete(PAD, 285, setup=None)
    sim.finish_setup(PAD, 3400)
    timeline.run_every(17, 17 + 15 * RUN_EVERY)

    assert [p.run for p in timeline.sends(PAD)] == [3917]
    (patch,) = timeline.sends(PAD)
    assert (patch.awaiting, patch.attestation) == (
        (False, "SUCCESS") if reports else (None, UNSUPPORTED)
    )
    assert patch.setup_ended == 3400
    # Ten minutes after it enrolled it waits for its setup, and is not overdue while it waits.
    # The run that releases it finds it held more than 40 minutes after enrolling and counts
    # it overdue that once, as it does an iPad accepted after an outage.
    waits = timeline.lines("release_deferred", PAD, reason="setup_not_finished")
    assert waits == list(range(917, 3917, RUN_EVERY))
    assert timeline.run_at(917).summary.counts().get("SetupNotFinished") == 1
    assert timeline.lines("overdue") == [3917]
    # While Jamf reports it awaiting configuration its history is not read. For a model Jamf
    # reports nothing for, every run from its ten minutes on reads it, once: nothing else can
    # show the end of its setup.
    reads = [run.at for run in timeline.runs if run.reads and run.at <= 3917]
    assert reads == ([3617, 3917] if reports else list(range(917, 4217, RUN_EVERY)))
    assert max(len(run.reads) for run in timeline.runs) == 1
    # The wait began at the run at 917; 40 minutes of it is the run at 3317. One email.
    ((at, email),) = timeline.emails()
    assert (at, email["status"], email["device_id"]) == (3317, "held_without_enrollment", PAD)
    assert (email["enrolled"], email["minutes_since_enrolled"]) == (iso(917), 40)
    assert timeline.lines("released_early") == []
    assert sim.ipads[PAD].value == RELEASED


@pytest.mark.parametrize("latency", [2, 180], ids=["read back", "confirmed by the tracked read"])
def test_quick_re_erase_waits_for_a_new_enrollment_and_asks_for_a_person_once(latency):
    # Enrolled at 400, released by the run at 1200 and confirmed (by the read-back, or with a
    # slow write by the next run's read of its tracked sends). Erased again, it signs in during
    # setup 12 minutes after the release, and Jamf shows a blank value with the same date.
    sim, timeline = world(latency=latency)
    sim.add(PAD)
    sim.authenticate(PAD, 70)
    sim.complete(PAD, 400)
    sim.authenticate(PAD, 1200 + 12 * 60)
    sim.complete(PAD, 5450)
    timeline.run_every(0, 7200)

    # No write for the 58 minutes the second setup takes, and one ten minutes after it ends.
    assert [p.run for p in timeline.sends(PAD)] == [1200, 6300], "released on a stale date"
    assert sim.ipads[PAD].value == RELEASED
    confirmed_by = 1200 if latency <= WRITE_TIMEOUT_SECONDS else 1500
    assert timeline.run_at(confirmed_by + RUN_EVERY).seen_before[PAD].released_for == iso(400)
    # Waiting is not overdue, whatever the age of the date Jamf still shows.
    assert timeline.lines("overdue") == []
    waits = timeline.lines("release_deferred", PAD, reason="enrollment_not_complete")
    assert [at for at in waits if at >= 2100] == list(range(2100, 5700, RUN_EVERY))
    assert timeline.run_at(2100).summary.counts().get("EnrollmentNotComplete") == 1
    # The wait began at the run at 2100; 40 minutes of it is the run at 4500. One email.
    ((at, email),) = timeline.emails("held_without_enrollment")
    assert at == 2100 + OVERDUE_AFTER.total_seconds()
    assert (email["device_id"], email["enrolled"]) == (PAD, iso(2100))
    assert email["minutes_since_enrolled"] == 40
    assert len(timeline.emails()) == 1
    assert timeline.lines("released_early") == []


@pytest.mark.parametrize("max_releases", [10, 3])
def test_outage_first_run_back_releases_the_ipads_that_enrolled_meanwhile(max_releases):
    # Runs at 0 and 300, then none for 60 minutes. Five iPads finish enrolling and their setup
    # in the gap; a sixth signs in during setup and is still there when the job comes back.
    # The first run back accepts the five, reads each one's setup finished at its turn and
    # releases it.
    pads = [str(7001 + n) for n in range(5)]
    still_in_setup = "7006"
    latencies = dict(zip(pads, (2, 30, 120, 180, 240), strict=True))
    sim, timeline = world(
        latency=lambda device_id, _sent: latencies.get(device_id, 120), max_releases=max_releases
    )
    completed = {}
    for n, pad in enumerate(pads):
        sim.add(pad)
        completed[pad] = 700 + 600 * n
        sim.authenticate(pad, completed[pad] - 280)
        sim.complete(pad, completed[pad])
    sim.add(still_in_setup)
    sim.authenticate(still_in_setup, 2000)
    timeline.run_every(0, 300)
    timeline.run_every(3900, 5400)

    assert timeline.sends(still_in_setup) == [], "released on a stale date"
    # Longest-waiting first, as today.
    assert [p.device_id for p in timeline.run_at(3900).patches] == pads[:max_releases]
    # A run reads the management history of each iPad just before its write. With three a
    # run, the two whose send does not come are read after them, so the next run knows them
    # ready: they wait for no setup, and go on that run.
    assert [d for _at, d, _n in timeline.run_at(3900).reads] == pads
    passed_by = timeline.lines("release_deferred", reason="per_run_limit")
    assert passed_by == ([] if max_releases == 10 else [3900] * 2)
    assert timeline.lines("release_deferred", reason="setup_not_finished") == []
    assert [p.device_id for p in timeline.run_at(4200).patches] == pads[max_releases:]
    assert sorted(p.device_id for p in timeline.sends()) == pads
    assert [sim.ipads[pad].value for pad in pads] == [RELEASED] * 5
    assert timeline.lines("released_early") == []
    assert timeline.emails("held_without_enrollment") == []


def test_cart_of_thirty_is_released_ten_a_run_and_none_before_its_own_ten_minutes():
    rng = random.Random(20261208)
    pads = [str(7001 + n) for n in range(30)]
    latencies = {pad: rng.randint(0, 240) for pad in pads}
    sim, timeline = world(latency=lambda device_id, _sent: latencies[device_id])
    completed = {}
    for pad in pads:
        sim.add(pad)
        # Signed in during setup before the run at 600; all 30 finish between 661 and 899.
        sim.authenticate(pad, rng.randint(330, 590))
        completed[pad] = rng.randint(661, 899)
        sim.complete(pad, completed[pad])
    timeline.run_every(0, 3600)

    sends = timeline.sends()
    stale = [p.sent for p in sends if p.sent < completed[p.device_id] + 600]
    assert stale == [], "released on a stale date"
    assert [p.sent for p in sends if moment(p.sent) < p.enrolled + RELEASE_AFTER] == []
    assert max(len(run.patches) for run in timeline.runs) == MAX_RELEASES
    assert sorted(p.device_id for p in sends) == pads
    # Every iPad is ten minutes past its enrollment at the run at 1500; that run and the two
    # after it send ten each, and a write lands within 240 s here.
    assert Counter(p.run for p in sends) == {1500: 10, 1800: 10, 2100: 10}
    assert max(p.lands for p in sends) <= 2100 + RUN_WINDOW + 240
    assert [sim.ipads[pad].value for pad in pads] == [RELEASED] * 30
    assert timeline.lines("overdue") == [] and timeline.emails() == []
    assert timeline.lines("released_early") == []


def ready_at(sim: JamfSim, device_id: str, completed: float) -> float:
    """When the job may first release an iPad that enrolled then: release_after after the
    enrollment and SETTLE_AFTER_SETUP after its Setup Assistant ended."""
    ended = max(sim.ipads[device_id].setup_ended)
    return max(
        completed + RELEASE_AFTER.total_seconds(), ended + SETTLE_AFTER_SETUP.total_seconds()
    )


def first_run_at_or_after(when: float) -> int:
    return -(-int(when) // RUN_EVERY) * RUN_EVERY


@pytest.mark.parametrize("read_takes", [READ_TAKES, SLOW_READ_TAKES])
def test_ten_ipads_whose_writes_never_land_do_not_hold_up_a_cart_of_thirty(read_takes):
    rng = random.Random(1)
    stuck = [str(6001 + n) for n in range(10)]
    cart = [str(7001 + n) for n in range(30)]
    never = 10**8
    sim, timeline = world(
        latency=lambda d, _sent: never if d in stuck else rng.randint(0, 240),
        read_takes=read_takes,
    )
    for pad in stuck:
        sim.add(pad)
        sim.authenticate(pad, 100)
        sim.complete(pad, 200)
    for pad in cart:
        sim.add(pad)
        sim.authenticate(pad, 3600)
        sim.complete(pad, 3700)
    timeline.run_every(0, 3600 + 3 * 3600)

    first: dict[str, float] = {}
    for p in timeline.sends():
        first.setdefault(p.device_id, p.run)
    # The whole cart is ready together; it goes in the three runs from then, ten a run.
    ready = first_run_at_or_after(max(ready_at(sim, pad, 3700) for pad in cart))
    assert ready == 4500
    assert sorted(d for d in first if d in cart) == cart
    by_run = Counter(first[pad] for pad in cart)
    assert by_run == {ready: 10, ready + RUN_EVERY: 10, ready + 2 * RUN_EVERY: 10}
    assert [sim.ipads[pad].value for pad in cart] == [RELEASED] * 30
    # The ten whose writes never land are told to a person once, in one list; nothing is
    # said of the cart.
    emails = timeline.emails()
    assert [(at, m["Kind"], m["status"], m["count"]) for at, m in emails] == [
        (2700, LIST_KIND, "sent_not_applied", 10)
    ]
    assert sorted(i["device_id"] for i in emails[0][1]["ipads"]) == stuck
    # An iPad sent before is read only at its turn to be sent again, which comes after the
    # cart's: no run reads one of the ten that it does not send, and none while the cart
    # fills the run.
    for run in timeline.runs:
        again = [d for _at, d, _n in run.reads if d in stuck]
        assert again == [p.device_id for p in run.patches if p.device_id in stuck], run.at
        from_cart = sum(p.device_id in cart for p in run.patches)
        assert len(again) <= MAX_RELEASES - from_cart, run.at


def test_sixty_ipads_left_in_setup_assistant_do_not_hold_up_a_cart_of_thirty():
    # Two carts are enrolled and left in Setup Assistant; Jamf reports no setup progress for
    # them, so each takes a history read at its turn. Reads are slow, a run has time for 69,
    # and a third cart enrolled after them is finished and ready at 2100. The sixty enrolled
    # first, but their reads take those turns for READ_FIRST_SECONDS only: with no such
    # limit they would take the first sixty reads of every run and the cart would go two a
    # run.
    rng = random.Random(7)
    left = [str(5001 + n) for n in range(60)]
    cart = [str(7001 + n) for n in range(30)]
    sim, timeline = world(latency=lambda _d, _sent: rng.randint(0, 240), read_takes=SLOW_READ_TAKES)
    for pad in left:
        sim.add(pad, reports_setup=False)
        sim.authenticate(pad, 100)
        sim.complete(pad, 200, setup=None)
    for pad in cart:
        sim.add(pad)
        sim.authenticate(pad, 1200)
        sim.complete(pad, 1300)
    timeline.run_every(0, 2 * 3600)

    first: dict[str, float] = {}
    for p in timeline.sends():
        first.setdefault(p.device_id, p.run)
    ready = first_run_at_or_after(max(ready_at(sim, pad, 1300) for pad in cart))
    assert ready == 2100
    # The cart goes ten a run from the run it is ready, as it does with nothing else held.
    assert Counter(first[pad] for pad in cart) == {
        ready: 10,
        ready + RUN_EVERY: 10,
        ready + 2 * RUN_EVERY: 10,
    }
    assert [sim.ipads[pad].value for pad in cart] == [RELEASED] * 30
    # None of the sixty is ever sent, and no send goes out before its iPad's setup ended.
    assert sorted(first) == cart
    assert all(
        p.setup_ended is not None and p.sent >= p.setup_ended + 300 for p in timeline.sends()
    )
    # The sixty are told to a person in one list, once: their count and 25 of them.
    assert [
        (m["Kind"], m["status"], m["count"], len(m["ipads"])) for _at, m in timeline.emails()
    ] == [("shared-ipad-needs-person-list", "held_without_enrollment", 60, 25)]
    assert {i["device_id"] for _at, m in timeline.emails() for i in m["ipads"]} <= set(left)
    # Every one of the sixty is still read, a turn at a time: none is starved by the others.
    last_read = {d: run.at for run in timeline.runs for _at, d, _n in run.reads}
    assert min(last_read[pad] for pad in left) >= 2 * 3600 - RUN_EVERY


@pytest.mark.parametrize(
    ("carts", "read_takes"), [(1, READ_TAKES), (2, READ_TAKES), (3, READ_TAKES), (3, 0)]
)
def test_carts_enrolled_together_go_ten_a_run_from_the_run_they_are_ready(carts, read_takes):
    count = 30 * carts
    rng = random.Random(count)
    pads = [str(7001 + n) for n in range(count)]
    sim, timeline = world(latency=lambda _d, _sent: rng.randint(0, 240), read_takes=read_takes)
    completed = {}
    for pad in pads:
        sim.add(pad)
        sim.authenticate(pad, rng.randint(330, 590))
        completed[pad] = rng.randint(661, 899)
        sim.complete(pad, completed[pad])
    timeline.run_every(0, 3 * 3600)

    first: dict[str, float] = {}
    for p in timeline.sends():
        first.setdefault(p.device_id, p.run)
    assert sorted(first, key=int) == pads
    ready = {pad: ready_at(sim, pad, completed[pad]) for pad in pads}
    assert [pad for pad in pads if first[pad] < ready[pad]] == []
    # Every iPad is ready by the run at 1500. From there the job sends ten a run, so the
    # last ten of n carts go out 3n - 1 runs later: 10, 25 and 40 minutes.
    start = first_run_at_or_after(max(ready.values()))
    assert start == 1500
    by_run = Counter(first.values())
    assert by_run == {start + n * RUN_EVERY: MAX_RELEASES for n in range(3 * carts)}
    # So the last write of n carts is sent less than 15 n minutes after the last iPad is
    # ready, which is the time the README gives.
    assert max(first.values()) - max(ready.values()) < carts * 15 * 60
    # No iPad is told to a person: none waited for anything but its turn. With three carts
    # the last iPads are held more than 40 minutes after enrolling and counted overdue, as
    # not sent yet.
    assert timeline.emails() == []
    overdue = {
        line["status"]
        for run in timeline.runs
        for line in run.lines
        if line["event"] == "overdue_status"
    }
    assert overdue == ({"not_sent", "sent_waiting"} if carts == 3 else set())
    # None waits for anything from the run that accepts it on: only for its turn.
    assert timeline.lines("release_deferred", reason="setup_not_finished") == []
    waits = timeline.lines("release_deferred", reason="enrollment_not_complete")
    assert set(waits) == {600}
    turns = timeline.lines("release_deferred", reason="per_run_limit")
    assert Counter(turns) == {
        start + n * RUN_EVERY: count - 10 * (n + 1) for n in range(3 * carts - 1)
    }
    assert [sim.ipads[pad].value for pad in pads] == [RELEASED] * count
    assert timeline.lines("released_early") == []
    # Of the iPads it has not sent, a run reads the ten it sends, each just before its
    # write. The first run that finds them due reads the others too, once, after its sends:
    # from there the job knows them ready, and reads each again only to send it.
    for run in timeline.runs:
        sent_before = {p.device_id for p in timeline.sends() if p.run < run.at}
        unsent_read = [d for _at, d, _n in run.reads if d not in sent_before]
        sending = [p.device_id for p in run.patches]
        assert unsent_read[: len(sending)] == sending, run.at
        others = sorted(set(pads) - set(sending)) if run.at == start else []
        assert sorted(unsent_read[len(sending) :]) == others, run.at


@pytest.mark.parametrize("fault", ["load_state", "load"])
def test_state_down_releases_nothing_until_the_state_can_be_read_again(fault):
    # Three iPads finish enrolling after the run at 300; the runs at 600, 900 and 1200 can't
    # read their state (or their send rows); the run at 1500 can: it accepts them, reads
    # their setup finished and releases them.
    pads = ["7001", "7002", "7003"]
    sim, timeline = world(latency=3)
    for n, pad in enumerate(pads):
        sim.add(pad)
        sim.authenticate(pad, 70 + 10 * n)
        sim.complete(pad, 420 + 30 * n)
    down = (600, 900, 1200)
    timeline.run_every(0, 2400, faults={at: [fault] for at in down})

    assert [p.run for p in timeline.sends() if p.run in down] == [], "released without state"
    # Each is past its ten minutes at the run at 1200, and that run says why it was left.
    assert (
        sorted(
            line["device_id"]
            for line in timeline.run_at(1200).lines
            if line.get("event") == "release_deferred" and line.get("reason") == "state_unavailable"
        )
        == pads
    )
    assert [timeline.run_at(at).summary.history_failed >= 1 for at in down] == [True] * 3
    assert [p.device_id for p in timeline.run_at(1500).patches] == pads
    assert len(timeline.sends()) == 3
    assert [sim.ipads[pad].value for pad in pads] == [RELEASED] * 3


def test_one_seen_row_of_another_shape_holds_its_own_ipad_and_not_the_cart_around_it():
    # The cart of thirty, with the seen row of one iPad of another shape from the run at 1200
    # on: the 29 others go ten a run from the run they are ready, as a cart does, and that
    # one is sent nothing, said nothing of and has no row written, for an hour of runs.
    rng = random.Random(20261209)
    pads = [str(7001 + n) for n in range(30)]
    spoiled = "7014"
    rest = [pad for pad in pads if pad != spoiled]
    latencies = {pad: rng.randint(0, 240) for pad in pads}
    sim, timeline = world(latency=lambda device_id, _sent: latencies[device_id])
    for pad in pads:
        sim.add(pad)
        sim.authenticate(pad, rng.randint(330, 590))
        sim.complete(pad, rng.randint(661, 899))
    timeline.run_every(0, 900)
    history = timeline.history
    kept = history.seen[spoiled]
    assert kept.enrolled == iso(sim.ipads[spoiled].enrolled)  # accepted before the row spoiled
    history.other_shape.add(spoiled)
    while_spoiled = list(range(1200, 4800, RUN_EVERY))
    timeline.run_every(1200, 4500)

    sends = timeline.sends()
    assert sorted(p.device_id for p in sends) == rest
    assert Counter(p.run for p in sends) == {1500: 10, 1800: 10, 2100: 9}
    assert [sim.ipads[pad].value for pad in rest] == [RELEASED] * 29
    assert sim.ipads[spoiled].value != RELEASED
    # Each run says why that iPad was left, names its row and counts one failure.
    assert timeline.lines("release_deferred", spoiled, reason="state_unavailable") == while_spoiled
    deferred = [at for at in timeline.lines("release_deferred", spoiled) if at >= 1200]
    assert deferred == while_spoiled
    named = timeline.lines(
        "history_unavailable", spoiled, step="load_state", error=f"malformed_row:seen#{spoiled}"
    )
    assert named == while_spoiled
    assert [timeline.run_at(at).summary.history_failed for at in while_spoiled] == [1] * 12
    # Its rows are as they were, no line or email calls it overdue, and every run stored its
    # start: the state of the 29 was read and written whole.
    assert history.seen[spoiled] is kept and spoiled not in history.rows
    assert spoiled not in history.marks
    assert timeline.lines("overdue") == [] and timeline.emails() == []
    assert [timeline.run_at(at).last_run_after for at in while_spoiled] == [
        iso(at) for at in while_spoiled
    ]
    assert timeline.rule_breaks == []
    # With the row removed the job has no acceptance of that enrollment time on record, and
    # the time is older than it accepts unseen: the iPad waits for a new enrollment.
    del history.seen[spoiled]
    history.other_shape.discard(spoiled)
    after = timeline.run(4800)
    assert after.summary.history_failed == 0
    assert [
        line.get("reason")
        for line in after.lines
        if line.get("event") == "release_deferred" and line.get("device_id") == spoiled
    ] == ["enrollment_not_complete"]
    assert timeline.sends(spoiled) == []


@pytest.mark.parametrize(
    ("state_down", "seen_by"),
    [((), (1500, 1800)), ((1500, 1800), (2100,))],
    ids=["send to landing", "send to landing, then no state for two runs"],
)
@KIND
def test_in_flight_race_is_logged_released_early_and_reported_once(reports, state_down, seen_by):
    # The residual the contract admits. The iPad enrolled and finished its setup, so the run
    # at 1200 reads it as ready and releases it. It is erased and signs in again one second
    # after that run sent the write, and its second enrollment finishes before the write
    # lands. A send is tracked for 30 minutes, so two runs that can't read their state only
    # delay the report.
    racer = "7001"
    sim, timeline = world(latency=240)
    sim.add(racer, reports_setup=reports)
    sim.authenticate(racer, 70)
    sim.complete(racer, 430)
    sim.authenticate(racer, 1201)
    finished = 1300
    sim.complete(racer, finished)
    timeline.run_every(0, 3900, faults={at: ["load_state"] for at in state_down})

    # Rules 1 to 3 send this one release, at the run at 1200; the race needs it.
    assert [p.run for p in timeline.sends(racer)] == [1200], "released on a stale date"
    assert timeline.run_at(1200).configured[racer] is reports
    (patch,) = timeline.sends(racer)
    assert patch.sent < finished < patch.lands
    assert sim.ipads[racer].value == RELEASED
    assert sim.ipads[racer].enrolled == moment(finished) + FRACTION
    logged = timeline.lines("released_early", racer)
    assert logged and logged[0] in seen_by, logged
    assert len(logged) == 1
    assert timeline.run_at(logged[0]).summary.counts().get("ReleasedEarly") == 1
    ((at, email),) = timeline.emails("released_during_setup")
    assert at == logged[0]
    assert (email["device_id"], email["enrolled"]) == (racer, iso(finished))


@KIND
def test_a_release_that_lands_on_an_ipad_at_a_setup_start_is_reported_released_early(reports):
    # The same race with the iPad left at a setup screen: it signs in one second after the
    # write was sent and never finishes enrolling, so Jamf shows Released and the enrollment
    # date the release was sent for. Only its management history tells: fewer commands than
    # were counted for that date, and no DeviceConfigured among them.
    sim, timeline = world(latency=240)
    sim.add(PAD, reports_setup=reports)
    sim.authenticate(PAD, 70)
    sim.complete(PAD, 430)
    sim.authenticate(PAD, 1201)
    timeline.run_every(0, 3900)

    assert [p.run for p in timeline.sends(PAD)] == [1200]
    assert sim.ipads[PAD].value == RELEASED
    assert sim.ipads[PAD].enrolled == moment(430) + FRACTION
    assert timeline.lines("released_early", PAD) == [1500]
    assert timeline.run_at(1500).summary.counts().get("ReleasedEarly") == 1
    ((at, email),) = timeline.emails()
    assert (at, email["status"], email["device_id"]) == (1500, "released_during_setup", PAD)
    assert timeline.run_at(1500).reads == [(1500, PAD, 0)]
    # Reported once: the runs after it do not read its history again.
    assert [run.at for run in timeline.runs if run.reads and run.at > 1500] == []


def test_two_good_releases_minutes_apart_are_not_reported_released_early():
    # Goes past the contract's wording. Rule 5 as written compares every tracked send with the
    # iPad's current enrollment date, so the first, correct release (sent at 1200 for the
    # enrollment at 400) reads as early against the second enrollment (1400) once the second,
    # correct release (sent at 2100, ten minutes after 1400) has put Released back. Neither
    # release was early, so nobody should get a released_during_setup email.
    sim, timeline = world(latency=2)
    sim.add(PAD)
    sim.complete(PAD, 400)
    sim.authenticate(PAD, 1300)
    sim.complete(PAD, 1400)
    timeline.run_every(0, 4200)

    sends = timeline.sends(PAD)
    assert [p.run for p in sends] == [1200, 2100], "released on a stale date"
    assert [moment(p.run) >= p.enrolled + RELEASE_AFTER for p in sends] == [True, True]
    assert sim.ipads[PAD].value == RELEASED and sim.ipads[PAD].written_by is sends[1]
    assert timeline.lines("released_early") == []
    assert timeline.emails() == []


def test_run_last_moves_only_when_every_state_write_of_the_run_succeeded():
    # Rules 6 and 7, read from the stored state after each run. The iPad enrolls at 950 and is
    # due at the run at 1800, whose first state write fails: its decisions stand, so it still
    # sends, and run#last stays where the last clean run put it.
    sim, timeline = world(latency=2)
    sim.add(PAD)
    sim.complete(PAD, 950)
    faults = {600: ["state_write"], 1200: ["load_state"], 1800: ["state_write"]}
    timeline.run_every(0, 2400, faults=faults)

    # The run at 1200 could not read its state; whether it may move run#last is not asserted.
    assert {run.at: run.last_run_after for run in timeline.runs if run.at != 1200} == {
        0: iso(0),
        300: iso(300),
        600: iso(300),
        900: iso(900),
        1500: iso(1500),
        1800: iso(1500),
        2100: iso(2100),
        2400: iso(2400),
    }
    assert [p.run for p in timeline.sends(PAD)] == [1800]
    # Nor a second state write after one failed, nor a release in the run without state.
    assert timeline.rule_breaks == []


def test_a_quiet_hour_does_not_widen_what_the_job_accepts():
    # Why rule 7 writes run#last on runs with nothing held. One iPad enrolls at 1000 and a
    # person sets it Released by hand before any run reads it held, so the job has no row for
    # it. An hour of runs with an empty hold group later it is erased and signs in during
    # setup: a blank value and the date from 1000. Had run#last stayed at 900, the last run
    # with an iPad held, that date would sit inside the accept window.
    first, by_hand = "7001", "7002"
    sim, timeline = world(latency=2)
    sim.add(first)
    sim.complete(first, 50)
    sim.add(by_hand)
    sim.complete(by_hand, 1000)
    timeline.run_every(0, 900)
    sim.advance(1100)
    write(sim, by_hand)
    sim.authenticate(by_hand, 4600)
    timeline.run_every(1200, 6000)

    assert [run.summary.held_seen for run in timeline.runs if 1200 <= run.at <= 4500] == [0] * 12
    assert timeline.sends(by_hand) == [], "released on a stale date"
    assert [p.run for p in timeline.sends(first)] == [900]
    waits = timeline.lines("release_deferred", by_hand, reason="enrollment_not_complete")
    assert waits == list(range(4800, 6300, RUN_EVERY))
    assert timeline.emails() == []


# A management history Jamf will not return (reviewer scenarios test_h500 and test_h500b)


def test_an_ipad_whose_history_jamf_never_returns_is_overdue_and_a_person_is_told_once():
    sim, timeline = world(latency=30)
    stuck, other = "7001", "7002"
    for pad in (stuck, other):
        sim.add(pad)
        sim.authenticate(pad, 100)
        sim.complete(pad, 200)
    sim.unreadable[stuck] = 0
    timeline.run_every(0, 3 * 3600)
    # The iPad beside it is released on the first run after its ten minutes.
    assert [p.run for p in timeline.sends()] == [900]
    assert (sim.ipads[stuck].value, sim.ipads[other].value) == ("", RELEASED)
    # Every run from then tries its read, defers it and counts the failure.
    tried = list(range(900, 3 * 3600 + 1, RUN_EVERY))
    assert timeline.lines("management_history_unread", stuck, reason="http_500") == tried
    assert timeline.lines("release_deferred", stuck, reason="state_unavailable") == tried
    assert [timeline.run_at(at).summary.history_read_failed for at in tried] == [1] * len(tried)
    # Overdue from the first run 40 minutes after it enrolled, on every run, and its one
    # email says why.
    overdue = list(range(2700, 3 * 3600 + 1, RUN_EVERY))
    assert timeline.lines("overdue", stuck) == overdue
    assert timeline.lines("overdue_status", stuck, status="history_unreadable") == overdue
    assert [(at, m["status"], m["device_id"]) for at, m in timeline.emails()] == [
        (2700, "history_unreadable", stuck)
    ]
    assert [timeline.run_at(at).summary.needs_person for at in overdue] == [1] * len(overdue)
    # Once the other iPad's send is no longer checked, the failed read is a run's only read:
    # every read of such a run failed, which the handler ends with an error.
    for at in tried:
        s = timeline.run_at(at).summary
        assert s.history_reads == (1 if at > 900 + 30 * 60 else 2), at
    assert timeline.lines("release_deferred", stuck, reason="setup_not_finished") == []


def test_an_ipad_waiting_for_its_setup_whose_history_then_fails_is_not_hidden_by_its_wait():
    sim, timeline = world(latency=30)
    sim.add(PAD, reports_setup=False)
    sim.authenticate(PAD, 100)
    sim.complete(PAD, 200, setup=None)  # left in Setup Assistant
    sim.finish_setup(PAD, 1400)
    sim.unreadable[PAD] = 1450
    timeline.run_every(0, 4 * 3600)
    # Two reads found its setup unfinished, and a wait began; then the reads failed.
    assert timeline.lines("release_deferred", PAD, reason="setup_not_finished") == [900, 1200]
    failed = list(range(1500, 4 * 3600 + 1, RUN_EVERY))
    assert timeline.lines("release_deferred", PAD, reason="state_unavailable") == failed
    assert timeline.sends() == [] and sim.ipads[PAD].value == ""
    # The wait it had does not keep it out of overdue: 40 minutes after it enrolled it is
    # overdue on every run, and a person is told once, as unreadable.
    overdue = list(range(2700, 4 * 3600 + 1, RUN_EVERY))
    assert timeline.lines("overdue", PAD) == overdue
    assert [(at, m["status"]) for at, m in timeline.emails()] == [(2700, "history_unreadable")]
    assert [timeline.run_at(at).summary.needs_person for at in overdue] == [1] * len(overdue)
    # The wait is carried, so a read that works again does not begin another.
    assert timeline.history.seen[PAD].waiting_since == iso(900)
    sim.unreadable.clear()
    timeline.run(4 * 3600 + RUN_EVERY)
    assert [p.run for p in timeline.sends(PAD)] == [4 * 3600 + RUN_EVERY]


# A history that reads on one run and fails on the next, and carts that take every turn
# (reviewer scenarios test_flapping_read_emails and test_passed_by_not_told)


def flapping(sim: JamfSim, timeline: Timeline, pads: list[str], last: int) -> list[int]:
    """A run every RUN_EVERY through last; from the run at 3600 Jamf fails every other
    run's reads of these iPads' histories. Returns the runs whose reads failed."""
    failed = []
    for at in range(RUN_EVERY, last + 1, RUN_EVERY):
        fails = at >= 3600 and at % (2 * RUN_EVERY) == 0
        for pad in pads:
            if fails:
                sim.unreadable[pad] = 0
            else:
                sim.unreadable.pop(pad, None)
        if fails:
            failed.append(at)
        timeline.run(at)
    return failed


def test_an_ipad_whose_history_reads_on_every_other_run_is_told_of_once():
    # Left in Setup Assistant. Its status goes between waiting for its setup and unreadable,
    # run by run, for two hours: one wait, one email.
    sim, timeline = world()
    sim.add(PAD, reports_setup=False)
    sim.complete(PAD, 60, setup=None)
    last = 39 * RUN_EVERY
    failed = flapping(sim, timeline, [PAD], last)
    assert timeline.lines("overdue_status", PAD, status="history_unreadable") == failed
    assert timeline.lines("release_deferred", PAD, reason="setup_not_finished") == [
        at for at in range(900, last + 1, RUN_EVERY) if at not in failed
    ]
    assert [(at, m["status"]) for at, m in timeline.emails()] == [(3300, "held_without_enrollment")]
    # It needs a person on every run from then, whichever of the two the run found.
    told = range(3300, last + 1, RUN_EVERY)
    assert [timeline.run_at(at).summary.needs_person for at in told] == [1] * len(told)


def test_a_cart_whose_histories_read_on_every_other_run_gets_one_list_email():
    # Jamf fails every history read on every other run: twelve iPads left in Setup Assistant
    # change status together, and the list email goes out once.
    sim, timeline = world()
    cart = [str(7001 + n) for n in range(12)]
    for pad in cart:
        sim.add(pad, reports_setup=False)
        sim.complete(pad, 60, setup=None)
    failed = flapping(sim, timeline, cart, 39 * RUN_EVERY)
    assert timeline.lines("overdue_status", cart[11], status="history_unreadable") == failed
    assert [(at, m["Kind"], m["status"], m["count"]) for at, m in timeline.emails()] == [
        (3300, LIST_KIND, "held_without_enrollment", 12)
    ]


def test_an_ipad_told_of_as_unreadable_is_not_told_again_as_waiting_until_it_enrolls_again():
    sim, timeline = world()
    sim.add(PAD, reports_setup=False)
    sim.complete(PAD, 60, setup=None)
    sim.unreadable[PAD] = 0
    timeline.run_every(RUN_EVERY, 2700)
    assert [(at, m["status"]) for at, m in timeline.emails()] == [(2700, "history_unreadable")]
    # The reads work again and find its setup unfinished: a wait begins at 3000, and 40
    # minutes of it are no news to the person told at 2700.
    sim.unreadable.clear()
    timeline.run_every(3000, 6000)
    assert timeline.lines("release_deferred", PAD, reason="setup_not_finished") == list(
        range(3000, 6300, RUN_EVERY)
    )
    assert [at for at, _ in timeline.emails()] == [2700]
    # Erased and enrolled again, and left in Setup Assistant again: that is a new wait.
    sim.authenticate(PAD, 6100)
    sim.complete(PAD, 6200, setup=None)
    timeline.run_every(6300, 9900)
    assert [(at, m["status"]) for at, m in timeline.emails()] == [
        (2700, "history_unreadable"),
        (9300, "held_without_enrollment"),
    ]


def outage(timeline: Timeline, last: int, back: int, until: int) -> None:
    """Runs every RUN_EVERY through last, none until back, then again through until."""
    assert back - last > release_module.WAIT_GAP.total_seconds()
    timeline.run_every(0, last)
    timeline.run_every(back, until)


def test_an_ipad_waiting_for_its_enrollment_is_told_of_once_across_an_outage():
    # Erased, it signs in during setup at 70 and stays there: Jamf shows a blank value with
    # its old enrollment time, and the wait that began at the run at 300 is 40 minutes old at
    # 2700. Then three runs are missed: 20 minutes with no run that saw the wait.
    sim, timeline = world()
    sim.add(PAD)
    sim.authenticate(PAD, 70)
    outage(timeline, 3300, 4500, 7500)
    assert timeline.lines("release_deferred", PAD, reason="enrollment_not_complete") == [
        *range(300, 3600, RUN_EVERY),
        *range(4500, 7800, RUN_EVERY),
    ]
    # The wait started over at the first run back and is 40 minutes old again at 6900.
    shown = iso(-SIX_DAYS)
    assert [(n["enrolled"], n["told_for"]) for n in timeline.run_at(3300).summary.needing] == [
        (iso(300), shown)
    ]
    assert timeline.run_at(6600).summary.needing == []
    assert [(n["enrolled"], n["told_for"]) for n in timeline.run_at(6900).summary.needing] == [
        (iso(4500), shown)
    ]
    # One email, for the wait a person was told of: Jamf shows the same enrollment.
    assert [(at, m["device_id"], m["enrolled"]) for at, m in timeline.emails()] == [
        (2700, PAD, iso(300))
    ]


def test_a_cart_waiting_for_its_enrollments_gets_one_list_email_across_an_outage():
    sim, timeline = world()
    cart = [str(7001 + n) for n in range(12)]
    for pad in cart:
        sim.add(pad)
        sim.authenticate(pad, 70)
    outage(timeline, 3300, 4500, 7500)
    assert len(timeline.run_at(6900).summary.needing) == 12
    assert [(at, m["Kind"], m["status"], m["count"]) for at, m in timeline.emails()] == [
        (2700, LIST_KIND, "held_without_enrollment", 12)
    ]


def test_a_cart_signed_in_three_ipads_a_run_gets_three_emails_and_then_a_list_each_half_hour():
    # A cart of 30 is erased and signed in during setup three iPads every five minutes, and
    # left there: each three start their wait one run after the three before, so no run
    # ever has more than three new iPads forty minutes into a wait.
    sim, timeline = world()
    cart = [str(7001 + n) for n in range(30)]
    for n, pad in enumerate(cart):
        sim.add(pad)
        sim.authenticate(pad, 70 + RUN_EVERY * (n // 3))
    timeline.run_every(0, 2 * 3600)
    emails = timeline.emails()
    assert [(at, m["Kind"], m.get("count")) for at, m in emails] == [
        *[(2700, "shared-ipad-needs-person", None)] * 3,
        # Thirty minutes after those three, the eighteen whose wait reached forty minutes
        # since, and thirty minutes after that list the last nine.
        (2700 + 1800, LIST_KIND, 18),
        (2700 + 3600, LIST_KIND, 9),
    ]
    # Every iPad is named once, in its own email or in a list.
    named = [m["device_id"] for _at, m in emails[:3]]
    named += [i["device_id"] for _at, m in emails[3:] for i in m["ipads"]]
    assert sorted(named) == cart
    assert {m["status"] for _at, m in emails} == {"held_without_enrollment"}
    # A held iPad is in every run's needing list while it waits for its list.
    waited = timeline.run_at(2700 + RUN_EVERY).summary.needing
    assert sorted(n["device_id"] for n in waited) == cart[:6]


def test_an_ipad_in_setup_assistant_is_told_of_on_time_while_carts_take_every_send():
    # One iPad left in Setup Assistant, read at 900. Then six carts of thirty arrive fifteen
    # minutes apart and take every send of every run until 6300. The iPad enrolled before
    # them all, so each run reads it first and finds it in setup: it is never passed by for
    # the per-run limit, and a person hears of it when it has waited 40 minutes.
    sim, timeline = world()
    sim.add(PAD, reports_setup=False)
    sim.complete(PAD, 0, setup=None)
    for cart in range(6):
        for n in range(30):
            pad = str(8000 + cart * 100 + n)
            sim.add(pad)
            sim.complete(pad, 300 + cart * 900)
    timeline.run_every(RUN_EVERY, 29 * RUN_EVERY)
    full = list(range(1200, 6600, RUN_EVERY))
    assert timeline.lines("release_deferred", PAD, reason="per_run_limit") == []
    in_setup = list(range(900, 29 * RUN_EVERY + 1, RUN_EVERY))
    assert timeline.lines("release_deferred", PAD, reason="setup_not_finished") == in_setup
    assert [timeline.run_at(at).reads[0][1] for at in in_setup] == [PAD] * len(in_setup)
    assert [len(timeline.run_at(at).patches) for at in full] == [10] * len(full)
    assert [(at, m["status"], m["enrolled"]) for at, m in timeline.emails(device_id=PAD)] == [
        (3300, "held_without_enrollment", iso(900))
    ]
    # Counted as needing a person on every run from then.
    told = range(3300, 29 * RUN_EVERY + 1, RUN_EVERY)
    assert [timeline.run_at(at).summary.needs_person for at in told] == [1] * len(told)
    assert len(timeline.sends()) == 180 and timeline.sends(PAD) == []


# Randomized timelines


class Plan(NamedTuple):
    ipads: list[tuple[str, str]]  # (device id, starting value)
    events: list[tuple[int, str, str]]  # (time, authenticate or complete, device id)
    faults: dict[int, str]  # run start -> the one fault that run has
    last_run: int
    # (when Setup Assistant ends on the iPad, device id, the enrollment whose setup it is)
    setups: list[tuple[int, str, int]]


def off_the_run_second(at: int) -> int:
    """The time itself, or one second later when a run starts at that very second (so no
    verdict here turns on the quarter second Jamf adds to an enrollment time)."""
    return at + 1 if at % RUN_EVERY == 0 else at


def plan_for(seed: int) -> Plan:
    """A random two and a half hours for 1 to 12 iPads: erases that reach setup and finish, that
    never finish, that are erased again minutes later, enrollments with no erase seen, Setup
    Assistants that end seconds to 20 minutes after the enrollment or never, and isolated runs
    whose state load, send-row load or first state write fails."""
    rng = random.Random(seed)
    # Its own stream, so the erases and faults of a seed are the ones it had before setups.
    setup_rng = random.Random(f"{seed}/setup")
    ipads: list[tuple[str, str]] = []
    events: list[tuple[int, str, str]] = []
    setups: list[tuple[int, str, int]] = []

    def enrolls(at: int, device_id: str) -> None:
        events.append((at, "complete", device_id))
        if setup_rng.random() < 0.85:
            took = setup_rng.choice((SETUP_TAKES, setup_rng.randint(20, 1200)))
            setups.append((at + took, device_id, at))

    for n in range(rng.randint(1, 12)):
        device_id = str(7001 + n)
        ipads.append((device_id, RELEASED if rng.random() < 0.8 else ""))
        at = rng.randint(70, 4000)
        while at < 9000:
            at = off_the_run_second(at)
            if rng.random() < 0.12:
                enrolls(at, device_id)
            else:
                events.append((at, "authenticate", device_id))
                if rng.random() < 0.8:
                    at = off_the_run_second(at + rng.randint(120, 700))
                    enrolls(at, device_id)
            if rng.random() < 0.3:
                break
            soon, later = rng.randint(61, 900), rng.randint(900, 5000)
            at += soon if rng.random() < 0.5 else later
    last_event = max((at for at, _kind, _device_id in events), default=0)
    # Jamf shows the last setup to end by then too.
    last_event = max([last_event, *(at + JAMF_LAG for at, _device_id, _enrolled in setups)])
    faults: dict[int, str] = {}
    for at in range(0, last_event + RUN_EVERY, RUN_EVERY):
        if at - RUN_EVERY not in faults and rng.random() < 0.08:
            faults[at] = rng.choice(("load_state", "load", "state_write"))
    # 55 minutes or more of clean runs after the last event.
    return Plan(ipads, events, faults, (last_event // RUN_EVERY + 12) * RUN_EVERY, setups)


# Which iPads of a plan Jamf reports setup for: all of them, none, or about half.
KINDS = ("reports setup", "reports no setup", "mixed")


def reports_setup(seed: int, kinds: str, device_id: str) -> bool:
    """Whether Jamf reports setup for this iPad when a seed is played with these kinds."""
    assert kinds in KINDS, kinds
    if kinds == "mixed":
        return random.Random(f"{seed}/kind/{device_id}").random() < 0.5
    return kinds == "reports setup"


def play(
    seed: int, kinds: str = "reports setup", max_releases: int = MAX_RELEASES
) -> tuple[Plan, JamfSim, Timeline]:
    plan = plan_for(seed)

    def latency(device_id: str, sent: float) -> int:
        rng = random.Random(f"{seed}/{device_id}/{int(sent)}")
        return rng.choice((0, 2, 5, 6, 240, rng.randint(0, 240), rng.randint(0, 240)))

    sim, timeline = world(latency=latency, max_releases=max_releases)
    for device_id, value in plan.ipads:
        sim.add(device_id, value=value, reports_setup=reports_setup(seed, kinds, device_id))
    for at, kind, device_id in plan.events:
        if kind == "authenticate":
            sim.authenticate(device_id, at)
        else:
            sim.complete(device_id, at, setup=None)
    for at, device_id, enrolled in plan.setups:
        sim.finish_setup(device_id, at, enrolled=enrolled)
    timeline.run_every(0, plan.last_run, faults={at: [f] for at, f in plan.faults.items()})
    sim.advance(plan.last_run + RUN_EVERY)
    return plan, sim, timeline


def accept(run: Run, accepted: dict[str, set[str]]) -> None:
    """Add the dates rule 1 lets this run accept, worked out from what it could read: an
    iPad's date E joins the set at a run that loaded its state, read the iPad held with date
    E, and had E >= last_ok - ACCEPT_MARGIN, where last_ok is the stored run#last that run
    loaded, or its own start - FIRST_RUN_LOOKBACK when none was stored."""
    last_ok = parse_iso(run.last_run_before) if run.last_run_before else None
    last_ok = last_ok or moment(run.at) - FIRST_RUN_LOOKBACK
    if "load_state" not in run.faults:
        for device_id, enrolled in run.held.items():
            if enrolled >= last_ok - ACCEPT_MARGIN:
                accepted[device_id].add(iso(enrolled))


def setup_ended_by(plan: Plan, device_id: str, by: float) -> float | None:
    """When Setup Assistant ended on the iPad for the enrollment that is its last setup start
    at this time, or None: it has not ended by then, or the iPad signed in during setup
    after that enrollment."""
    starts = [(at, kind) for at, kind, d in plan.events if d == device_id and at <= by]
    if not starts or starts[-1][1] != "complete":
        return None
    enrolled = starts[-1][0]
    ends = [end for end, d, of in plan.setups if d == device_id and of == enrolled and end <= by]
    return min(ends, default=None)


def turn_problems(
    plan: Plan, sim: JamfSim, timeline: Timeline, reached: Counter[str] | None = None
) -> list[str]:
    """The invariants of a played timeline that are about whose send comes first and who
    is told of a wait, at any per-run limit."""
    reached = Counter() if reached is None else reached
    problems: list[str] = []
    accepted: dict[str, set[str]] = defaultdict(set)
    settle = SETTLE_AFTER_SETUP.total_seconds()

    def setup_over(run: Run, device_id: str) -> float | None:
        """When the setup of the enrollment this run read for a held iPad ended, when the
        job could accept that enrollment and Jamf did not report the iPad in setup."""
        ipad, read = sim.ipads[device_id], run.held[device_id]
        ended = setup_ended_by(plan, device_id, run.at)
        if ended is None or iso(read) not in accepted[device_id]:
            return None
        enrolled = sim.last_event(device_id, "complete", run.at)
        if enrolled is None or read != moment(enrolled) + FRACTION:
            return None
        if ipad.reports_setup and not run.configured[device_id]:
            return None
        return ended

    def sent_for(run: Run, device_id: str) -> bool:
        read = run.held[device_id]
        return any(p.run < run.at and p.enrolled == read for p in timeline.sends(device_id))

    def ready(run: Run, device_id: str) -> bool:
        """An iPad this run could send: held with an accepted enrollment ten minutes old,
        its setup ended SETTLE_AFTER_SETUP before the run, never sent for that enrollment,
        and with no setup start before the next run."""
        ended = setup_over(run, device_id)
        return (
            ended is not None
            and ended + settle <= run.at
            and moment(run.at) - run.held[device_id] >= RELEASE_AFTER
            and not sent_for(run, device_id)
            and setup_ended_by(plan, device_id, run.at + RUN_EVERY) == ended
        )

    for run in timeline.runs:
        accept(run, accepted)
        sending = {p.device_id for p in run.patches}
        # (m) No iPad is sent while one that enrolled before it, never sent and ready, is
        # left unsent: whatever the per-run limit, a release never goes ahead of the
        # release of an iPad that enrolled earlier and is ready.
        waiting = [d for d in run.held if d not in sending and ready(run, d)]
        reached["ready and not sent"] += len(waiting)
        if not run.faults:
            for device_id in sending & set(run.held):
                ahead = [d for d in waiting if run.held[d] < run.held[device_id]]
                if ahead:
                    problems.append(
                        f"(m) run {run.at}: iPad {device_id} sent before {ahead}, ready and "
                        "enrolled earlier"
                    )
                if any(run.held[d] > run.held[device_id] for d in waiting):
                    reached["sent before a ready iPad enrolled later"] += 1
        # (n) No wait email names an iPad whose setup had ended when the run started: such
        # an iPad waits for a send or for SETTLE_AFTER_SETUP, and for no enrollment.
        for message in run.emails:
            if message.get("status") != "held_without_enrollment":
                continue
            named = [i["device_id"] for i in message.get("ipads", [message])]
            for device_id in named:
                ended = setup_over(run, device_id) if device_id in run.held else None
                if ended is not None:
                    problems.append(
                        f"(n) run {run.at}: iPad {device_id} told of as waiting for its "
                        f"enrollment, its setup ended at {ended}"
                    )
                reached["told of as waiting for its enrollment"] += 1
    return problems


def timeline_problems(
    seed: int, kinds: str = "reports setup", reached: Counter[str] | None = None
) -> list[str]:
    """Play one random timeline and list every invariant it breaks.

    Args:
        reached: Counts, when given, how often the timeline reached each rule the invariants
            are about.
    """
    plan, sim, timeline = play(seed, kinds)
    reached = Counter() if reached is None else reached
    problems: list[str] = turn_problems(plan, sim, timeline, reached)
    clean = {run.at for run in timeline.runs if not run.faults}
    # The dates rule 1 lets the job accept (accept). "seen.enrolled == E already" is
    # membership from an earlier run.
    accepted: dict[str, set[str]] = defaultdict(set)
    for run in timeline.runs:
        now = moment(run.at)
        accept(run, accepted)
        if len(run.patches) > MAX_RELEASES:
            problems.append(f"run {run.at}: {len(run.patches)} releases, over the per-run limit")
        # (k) A run reads a management history once at most, and only to some end: of an
        # iPad it sends, of one it logs a deferral for, or of one sent in the last
        # TRACK_FOR, to check where that send landed.
        read_ids = [device_id for _at, device_id, _count in run.reads]
        if len(read_ids) != len(set(read_ids)):
            problems.append(f"(k) run {run.at}: a management history read twice")
        used = {p.device_id for p in run.patches} | {
            line["device_id"] for line in run.lines if line.get("event") == "release_deferred"
        }
        for device_id in set(read_ids) - used:
            since = run.at - TRACK_FOR.total_seconds()
            if not any(since <= p.run < run.at for p in timeline.sends(device_id)):
                problems.append(f"(k) run {run.at}, iPad {device_id}: its history read for nothing")
        for patch in run.patches:
            who = f"run {run.at}, iPad {patch.device_id}"
            ipad = sim.ipads[patch.device_id]
            # E is the date Jamf reported when this run read its hold group. It is the date
            # Jamf holds at the send too, unless an enrollment finished in the seconds between
            # the run's read and its send; the contract admits that one (Residual), and (d)
            # below then demands its released_early line.
            read = run.held.get(patch.device_id)
            if read is None:
                problems.append(f"{who}: sent to an iPad this run did not read as held")
                continue
            # (a) Sent no sooner than E + ten minutes. Checked against the run's start, which
            # is the contract's clock (rule 3: due at now - E >= release_after) and is never
            # later than the send.
            if now - read < RELEASE_AFTER:
                problems.append(f"(a) {who}: sent {now - read} after its enrollment finished")
            # Contract rules 1 and 2: a release goes to an iPad only when E was accepted as
            # above, and the stored seen row the run loaded does not already hold
            # released_for == E.
            if iso(read) not in accepted[patch.device_id]:
                problems.append(f"(rules 1 and 2) {who}: no run could accept {iso(read)}")
            seen = run.seen_before.get(patch.device_id)
            if seen is not None and seen.released_for == iso(read):
                problems.append(f"(rules 1 and 2) {who}: {iso(read)} was already released")
            # (b) No release goes out on a date older than the iPad's newest sign-in during
            # setup: an erased iPad shows the date of the enrollment before, a blank value,
            # and until it enrolls a management history as the setup start left it. The one
            # way left is an enrollment that finished inside this run, after its read of the
            # hold group, which is the business of (d).
            setup = sim.last_event(patch.device_id, "authenticate", patch.sent)
            enrolled_in_run = any(
                kind == "complete" and run.at < at <= patch.sent for at, kind in ipad.events
            )
            if setup is not None and read < moment(setup) and not enrolled_in_run:
                problems.append(f"(b) {who}: sent on a date older than its sign-in during setup")
            # (i) A release goes only to an iPad whose management history this run read
            # before the send: more commands than a setup start leaves, and no fewer than
            # the count an earlier run stored for that date, if one did.
            marked = seen is not None and seen.enrolled == iso(read) and seen.history_mark != ""
            if patch.checked is None or patch.checked[0] < run.at:
                problems.append(f"(i) {who}: sent with no read of its management history")
            elif patch.checked[1] <= 1:
                problems.append(f"(i) {who}: sent with the history a setup start leaves")
            elif marked and patch.checked[1] < int(seen.history_mark):
                problems.append(f"(i) {who}: sent with fewer commands than were stored")
            # (e) No release is sent while setup is unfinished, on any model: when the write
            # is sent, Setup Assistant has ended on the iPad since its last setup start (a
            # sign-in or an enrollment empties the history, so an end before it is gone).
            if patch.setup_ended is None:
                problems.append(f"(e) {who}: sent with its setup unfinished")
            # (f) And every send is at least SETTLE_AFTER_SETUP after that end of setup.
            elif moment(patch.sent) - moment(patch.setup_ended) < SETTLE_AFTER_SETUP:
                problems.append(
                    f"(f) {who}: sent {patch.sent - patch.setup_ended} s after its setup ended"
                )
            # (l) Nor to an iPad Jamf reports awaiting configuration: not as the run read it,
            # and not when the write was sent.
            if ipad.reports_setup and not run.configured[patch.device_id]:
                problems.append(f"(l) {who}: sent although the run read it awaiting configuration")
            if patch.awaiting:
                problems.append(f"(l) {who}: sent while awaiting configuration")
            reached["released" if ipad.reports_setup else "released, no setup reported"] += 1
        # (j) No release says how its setup was told, and none is counted apart: every model
        # is released on the same rule.
        for line in run.lines:
            if "setup_signal" in line:
                problems.append(f"(j) run {run.at}, iPad {line['device_id']}: setup_signal")
        if "SetupUnreported" in run.summary.counts():
            problems.append(f"(j) run {run.at}: counts SetupUnreported")
        for line in run.lines:
            if line.get("event") == "setup_restarted":
                reached["restart told by " + line["signal"]] += 1
            elif line.get("event") == "release_deferred":
                reached["deferred " + line["reason"]] += 1
    for device_id, ipad in sim.ipads.items():
        patch = ipad.written_by
        released = ipad.value == RELEASED and patch is not None
        last_at, last_kind = ipad.events[-1] if ipad.events else (None, None)
        enrolled_last = max((at for at, kind in ipad.events if kind == "complete"), default=None)
        left_in_setup = last_kind == "complete" and not ipad.setup_ended
        if left_in_setup and released and moment(patch.sent) >= ipad.enrolled:
            # (g) An iPad left in Setup Assistant, on any model, is Released only by a write
            # sent before that enrollment finished and landed after it, which is the business
            # of (d).
            problems.append(f"(g) iPad {device_id}: Released while left in Setup Assistant")
        # (c) An iPad is released within 10 minutes of the moment it can be, when every run
        # in those 10 minutes was clean: on the first run after that moment, or with at most
        # 12 iPads and 10 sends a run on the one after it. That moment is SETTLE_AFTER_SETUP
        # after its setup
        # ended and ten minutes after its last enrollment, with no sign-in since. A release
        # sent before the enrollment finished that landed after it counts here, and is the
        # business of (d).
        ready = None
        if last_kind in ("complete", "finish_setup") and ipad.setup_ended:
            ready = max(
                ipad.setup_ended[-1] + SETTLE_AFTER_SETUP.total_seconds(),
                enrolled_last + RELEASE_AFTER.total_seconds(),
            )
        if ready is not None:
            first, by = -(-int(ready) // RUN_EVERY) * RUN_EVERY, int(ready) + 10 * 60
            runs = range(first, by + 1, RUN_EVERY)
            if all(at in clean for at in runs) and not (released and patch.sent <= by):
                problems.append(f"(c) iPad {device_id}: ready at {ready}, never released")
            else:
                reached["ready and released"] += 1
        # (d) A Released value in effect at the end has a released_early line, from the run
        # that sent it or a later one, when it was sent before the final enrollment date + ten
        # minutes, or when the iPad signed in during setup after the run that sent it started
        # and before it landed, and never enrolled after. Rule 5 can only do that for a send
        # it tracked, so this holds when the sending run was clean and a clean run started
        # after the landing while the send was under 25 minutes old (TRACK_FOR is 30).
        if not released:
            continue
        early = moment(patch.run) < ipad.enrolled + RELEASE_AFTER
        at_setup_start = last_kind == "authenticate" and patch.run < last_at <= patch.lands
        if early or at_setup_start:
            tracked = patch.run in clean
            could_see = [at for at in clean if patch.lands <= at <= patch.run + 25 * 60]
            logged = [at for at in timeline.lines("released_early", device_id) if at >= patch.run]
            if tracked and could_see:
                reached["released early" if early else "released at a setup start"] += 1
            if tracked and could_see and not logged:
                problems.append(
                    f"(d) iPad {device_id}: Released by a write sent at {patch.run}, enrollment "
                    f"finished {iso(ipad.enrolled)}, and no released_early line"
                )
    for run in timeline.runs:
        for line in run.lines:
            if line.get("event") != "released_early":
                continue
            # (h) No false alarm: every released_early line names a send that a sign-in or an
            # enrollment overlapped, between the start of the run that sent it and its landing.
            # Not asserted when a later release to the iPad was sent by a run whose state write
            # failed: that send is not tracked (rule 6), so the one before it is still judged,
            # against the enrollment the later one was for.
            device_id, sent_at = line["device_id"], parse_iso(line["sent_at"])
            sends = timeline.sends(device_id)
            overlapped = any(
                patch.run < at <= patch.lands
                for patch in sends
                if moment(patch.run) == sent_at
                for at, kind in sim.ipads[device_id].events
                if kind != "finish_setup"
            )
            untracked = any(moment(p.run) > sent_at and p.run not in clean for p in sends)
            if not overlapped and not untracked:
                problems.append(f"(h) run {run.at}, iPad {device_id}: released_early for no setup")
    return problems + timeline.rule_breaks


SEEDS = range(300)


def test_random_plans_cover_the_cases_that_matter():
    # About the generator, not the job: the 300 timelines hold the shapes the invariants need.
    plans = [plan_for(seed) for seed in SEEDS]
    assert {len(plan.ipads) for plan in plans} == set(range(1, 13))
    assert {f for plan in plans for f in plan.faults.values()} == {
        "load_state",
        "load",
        "state_write",
    }
    times = [at for plan in plans for at, _kind, _device_id in plan.events]
    assert all(at % RUN_EVERY for at in times)
    # Events in the first seconds of a run, while it may still be sending.
    assert sum(at % RUN_EVERY < 50 for at in times) >= 100
    erased_again_soon = never_finished = 0
    for plan in plans:
        by_ipad: dict[str, list[tuple[int, str]]] = defaultdict(list)
        for at, kind, device_id in plan.events:
            by_ipad[device_id].append((at, kind))
        for events in by_ipad.values():
            assert events == sorted(events) and len({at for at, _kind in events}) == len(events)
            erased_again_soon += sum(
                a[1] == "complete" and b[1] == "authenticate" and b[0] - a[0] < 900
                for a, b in itertools.pairwise(events)
            )
            never_finished += events[-1][1] == "authenticate"
    assert erased_again_soon >= 100 and never_finished >= 100
    # Setups that end, that end so late that the release waits for them past its ten minutes,
    # that never end (an enrollment with no end of setup after it), and that the iPad is
    # erased out of before they end.
    enrollments = sum(kind == "complete" for plan in plans for _at, kind, _id in plan.events)
    ended, cut_short = [], 0
    for plan in plans:
        for end, dev, enrolled in plan.setups:
            erased = any(d == dev and enrolled < at <= end for at, _kind, d in plan.events)
            cut_short += erased
            if not erased:
                ended.append(end - enrolled)
    assert len(ended) >= 2500 and enrollments - len(ended) >= 800 and cut_short >= 300
    settle = SETTLE_AFTER_SETUP.total_seconds()
    assert sum(took + settle > RELEASE_AFTER.total_seconds() for took in ended) >= 800


# How often the 300 timelines of each kind must reach a rule for its invariant to mean something
# (each is under what the seeds reach today).
REACH = {
    "reports setup": {
        "ready and released": 1000,
        "released": 1500,
        "restart told by history": 2,
        "deferred enrollment_not_complete": 10000,
        "deferred setup_not_finished": 5000,
        "released early": 2,
    },
    "reports no setup": {
        "ready and released": 1000,
        "released, no setup reported": 1500,
        "restart told by history": 15,
        "deferred enrollment_not_complete": 10000,
        "deferred setup_not_finished": 5000,
        "released early": 2,
        "released at a setup start": 1,
    },
    "mixed": {
        "ready and released": 1000,
        "released": 700,
        "released, no setup reported": 700,
        "restart told by history": 8,
        "deferred setup_not_finished": 5000,
        "released early": 2,
        "released at a setup start": 1,
    },
}


# The per-run limits the order of the sends and the wait emails are checked at. For each, how
# often the 300 timelines must have a run that sends one iPad and leaves a ready one that
# enrolled later, and how many times a run must leave a ready iPad unsent (each is under
# what the seeds reach today: 68 and 137, 394 and 598, none and 33564). With no send at
# all every ready iPad stays held, so every wait email is one invariant (n) is about.
SMALL_LIMITS = {2: (50, 100), 1: (300, 500), 0: (0, 30000)}


@pytest.mark.parametrize("kinds", KINDS)
@pytest.mark.parametrize("max_releases", SMALL_LIMITS)
def test_property_random_timelines_send_the_oldest_ready_first_at_a_small_limit(
    kinds, max_releases
):
    # At ten sends a run, a timeline of 12 iPads never has to choose. At two and at one it
    # does: the order of the sends, and who is told of a wait. At none, every iPad stays
    # held however long its setup has been over.
    failing = {}
    reached: Counter[str] = Counter()
    for seed in SEEDS:
        plan, sim, timeline = play(seed, kinds, max_releases)
        problems = turn_problems(plan, sim, timeline, reached)
        over = [run.at for run in timeline.runs if len(run.patches) > max_releases]
        problems += [f"run {at}: over the per-run limit" for at in over]
        if problems:
            failing[seed] = problems
    report = [f"{len(failing)} of {len(SEEDS)} seeded timelines break an invariant"]
    for seed, problems in list(failing.items())[:3]:
        report.append(f"seed {seed}: {len(problems)} problem(s)")
        report.extend(f"  {problem}" for problem in problems[:4])
    assert not failing, "\n".join(report)
    chose, unsent = SMALL_LIMITS[max_releases]
    assert reached["sent before a ready iPad enrolled later"] >= chose, dict(reached)
    assert reached["ready and not sent"] >= unsent, dict(reached)
    assert reached["told of as waiting for its enrollment"] >= 300, dict(reached)


@pytest.mark.parametrize("kinds", KINDS)
def test_property_random_timelines_keep_the_release_invariants(kinds):
    failing = {}
    reached: Counter[str] = Counter()
    for seed in SEEDS:
        problems = timeline_problems(seed, kinds, reached)
        if problems:
            failing[seed] = problems
    report = [f"{len(failing)} of {len(SEEDS)} seeded timelines break an invariant"]
    for seed, problems in list(failing.items())[:3]:
        report.append(f"seed {seed}: {len(problems)} problem(s)")
        report.extend(f"  {problem}" for problem in problems[:4])
    assert not failing, "\n".join(report)
    short = {rule: reached[rule] for rule, least in REACH[kinds].items() if reached[rule] < least}
    assert not short, (short, dict(reached))


# Turn order under the per-run limit


@pytest.mark.parametrize("reports", [True, False])
def test_an_ipad_whose_setup_ends_late_goes_before_the_carts_enrolled_after_it(reports):
    # One iPad enrolls at 0 and its Setup Assistant ends at 700, so the first read of its
    # management history (the run at 900) finds its setup finished 200 s ago: too soon. Carts
    # of thirty then enroll at 300, 1200 and 2100 and are ready at their first read. The iPad
    # is ready from 1000, before every cart but the first, and enrolled before all of them.
    sim, timeline = world()
    sim.add(PAD, reports_setup=reports)
    sim.complete(PAD, 0, setup=700)
    carts = {at: [str(8000 + at + n) for n in range(30)] for at in (300, 1200, 2100)}
    for at, cart in carts.items():
        for pad in cart:
            sim.add(pad)
            sim.complete(pad, at)
    timeline.run_every(0, 2 * 3600)

    first: dict[str, float] = {}
    for p in timeline.sends():
        first.setdefault(p.device_id, p.run)
    assert ready_at(sim, PAD, 0) == 1000
    # Sent on the first run it is ready, ahead of the twenty of the first cart still held.
    assert first[PAD] == 1200
    assert timeline.run_at(1200).patches[0].device_id == PAD
    assert [p.device_id for p in timeline.sends(PAD)] == [PAD]
    # No iPad of a cart enrolled after it was sent before it.
    later = [pad for at, cart in carts.items() if at > 0 for pad in cart]
    assert sorted(first[pad] for pad in carts[1200] + carts[2100])[0] > first[PAD]
    assert sorted(first, key=int) == sorted([PAD, *later], key=int)
    # It waited for its turn and for nothing else, so no person is told of it; the carts
    # wait for turns too.
    assert timeline.emails() == []
    assert timeline.lines("release_deferred", PAD, reason="setup_not_finished") == [900]
