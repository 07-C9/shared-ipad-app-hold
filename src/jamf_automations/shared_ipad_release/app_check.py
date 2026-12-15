# ABOUTME: Release job app check: follows each iPad the job released until Jamf shows every app
# ABOUTME: it sent installed, or gives it the needs-a-person status apps_missing for one email.
from __future__ import annotations

import json
import re
from collections.abc import Callable, Collection
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, NamedTuple, Protocol
from urllib.parse import urlencode

from jamf_automations.jamf import TIMEOUT_SECONDS, HttpError, Transport
from jamf_automations.shared_ipad_release.history import TTL_DAYS, DynamoHistory, HistoryError
from jamf_automations.shared_ipad_release.release import (
    _ASSET_TAG,
    _SERIAL,
    LAST_EPOCH_MS,
    MAX_UNANSWERED_READS,
    PAGE_SIZE,
    RELEASED,
    JamfError,
    Summary,
    _iso,
    _parse_enrolled,
    _parse_iso,
    _release_value,
    _shaped,
    read_command_lists,
    sign_in_refused,
    unanswered_read,
)

# The expected app set: the job's API role holds Read Mobile Devices, Update Mobile Devices
# and Read Mobile Device Extension Attributes (README, Jamf API client). It can't read app
# records (Read Mobile Device Apps) or the Pro API command list (View MDM command
# information). Jamf's privilege map (developer.jamf.com/
# jamf-pro/docs/classic-api-minimum-required-privileges-and-endpoint-mapping)
# gives "/mobiledevicehistory/... | GET | Read - Mobile Devices", and the Pro API reference gives
# "Read Mobile Devices" for GET /v2/mobile-devices/detail, whose APPLICATIONS items carry
# identifier, name, version, shortVersion, managementStatus. Apps can differ by site or
# building (app records scoped to different groups), so no fixed list or fleet-wide set fits.
# So the expected set for one iPad is the apps Jamf sent it an Install App command for since its
# enrollment, from its own management history, and "installed" is its inventory's managed apps
# with a version. An app Jamf never sends a command for is not seen.
#
# managementStatus values Jamf sent (read across a fleet): Managed, Unmanaged, Installing,
# ManagedButUninstalled. Only Managed counts as installed. An app shown Installing or
# ManagedButUninstalled, or not listed, is not installed as far as the list says, and the list
# is only as new as its last refresh (LIST_SETTLE): the iPad waits until APP_CHECK_FOR, and then
# needs a person on a list taken after the apps had that long to install (a failed or pending
# command, or none sent, needs a person without a list).

# How long after the job confirmed a release it waits for every app. A clean release installed
# all 14 apps within a few minutes on test iPads, and a slow cart's downloads take longer;
# an hour leaves room for both.
APP_CHECK_FOR = timedelta(minutes=60)
# An Install App command Jamf reports failed this long ago, with no later command for that app,
# needs a person before the hour is up: Jamf did not retry 9 failed commands.
FAILED_FOR = timedelta(minutes=10)
# An iPad stays tracked this long, so a needs-a-person message that could not be sent is made
# again on a later run (notify.py sends each status once per enrollment), and an iPad never
# decided in that time is reported as a failed check.
KEEP_FOR = timedelta(hours=3)
# Jamf takes one Installed App List about 2.5 minutes after an iPad's installs and the next full
# inventory about a day later (as measured on released iPads). So a list says an app is missing
# only when it was taken after the apps had as long to install as this check allows:
# LIST_SETTLE after the last Install App command completed. An earlier list that is still short
# decides nothing.
LIST_SETTLE = APP_CHECK_FOR
# Jamf's own list commands, the ones that refresh the app list it shows.
_LIST_COMMANDS = frozenset({"Installed App List", "Update Inventory"})
# An iPad with no verdict at APP_CHECK_FOR, because no list taken after LIST_SETTLE has shown
# its apps, stays tracked (state "unconfirmed"), read this often, until the daily update is
# due and a day has passed with room to spare.
UNCONFIRMED_READ_EVERY = timedelta(minutes=60)
UNCONFIRMED_KEEP_FOR = timedelta(hours=26)
# An iPad's management history is first read this long after the run that confirmed its
# release, never on that run. A read before then can only say "waiting": Jamf has just sent the
# apps, a failed command does not count until it is FAILED_FOR old, and complete needs an app
# list taken after the installs finished (about 2.5 minutes after them). So the first read comes
# at the earliest of the check's own deadlines, FAILED_FOR, and no new number is added. The
# detail query still covers the iPad from its first run (one call for each PAGE_SIZE iPads).
FIRST_READ_AFTER = FAILED_FOR
# Management history is read one iPad per call (no batched form), least recently read first.
# A run reads every tracked iPad whose first read is due for as long as a Jamf call still fits
# the run's Jamf deadline (fits(TIMEOUT_SECONDS)); the rest are first in the next run. A fixed
# few a run would fall behind a cart: ten releases a run each need several reads before the
# inventory shows their apps.
#
# The tracked list holds APPS_MAX iPads at most, and is read PAGE_SIZE at a time in one detail
# query per page. An iPad with no verdict stays tracked up to UNCONFIRMED_KEEP_FOR, so the list
# has room for about thirteen carts of 30 released within that time. Past that the iPads a person
# was already told of go first, then the ones tracked longest; each is logged
# (app_check_dropped, too_many) and counted AppCheckSkipped. Nothing was read wrong, so the run
# does not fail for it. A row is about 90 bytes, so the stored list stays far under DynamoDB's
# 400 KB item limit.
APPS_MAX = 4 * PAGE_SIZE
# The tracked list shares the release history table under its own key, never a Jamf id.
APPS_KEY = "appcheck#ipads"
STATUS = "apps_missing"
APP_COUNT_NAMES = ("AppsMissing", "AppCheckFailed", "AppCheckSkipped")
_INSTALL = "Install App - "
_DIGITS = re.compile(r"[0-9]+", re.ASCII)
_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", re.ASCII)
_STATES = frozenset({"", "missing", "unconfirmed", "finished"})
# Why a stored list could not be loaded when DynamoDB returned it: some part has the wrong
# shape.
MALFORMED = "malformed_list"
# App record names as Jamf lists them (for example "Google Docs: Sync, Edit, Share (Push)" and
# "EV3 Classroom LEGO® Education (Push)"). A name of any other shape is never put in an email.
_APP_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9 .,:;&'()+!/®™-]{0,79}")

Log = Callable[[dict[str, Any]], None]


class CommandTimeError(JamfError):
    """An Install App command in an iPad's management history carries a time that is no time.
    Jamf keeps the command, so every later read of that history fails the same way."""


class AppTrack(NamedTuple):
    """One released iPad the app check follows."""

    device_id: str  # the Jamf id
    enrolled: str  # the enrollment the release was for (UTC, ISO)
    since: str  # the run that confirmed the release (UTC, ISO)
    last_read: str  # the last run that read its management history, or ""
    # "" while undecided, "missing" once it needed a person, "unconfirmed" once APP_CHECK_FOR
    # passed with no list that settles it, "finished" once the check of it is over and the
    # release run still reports it
    state: str


class AppStore(Protocol):
    """Where the app check keeps the iPads it follows."""

    def load_apps(self) -> tuple[AppTrack, ...]:
        """The tracked iPads.

        Raises:
            HistoryError: The store could not be read.
        """
        ...

    def save_apps(self, items: Collection[AppTrack]) -> None:
        """Store the tracked iPads whole, in place of the earlier list.

        Raises:
            ValueError: An entry has the wrong shape, or there are more than APPS_MAX.
            HistoryError: The store refused the write.
        """
        ...


def _is_track(row: Any) -> bool:
    return (
        isinstance(row, list | tuple)
        and len(row) == 5
        and all(isinstance(x, str) for x in row)
        and _DIGITS.fullmatch(row[0]) is not None
        and _TIME.fullmatch(row[1]) is not None
        and _TIME.fullmatch(row[2]) is not None
        and (row[3] == "" or _TIME.fullmatch(row[3]) is not None)
        and row[4] in _STATES
    )


class DynamoAppStore:
    """The tracked list as one row of the release history table: one BatchGetItem to read, one
    PutItem to write, the table's TTL on it, through DynamoHistory's own calls and budget."""

    def __init__(self, history: DynamoHistory) -> None:
        """Args:
        history: The release job's history store, whose client, table and time budget it uses.
        """
        self._history = history

    def load_apps(self) -> tuple[AppTrack, ...]:
        """Read the tracked list.

        Returns:
            The entries; empty when there is no row.

        Raises:
            HistoryError: As DynamoHistory.load; or malformed_list when any part of the row has
                the wrong shape. Read as empty, the next save would put a list without the
                iPads the row held in its place.
        """
        for item in self._history._batch_get([APPS_KEY]):
            try:
                text = item["ipads"]["S"]
                rows = json.loads(text) if isinstance(text, str) else None
            except (KeyError, TypeError, ValueError, RecursionError):
                rows = None
            if not isinstance(rows, list) or len(rows) > APPS_MAX:
                raise HistoryError(MALFORMED)
            if not all(_is_track(r) for r in rows):
                raise HistoryError(MALFORMED)
            return tuple(AppTrack(*r) for r in rows)
        return ()

    def save_apps(self, items: Collection[AppTrack]) -> None:
        """Write the tracked list whole.

        Args:
            items: Every entry to keep; empty clears the list.

        Raises:
            ValueError: An entry has the wrong shape, or there are more than APPS_MAX.
            HistoryError: As DynamoHistory.record.
        """
        rows = [list(t) for t in items]
        if len(rows) > APPS_MAX or not all(_is_track(r) for r in rows):
            raise ValueError("bad app check entries")
        self._history._put(
            {
                "device_id": {"S": APPS_KEY},
                "ipads": {"S": json.dumps(rows, separators=(",", ":"))},
                "expires": {"N": str(int(self._history._epoch()) + TTL_DAYS * 86400)},
            }
        )


@dataclass
class AppCounts:
    """One run's app check counts, added to the run's metrics line."""

    apps_missing: int = 0
    app_check_failed: int = 0
    app_check_skipped: int = 0  # iPads dropped unchecked: more than APPS_MAX were tracked

    def counts(self) -> dict[str, int]:
        """The counts keyed by APP_COUNT_NAMES, in that order."""
        values = (self.apps_missing, self.app_check_failed, self.app_check_skipped)
        return dict(zip(APP_COUNT_NAMES, values, strict=True))


class AppRead(NamedTuple):
    """What the detail query gives for one tracked iPad."""

    enrolled: str | None
    released: bool
    installed: int
    serial: str | None
    asset_tag: str | None


class Commands(NamedTuple):
    """One iPad's Install App commands since its enrollment, by app, newest command only."""

    expected: tuple[str, ...]  # every app sent, sorted
    failed: dict[str, datetime]  # app -> when its newest command failed
    pending: tuple[str, ...]  # apps whose newest command is pending
    last_install: datetime | None = None  # when the newest Install App command completed
    list_at: datetime | None = None  # when the newest Installed App List or Update Inventory did


def _detail_query(ids: list[str]) -> str:
    return urlencode(
        [
            ("section", "GENERAL"),
            ("section", "HARDWARE"),
            ("section", "EXTENSION_ATTRIBUTES"),
            ("section", "APPLICATIONS"),
            # The release job's own tracked-send read uses this filter form (release.py).
            ("filter", f"mobileDeviceId=in=({','.join(ids)})"),
            ("page", "0"),
            ("page-size", str(PAGE_SIZE)),
            ("sort", "mobileDeviceId:asc"),
        ]
    )


def _installed(apps: Any) -> int:
    if not isinstance(apps, list):
        return 0
    return sum(
        1
        for a in apps
        if isinstance(a, dict)
        and a.get("managementStatus") == "Managed"
        and any(isinstance(a.get(k), str) and a.get(k) for k in ("version", "shortVersion"))
    )


def read_apps(transport: Transport, ids: list[str], ea_name: str) -> dict[str, AppRead]:
    """Read the tracked iPads, PAGE_SIZE to a detail query.

    Args:
        transport: Sends the request and returns parsed JSON.
        ids: Jamf ids (digits), 1 to APPS_MAX, read PAGE_SIZE to a call.
        ea_name: The release EA's name.

    Returns:
        By Jamf id, each iPad Jamf returned; one it no longer lists is left out.

    Raises:
        ValueError: Bad ids.
        JamfError: A 404, an empty body or a reply that is not a device list.
        HttpError: Jamf can't be reached or refuses.
    """
    if not 0 < len(ids) <= APPS_MAX or not all(_DIGITS.fullmatch(d) for d in ids):
        raise ValueError("app check ids must be 1 to APPS_MAX Jamf ids (digits)")
    found: dict[str, AppRead] = {}
    for start in range(0, len(ids), PAGE_SIZE):
        found.update(_read_apps_page(transport, ids[start : start + PAGE_SIZE], ea_name))
    return found


def _read_apps_page(transport: Transport, ids: list[str], ea_name: str) -> dict[str, AppRead]:
    data = transport("GET", f"/api/v2/mobile-devices/detail?{_detail_query(ids)}")
    results = data.get("results") if isinstance(data, dict) else None
    if not isinstance(results, list):
        raise JamfError("GET /api/v2/mobile-devices/detail returned no device list")
    found: dict[str, AppRead] = {}
    for rec in results:
        if not isinstance(rec, dict):
            continue
        device_id = str(rec.get("mobileDeviceId") or "")
        if device_id not in ids:
            continue
        general = rec.get("general") if isinstance(rec.get("general"), dict) else {}
        hardware = rec.get("hardware") if isinstance(rec.get("hardware"), dict) else {}
        enrolled = _parse_enrolled(general.get("lastEnrolledDate"))
        found[device_id] = AppRead(
            enrolled=_iso(enrolled) if enrolled else None,
            released=_release_value(rec, "", ea_name) == (RELEASED,),
            installed=_installed(rec.get("applications")),
            serial=_shaped(hardware.get("serialNumber"), _SERIAL),
            asset_tag=_shaped(general.get("assetTag"), _ASSET_TAG),
        )
    return found


def read_commands(transport: Transport, device_id: str, enrolled: datetime) -> Commands:
    """Read one iPad's Install App commands since enrolled from its management history.

    The Classic API lists each command under completed, pending or failed, with a time in epoch
    milliseconds (date_time_completed_epoch, date_time_issued_epoch, date_time_failed_epoch).

    Args:
        transport: Sends the request and returns parsed JSON.
        device_id: The Jamf id (digits).
        enrolled: The enrollment the release was for; older commands are a past enrollment's.

    Returns:
        The apps sent since enrolled, by app name, each judged by its newest command. A pending
        command with no time counts, since Jamf clears pending commands at re-enrollment. A
        time that is no number, a bool included, is no time.

    Raises:
        ValueError: A bad id.
        CommandTimeError: An Install App command's time is a number that is not a time (not
            finite, negative, or past the year 2100).
        JamfError: A 404, an empty body or a reply of another shape.
        HttpError: Jamf can't be reached or refuses.
    """
    lists = read_command_lists(transport, device_id)
    floor = enrolled.timestamp() * 1000
    newest: dict[str, tuple[float, str]] = {}
    keys = {
        "completed": "date_time_completed_epoch",
        "pending": "date_time_issued_epoch",
        "failed": "date_time_failed_epoch",
    }
    for state, key in keys.items():
        for c in lists[state]:
            name = c.get("name") if isinstance(c, dict) else None
            if not isinstance(name, str) or not name.startswith(_INSTALL):
                continue
            app = name[len(_INSTALL) :]
            raw = c.get(key)
            when = float(raw) if _number(raw) else None
            if when is not None and not 0 <= when <= LAST_EPOCH_MS:
                raise CommandTimeError(
                    "GET mobiledevicehistory returned a command time that is no time"
                )
            if when is None and state != "pending":
                continue
            if when is not None and when < floor:
                continue
            at = when if when is not None else float("inf")
            if app not in newest or at >= newest[app][0]:
                newest[app] = (at, state)
    failed = {
        a: datetime.fromtimestamp(at / 1000, UTC) for a, (at, s) in newest.items() if s == "failed"
    }
    pending = tuple(sorted(a for a, (_at, s) in newest.items() if s == "pending"))
    last_install = list_at = None
    for c in lists["completed"]:
        raw = c.get("date_time_completed_epoch") if isinstance(c, dict) else None
        name = c.get("name") if isinstance(c, dict) else None
        if not _number(raw) or not isinstance(name, str):
            continue
        when = float(raw)
        if not floor <= when <= LAST_EPOCH_MS:
            continue  # an earlier enrollment's command, or a time that is no time
        if name.startswith(_INSTALL):
            last_install = max(last_install or when, when)
        elif name in _LIST_COMMANDS:
            list_at = max(list_at or when, when)
    return Commands(
        tuple(sorted(newest)),
        failed,
        pending,
        _from_ms(last_install),
        _from_ms(list_at),
    )


def _from_ms(when: float | None) -> datetime | None:
    return datetime.fromtimestamp(when / 1000, UTC) if when is not None else None


def _number(value: Any) -> bool:
    """True when value is a number or the text of one. A bool is not (to Python True is the
    int 1): as release.command_time reads a command's time."""
    if isinstance(value, bool) or not isinstance(value, int | float | str):
        return False
    try:
        float(value)
    except (TypeError, ValueError, OverflowError):
        return False
    return True


def _reason(e: Exception) -> str:
    if isinstance(e, HttpError):
        if e.token_failure:
            return "token_failed"
        return f"http_{e.status}" if e.status is not None else "no_response"
    return "unreadable"


def check_apps(
    transport: Transport,
    summary: Summary,
    store: AppStore | None,
    now: datetime,
    log: Log,
    *,
    ea_name: str,
    fits: Callable[[float], bool],
    writes: bool,
) -> AppCounts:
    """Follow every release the job confirmed until its apps are installed, or a person is told.

    Each run: add this run's confirmed releases (summary.confirmed) and any release confirmed
    before that the run read Released again and the list lacks (summary.reconfirmed, while the
    list has room), read every tracked iPad, PAGE_SIZE to a detail query, and read the management
    history of each one tracked for FIRST_READ_AFTER or longer, least recently read first, for
    as long as a Jamf call fits. For each one read:

    - complete: Jamf sent at least one app, the newest command for each app completed, and the
      iPad's inventory lists at least that many managed apps with a version. Its check is
      over.
    - apps_missing: an app's newest command failed FAILED_FOR ago or more, or APP_CHECK_FOR has
      passed since the release without complete and a command says so (one failed or pending,
      or none sent) or a list taken at least LIST_SETTLE after the last install still shows the
      apps short. It gets the needs-a-person status apps_missing
      (summary.needing; notify.py emails it once per enrollment) and stays tracked until KEEP_FOR,
      so a later run makes the message again if the topic did not take it, and an iPad whose
      apps arrive later stops there. One whose history shows no Install App command since its
      enrollment is never complete: at APP_CHECK_FOR it is apps_missing too, its line carries
      the reason no_install_commands, and its entry has apps_expected 0, which the email words
      as Jamf having sent no command.
    - unconfirmed: APP_CHECK_FOR has passed, every command completed, and no list taken
      LIST_SETTLE after the last install shows the apps (Jamf's one list came about 2.5 minutes
      after the installs, and the next about a day later). It is not told of: one
      app_check_unconfirmed line carries the list's age and the apps installed and expected,
      its state is "unconfirmed", and it is read at most every UNCONFIRMED_READ_EVERY until a
      list that settles it arrives (complete, or apps_missing, kept KEEP_FOR less APP_CHECK_FOR
      from the run that tells of it, as one told at the deadline is)
      or UNCONFIRMED_KEEP_FOR passes (dropped, not a failure). One already told of stays told.
    - otherwise it waits.

    An iPad Jamf no longer lists, one that enrolled again, and one held again (its release value
    is no longer Released, so the release job owns it) are dropped with a line. A failed Jamf
    read is counted AppCheckFailed and the iPads stay tracked; one never decided by KEEP_FOR
    is dropped and counted too. Failed history reads are sorted as the release's are: a
    sign-in Jamf refuses at one (release.sign_in_refused) ends the reads for the run, and so
    do MAX_UNANSWERED_READS reads in a row that were unanswered (release.unanswered_read: the
    call never reached Jamf, no reply came, or Jamf answered that it is busy or unavailable),
    with one app_check_skipped line (unanswered_read_limit); any other read starts that count
    again. The iPads not read stay tracked for a later run. An iPad whose history holds an
    Install App command with a time that is no time is dropped and counted once: its history
    would read the same on every later run. More than APPS_MAX tracked drops the rest
    unchecked, counted AppCheckSkipped and not as a failure. With writes off the check does
    nothing. On a run Jamf refused the sign-in for (summary.abort_error) it reads neither
    Jamf nor the list: one app_check_skipped line, counted AppCheckSkipped once, and an
    app_check_untracked line for each release confirmed on that run.

    An iPad whose check is over (complete, or dropped at KEEP_FOR or for a command time) leaves
    the list on the first run that does not report it. While the release run still reports it
    (its send is tracked, or it is still in the hold group) its row stays as finished, never
    read, so it is not taken as a new release. A run that reports none of its tracked sends
    (out of time, or stopped early) drops such a row, and the next report starts the check of
    that iPad once more.

    A list that can't be loaded ends the check for the run, a stored list of the wrong shape
    included (it is never written over), and one that can't be saved loses
    the run's changes: either is counted AppCheckFailed, and each release the list did not
    take is logged app_check_untracked. The next run that reports one of them takes it. One
    the release run no longer reports by then (its send is no longer tracked and the iPad has
    left the hold group) is not followed.

    Args:
        transport: Sends Jamf requests and returns parsed JSON.
        summary: The release run's summary; its needing list and needs_person count get the
            apps_missing iPads.
        store: The tracked list, or None (no store: nothing is checked, with a line).
        now: The run's time (UTC).
        log: Takes one dict per event line; lines carry Jamf ids only.
        ea_name: The release EA's name.
        fits: Says whether a Jamf call of this many seconds still fits the Jamf deadline.
        writes: Whether this run may write; a preview released nothing.

    Returns:
        The run's app check counts.

    Raises:
        ValueError: A Jamf id or a list entry has a shape the job never makes (a coding
            fault; from read_apps, read_commands or the store's save_apps). A failed Jamf
            read and a list that can't be loaded or saved are counted and logged, never
            raised.
    """
    counts = AppCounts()
    if not writes:
        log({"event": "app_check_skipped", "reason": "writes_off"})
        return counts
    if store is None:
        log({"event": "app_check_skipped", "reason": "no_store"})
        return counts
    if summary.abort_error is not None and sign_in_refused(summary.abort_error):
        # Jamf refused the release run's sign-in, and would refuse every read here the same
        # way. The list is left as it is; the next run that reports these releases takes them.
        counts.app_check_skipped += 1
        log({"event": "app_check_skipped", "reason": "sign_in_refused"})
        for device_id, _enrolled in summary.confirmed:
            log({"event": "app_check_untracked", "device_id": device_id})
        return counts
    at = now.replace(microsecond=0)
    run = _iso(at)
    try:
        loaded = store.load_apps()
    except HistoryError as e:
        counts.app_check_failed += 1
        log({"event": "app_check_failed", "step": "load", "reason": str(e)})
        for device_id, _enrolled in summary.confirmed:
            log({"event": "app_check_untracked", "device_id": device_id})
        return counts
    tracked: dict[str, AppTrack] = {t.device_id: t for t in loaded}
    # Every release the run read Released for its enrollment, newly stored or not: one the
    # list lacks is tracked from this run, so a release whose run could not load or save the
    # list is taken by the next run that reports it.
    reported = dict([*summary.reconfirmed, *summary.confirmed])
    for device_id, enrolled in reported.items():
        old = tracked.get(device_id)
        # One stored as confirmed before waits for room in the list, or one dropped as
        # too_many would come back and push out another on every run.
        again = (device_id, enrolled) not in summary.confirmed
        if old is None and again and len(tracked) >= APPS_MAX:
            continue
        if old is None or old.enrolled != enrolled:
            tracked[device_id] = AppTrack(device_id, enrolled, run, "", "")
    if len(tracked) > APPS_MAX:
        keep = sorted(
            tracked.values(),
            key=lambda t: (
                t.state != "finished",
                t.state != "missing",
                t.since,
                int(t.device_id),
            ),
        )
        for t in keep[: len(tracked) - APPS_MAX]:
            if t.state != "finished":
                counts.app_check_skipped += 1
            log({"event": "app_check_dropped", "device_id": t.device_id, "reason": "too_many"})
            del tracked[t.device_id]
    reads: dict[str, AppRead] | None = None
    if tracked and fits(TIMEOUT_SECONDS):
        try:
            reads = read_apps(transport, sorted(tracked, key=int), ea_name)
        except (HttpError, JamfError) as e:
            if isinstance(e, HttpError) and e.deadline_reached:
                log({"event": "app_check_skipped", "reason": "out_of_time"})
            else:
                counts.app_check_failed += 1
                log({"event": "app_check_failed", "step": "read_apps", "reason": _reason(e)})
    elif tracked:
        log({"event": "app_check_skipped", "reason": "out_of_time"})
    if reads is not None:
        for device_id in sorted(tracked, key=int):
            t, r = tracked[device_id], reads.get(device_id)
            reason = (
                "device_gone"
                if r is None
                else "enrolled_again"
                if r.enrolled != t.enrolled
                else "held_again"
                if not r.released
                else None
            )
            if reason:
                log({"event": "app_check_dropped", "device_id": device_id, "reason": reason})
                del tracked[device_id]
        order = sorted(
            (t for t in tracked.values() if t.state != "finished" and _first_read_due(t, at)),
            key=lambda t: (t.state == "missing", t.last_read, int(t.device_id)),
        )
        # History reads in a row, up to now, that were unanswered (release.unanswered_read).
        unanswered = 0
        for t in order:
            if unanswered >= MAX_UNANSWERED_READS:
                # Jamf is not serving reads: the iPads left are read by a later run.
                log({"event": "app_check_skipped", "reason": "unanswered_read_limit"})
                break
            if not fits(TIMEOUT_SECONDS):
                log({"event": "app_check_skipped", "reason": "out_of_time"})
                break
            enrolled = _parse_iso(t.enrolled)
            if enrolled is None:
                continue
            try:
                cmds = read_commands(transport, t.device_id, enrolled)
            except CommandTimeError:
                counts.app_check_failed += 1
                log(
                    {
                        "event": "app_check_dropped",
                        "device_id": t.device_id,
                        "reason": "command_time",
                    }
                )
                tracked[t.device_id] = t._replace(state="finished")
                unanswered = 0
                continue
            except (HttpError, JamfError) as e:
                if isinstance(e, HttpError) and e.deadline_reached:
                    log({"event": "app_check_skipped", "reason": "out_of_time"})
                    break
                counts.app_check_failed += 1
                log(
                    {
                        "event": "app_check_failed",
                        "step": "read_commands",
                        "device_id": t.device_id,
                        "reason": _reason(e),
                    }
                )
                if sign_in_refused(e):
                    # Jamf would refuse every later read the same way.
                    break
                unanswered = unanswered + 1 if unanswered_read(e) else 0
                continue
            unanswered = 0
            outcome = _decide(t, reads[t.device_id], cmds, at)
            if outcome == "unconfirmed" and t.state == "missing":
                outcome = "waiting"  # one already told of stays told, and is not called unconfirmed
            if outcome == "complete":
                log(
                    {
                        "event": "app_check_complete",
                        "device_id": t.device_id,
                        "apps": len(cmds.expected),
                    }
                )
                tracked[t.device_id] = t._replace(last_read=run, state="finished")
                continue
            state = t.state
            if outcome == "unconfirmed":
                state = "unconfirmed"
                list_at = cmds.list_at
                log(
                    {
                        "event": "app_check_unconfirmed",
                        "device_id": t.device_id,
                        "list_age_minutes": (
                            int((at - list_at).total_seconds() // 60) if list_at else None
                        ),
                        "apps_installed": reads[t.device_id].installed,
                        "apps_expected": len(cmds.expected),
                    }
                )
            elif outcome == "missing":
                state = "missing"
                counts.apps_missing += 1
                summary.needs_person += 1
                summary.needing.append(_needing(t, reads[t.device_id], cmds, at, enrolled))
                line = {"event": "app_check_missing", "device_id": t.device_id}
                if not cmds.expected:
                    # Jamf sent it no Install App command since its enrollment.
                    line["reason"] = "no_install_commands"
                log(line)
            else:
                log({"event": "app_check_waiting", "device_id": t.device_id})
            since = t.since
            if outcome == "missing" and t.state == "unconfirmed":
                # Its message gets the window an iPad told of at the deadline gets: KEEP_FOR less
                # APP_CHECK_FOR from this run. The run that makes it may be a day after the
                # release, and a message that could not be sent is made again by a later run only
                # while the row is kept.
                since = _iso(at - APP_CHECK_FOR)
            tracked[t.device_id] = t._replace(since=since, last_read=run, state=state)
    for device_id in sorted(tracked, key=int):
        t = tracked[device_id]
        if t.state != "finished":
            since = _parse_iso(t.since)
            keep_for = UNCONFIRMED_KEEP_FOR if t.state == "unconfirmed" else KEEP_FOR
            if since is not None and at - since < keep_for:
                continue
            reason = {"missing": "emailed", "unconfirmed": "unconfirmed"}.get(
                t.state, "never_decided"
            )
            if reason == "never_decided":
                counts.app_check_failed += 1
            log({"event": "app_check_dropped", "device_id": device_id, "reason": reason})
        if device_id in reported:  # for this enrollment: the intake saw to that
            # The release run still reports it. Its row stays, never read, so the iPad is
            # not taken as a new release on the next run.
            tracked[device_id] = t._replace(state="finished")
        else:
            del tracked[device_id]
    kept = tuple(sorted(tracked.values(), key=lambda t: (t.since, int(t.device_id))))
    if kept != tuple(sorted(loaded, key=lambda t: (t.since, int(t.device_id)))):
        try:
            store.save_apps(kept)
        except HistoryError as e:
            counts.app_check_failed += 1
            log({"event": "app_check_failed", "step": "save", "reason": str(e)})
            stored = {(t.device_id, t.enrolled) for t in loaded}
            for t in sorted(kept, key=lambda t: int(t.device_id)):
                if (t.device_id, t.enrolled) not in stored:
                    log({"event": "app_check_untracked", "device_id": t.device_id})
    return counts


def _first_read_due(t: AppTrack, at: datetime) -> bool:
    since = _parse_iso(t.since)
    if since is not None and at - since < FIRST_READ_AFTER:
        return False
    if t.state == "unconfirmed":
        last = _parse_iso(t.last_read)
        return last is None or at - last >= UNCONFIRMED_READ_EVERY
    return True


def _decide(t: AppTrack, r: AppRead, cmds: Commands, at: datetime) -> str:
    """complete, missing or waiting (check_apps)."""
    expected = len(cmds.expected)
    if expected and not cmds.failed and not cmds.pending and r.installed >= expected:
        return "complete"
    if any(at - when >= FAILED_FOR for when in cmds.failed.values()):
        return "missing"
    since = _parse_iso(t.since)
    if since is None or at - since >= APP_CHECK_FOR:
        # A failed or pending command, or no command at all, is evidence on its own. Commands
        # that all completed leave only Jamf's app list to say whether the apps arrived.
        if cmds.failed or cmds.pending or not expected or _list_settles(cmds, at):
            return "missing"
        return "unconfirmed"
    return "waiting"


def _list_settles(cmds: Commands, at: datetime) -> bool:
    """True when a list was taken, by `at`, after the apps had LIST_SETTLE to install."""
    if cmds.list_at is None or cmds.last_install is None or cmds.list_at > at:
        return False
    return cmds.list_at - cmds.last_install >= LIST_SETTLE


def _needing(
    t: AppTrack, r: AppRead, cmds: Commands, at: datetime, enrolled: datetime
) -> dict[str, Any]:
    """The needs-a-person entry for an iPad short of apps, in notify.py's fields."""
    names = sorted({*cmds.failed, *cmds.pending})
    named = names if names and all(_APP_NAME.fullmatch(n) for n in names) else None
    return {
        "device_id": t.device_id,
        "status": STATUS,
        "enrolled": t.enrolled,
        "minutes_since_enrolled": int((at - enrolled).total_seconds() // 60),
        "serial": r.serial,
        "asset_tag": r.asset_tag,
        "sends": 0,
        "first_sent": None,
        "last_sent": None,
        "apps_installed": r.installed,
        "apps_expected": len(cmds.expected),
        "apps_missing": named,
    }
