# ABOUTME: Shared iPad release logic: reads the hold group in one paged query and sends the release
# ABOUTME: EA to due iPads whose enrollment the job saw finish; counts waiting and overdue ones.
from __future__ import annotations

import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, NamedTuple
from urllib.parse import urlencode

from jamf_automations.jamf import TIMEOUT_SECONDS, TOKEN_TIMEOUT_SECONDS, HttpError, Transport
from jamf_automations.shared_ipad_release.history import (
    CALL_SECONDS,
    MALFORMED_ROW,
    NOTIFIED_PREFIX,
    SEEN_PREFIX,
    WAITING_FAMILY,
    History,
    HistoryError,
    RunState,
    SeenRecord,
    SendRecord,
    Tracked,
    next_record,
)

# Jamf Pro API shapes, read from Jamf Pro's /api/schema:
# - PATCH /v2/mobile-devices/{id}, body UpdateMobileDeviceV2. Its updatedExtensionAttributes is
#   an array of ExtensionAttributeV2 {id (readOnly), name, type (STRING|INTEGER|DATE),
#   value (array of string), extensionAttributeCollectionAllowed}. id is read-only, so the
#   entry names the EA by name, and value is a list.
# - GET /v2/mobile-devices/detail, params section (GENERAL, EXTENSION_ATTRIBUTES, ...), page,
#   page-size (default 100), sort, filter (RSQL; groupId and mobileDeviceId are allowed fields).
#   Each result has mobileDeviceId, general.sharedIpad, general.lastEnrolledDate,
#   general.extensionAttributes and, with section EXTENSION_ATTRIBUTES, extensionAttributes;
#   each EA entry is {id, name, type, value (array of string)}. general.assetTag is the asset tag;
#   section HARDWARE adds hardware.serialNumber. general.awaitingConfiguration is a
#   boolean or null. The schema asks Read Mobile Devices for the call, whatever the sections.
#   The check of tracked sends filters mobileDeviceId=in=(id,id,...), one page.
# - GET /v1/mobile-device-extension-attributes, filter allows id and name; results carry id,
#   name, dataType, inputType.
# Checked live: the detail query filtered by groupId returned the same devices as
# /v2/mobile-device-groups/smart-group-membership/{id} for the same group.
# Classic API: GET /JSSResource/mobiledevicehistory/id/{id}/subset/ManagementCommands lists the
# iPad's management commands under completed, pending and failed, one iPad per call. Jamf's
# privilege map gives "/mobiledevicehistory/... | GET | Read - Mobile Devices"
# (developer.jamf.com/jamf-pro/docs/classic-api-minimum-required-privileges-and-endpoint-mapping).

RELEASED = "Released"
PAGE_SIZE = 100
# Ten pages of 100: a hold group bigger than 1,000 iPads is taken as wrong.
MAX_PAGES = 10
_DIGITS = re.compile(r"[0-9]+", re.ASCII)
_ENROLLED = re.compile(
    r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(?:\.([0-9]{1,9}))?Z", re.ASCII
)
# Shapes an overdue or released_early line may carry; anything else is logged as null, so free
# text from a Jamf field can never reach the log or the alert email built from it.
_SERIAL = re.compile(r"[A-Z0-9]{8,14}", re.ASCII)
_ASSET_TAG = re.compile(r"[0-9]{1,20}", re.ASCII)
# A time in a needs_person line: UTC to the second, as _iso writes one.
_LOGGED_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", re.ASCII)

# Write failures treated as that one device's, so the run goes on: 400, 404, 409, 422 and 500
# (404 for a device deleted mid-run; the transport normally returns None for a 404).
# 401, 403, 429, 502, 503, 504, a refused token and a call that never reached Jamf (status None,
# no_reply False) are Jamf-wide: the run stops writing. A token failure is Jamf-wide whatever its
# status (a 400 or 500 from the token endpoint included), since every later call needs a token.
# A sent call whose reply never came (no_reply True) is not a failure; see WRITE_TIMEOUT_SECONDS.
PER_DEVICE_REFUSALS = frozenset({400, 404, 409, 422, 500})

# A management history read is judged apart from a write, by sign_in_refused and
# unanswered_read below. Only a failure to sign in stops the run: a refused token, or one of
# these statuses. Every other failed read, one that never reached Jamf or got no reply
# included, is counted as that iPad's failed read and the run goes on: the iPad is overdue as
# history_unreadable once its enrollment is overdue_after old. MAX_UNANSWERED_READS of them
# in a row that are unanswered (unanswered_read) end the run's history reads; the run itself
# still goes on.
AUTH_REFUSALS = frozenset({401, 403})
# Answers to a history read that say Jamf is busy or unavailable, as for a write, and nothing
# of the iPad asked about: the next read would get the same.
JAMF_WIDE_READ_FAILURES = frozenset({429, 502, 503, 504})
# History reads in a row that are unanswered (the call never reached Jamf, no reply came: a
# timeout, or a reply that is not JSON; or Jamf answered one of JAMF_WIDE_READ_FAILURES)
# before a run reads no more histories. Each timeout costs TIMEOUT_SECONDS of the run's
# JAMF_DEADLINE_SECONDS, so three leave time for the rest of the run, and three calls Jamf
# could not be reached for, or busy answers, are enough to stop asking a Jamf that is not
# serving reads. The iPads not read wait for the next run, and none of them is reported as
# unreadable on this one. The ones whose read failed are read after the next run's sends
# (unread_at), so the same three can't stop the reads of every run. The app check's history
# reads stop the same way (app_check.py).
MAX_UNANSWERED_READS = 3
# Why a run sends no more although Jamf answers and it has time: a limit on its sends.
_SENDS_USED_UP = ("per_run_limit", "refusal_limit")
# Why a history was not read: the run made no call for it.
_NOT_READ = ("out_of_time", "unanswered_read_limit")

# Jamf completes a release write minutes after it stops answering: in a canary the
# value landed about 2 min 40 s and 2 min 50 s after the client gave up at 30 s, and an
# unauthenticated PATCH to the same host was refused in 0.08 s, so the wait is inside Jamf.
# So the job
# sends the write, waits this long for a reply, and counts no reply as sent, not failed. A
# released iPad leaves the hold group; one still held on a later run gets the write again,
# and one held past overdue_after alarms. Five seconds is three times the slowest Jamf read
# measured (1.6 s). It works because an unanswered write counts as sent, not because
# writes are fast: the canary writes there were not answered inside 30 s.
WRITE_TIMEOUT_SECONDS = 5
# The API client's tokens last 60 s (the API client default), so a token is fetched
# before every call and waits TOKEN_TIMEOUT_SECONDS (jamf.py). A device needs a token, the
# write, a token and the read-back, and starts only if all four waits still fit by
# JAMF_DEADLINE_SECONDS; otherwise it is deferred to the next run.
DEVICE_RESERVE_SECONDS = 2 * TOKEN_TIMEOUT_SECONDS + 2 * WRITE_TIMEOUT_SECONDS
# The highest per-run limit allowed (handler.py and the Terraform validation refuse more), and a
# backstop on unanswered calls (a write or its read-back) in one run. Each device adds at most
# one, so at an allowed per-run limit the per-run limit always binds first. Jamf keeps working on
# a write after the job stops waiting, so each unanswered write is still open work on Jamf's
# side; writes from an earlier run may be open too. Jamf's scalability guide says "Limit your
# interactions with Jamf APIs to no more than 5 concurrent connections" (developer.jamf.com/
# developer-guide/docs/jamf-pro-api-scalability-best-practices); the client
# holds one connection at a time (each reply is read and closed before the next call, jamf.py
# _call). Three writes sent 10 s apart landed 71 s to about 4 min after their
# sends, the last one sent first, so Jamf does not finish them strictly in turn; ten at once
# has not been measured. On a slow Jamf DEVICE_RESERVE_SECONDS lets fewer than ten start, and
# the rest are deferred to the next run.
MAX_UNANSWERED_SENDS = 10
# Seconds from the start of a run by which every call must be able to finish. The function
# times out at 180 s (infra/aws/release.tf); the last 10 s are left for the metrics line. Send
# history calls start only with CALL_SECONDS left before it (history.py).
RUN_DEADLINE_SECONDS = 170
# Seconds from the start of a run by which every Jamf call must be able to finish: the run
# deadline less one send history call (CALL_SECONDS) and 5 s for the run's own steps, so the
# history write after a device's last Jamf call still has its full budget. A hold-group page
# starts only if one full default wait still fits by this deadline (otherwise the run fails,
# loudly; its token can add another wait, which the client's deadline still bounds), and a
# device starts only if its two token requests, write and read-back still fit (otherwise it is
# deferred to the next run). Those checks keep a run from starting what can't finish; the
# guarantee is the Jamf client's own deadline (handler.py builds it from this value), which cuts
# every wait to the time left and sends nothing after it, retries and token refetches included.
# So a slow Jamf or a large hold group can't run the function past its timeout, where it would
# be stopped with no metrics.
JAMF_DEADLINE_SECONDS = RUN_DEADLINE_SECONDS - CALL_SECONDS - 5

# Counts every run reports, in this order; the handler adds RunCompleted.
COUNT_NAMES = (
    "HeldSeen",
    "Due",
    "WouldRelease",
    "Attempted",
    "Released",
    "Failed",
    "Sent",
    "Deferred",
    "Skipped",
    "AlreadyReleased",
    "MissingEnrolledDate",
    "NotSharedIpad",
    "MalformedMember",
    "NotYetDue",
    "Overdue",
    "Aborted",
    "WritesEnabled",
    "HistoryFailed",
    "HistoryReadFailed",
    "EnrollmentNotComplete",
    "ReleasedEarly",
    "SetupNotFinished",
    "NeedsPerson",
    "NeedsPersonNotified",
    "NotifyFailed",
)
# Statuses the job can't finish on its own: the email tells a person what to do. Most are overdue
# statuses (set the value by hand or check the hold group). held_without_enrollment is an iPad
# that has waited as long as the overdue time for an enrollment the job can release on, or for
# the setup of an accepted one to finish, and released_during_setup is one whose release
# landed after a later enrollment finished or a setup started or ended; neither is overdue.
# history_unreadable is an overdue iPad whose management history Jamf would not return on
# this run, so the job can't tell whether its setup finished: it is released by the run
# whose read works, and until then only a person can check it.
# Not "unknown" (not Released, send history unreadable): the job sends those iPads once the
# send history reads again and the errors alarm reports the failed read. Counted as NeedsPerson,
# which has its own alarm, because the overdue alarm emails once and an iPad's status can turn
# into one of these while it stays on.
NEEDS_PERSON = frozenset(
    {
        "sent_not_applied",
        "refused",
        "read_back_mismatch",
        "released_still_in_group",
        "released_unknown",
        "not_shared_ipad",
        "writes_off",
        "no_enrolled_date",
        "held_without_enrollment",
        "released_during_setup",
        "history_unreadable",
        # App check hook (app_check.py): a released iPad that did not get all its apps.
        "apps_missing",
    }
)
# The statuses of an iPad that is held and waiting: for its setup or an enrollment
# (held_without_enrollment), or for Jamf to return its management history
# (history_unreadable). A history that reads on one run and fails on the next takes an iPad
# from one to the other and back, so a person is told of the two as one thing, once for each
# enrollment (notify.py): their needing entries share one mark key ("told_for"), the
# enrollment time Jamf shows for the iPad, accepted by the job or not.
WAITING_STATUSES = frozenset({"held_without_enrollment", "history_unreadable"})
# Writes Jamf took (refused ones don't count) after which an iPad still held is called not applied
# in its overdue status: three writes span at least two run intervals (10 minutes; longer when
# unsent iPads go first), against single writes Jamf applied within about 4 minutes.
NOT_APPLIED_AFTER_SENDS = 3
# A Released value whose iPad is still in the hold group is the group catching up for the three
# runs after the send: a write goes out up to 150 s into its run (JAMF_DEADLINE_SECONDS), single
# writes applied within about 4 minutes, and membership can lag the value by a run.
# The send is recorded as its run's start in whole seconds, and the third run after it starts 15
# minutes later plus a fraction of a second and any start-up delay, so the window is 16 minutes:
# past the third run, short of the fourth (20).
GROUP_LAG = timedelta(minutes=16)

# Jamf clears the release value when an erased iPad first checks in again, before the new
# setup finishes, and the iPad's last enrollment time still reads the setup before it until
# then (tester: in the hold group with a blank value about 5 minutes before the
# time changed). So with a store the job releases only on an enrollment time it saw happen:
# one no older than the last good run, less ACCEPT_MARGIN. The margin covers an iPad that
# finished setup just before a run read the hold group and joined the group just after (the
# same tester was in the group 31 s after its enrollment time); 5 minutes is one run interval.
# A time once accepted stays accepted only while every good run sees the iPad held and not
# Released: an iPad that was out of the hold group for a good run may have been released on
# that time (by hand, or by a write no run read back), so held again with the same time it is
# judged afresh and, the time being old by then, waits for a new enrollment.
ACCEPT_MARGIN = timedelta(minutes=5)
# With no last good run stored (the first run with a store) the job looks back this far from
# the run instead: three run intervals, so iPads set up just before the job is turned on are
# released, and an iPad showing an older time waits for a new enrollment.
FIRST_RUN_LOOKBACK = timedelta(minutes=15)
# A waiting iPad not seen for longer than this has left the hold group and come back: its wait
# starts over. Three run intervals, so two runs that failed in a row don't restart a wait.
WAIT_GAP = timedelta(minutes=15)
# How long a send is checked after it went out. A release write lands up to about 4 minutes
# after it is sent, and an enrollment that finishes in that time is released during
# setup; the run after the write lands sees it, and 30 minutes leaves six runs to do so.
TRACK_FOR = timedelta(minutes=30)

# What Jamf shows of an iPad's setup (Jamf read every 10 s beside each iPad's own log, every
# Shared iPad on one PreStage read once, and the management history read beside the iPads' own
# logs):
# - When a setup starts (five iPads, one of them a 7th generation on iPadOS 18), in one 10 s
#   read: attestationStatus becomes PENDING and the iPad's management history is emptied
#   (completed commands 55, 28, 41 and 63 to 0 or 1; one older entry can stay). lastEnrolledDate
#   changes 11 to 20 s later, longer when a person waits at the Remote Management screen.
# - When a setup ends: the completed command named DeviceConfigured is dated within about 1 s
#   of the iPad handling it (17:31:50 against 17:31:50.361, 17:33:33 against 17:33:34.086,
#   18:40:55 against 18:40:56.017 in the iPads' own logs), and Setup Assistant ends 2 s later.
#   It is there on iPadOS 18 and 27. Apple's cancels of the app installs sent during setup
#   landed 47 to 75 s after that.
# - The attestation's resting state differs by model: SUCCESS on some, PENDING on about a
#   third of them (Jamf may attempt those again), MDA_UNSUPPORTED_DUE_TO_HARDWARE on 7th generation
#   iPads.
# - awaitingConfiguration turns true 30 to 60 s after lastEnrolledDate and false about 3 minutes
#   after Setup Assistant ends. Jamf reports it only for recent enrollments on iPadOS 26 and 27:
#   it is null on iPadOS 18 and on every old enrollment.
# - Jamf keeps about 7 days of management history (read on ten iPads
#   enrolled weeks before), so an entry older than the enrollment can leave the list on any day.
# So with a store an accepted iPad is released only on a run that reads its setup finished,
# with nothing showing it started again:
# - Setup finished: a completed DeviceConfigured command dated at or after the accepted
#   enrollment time and SETTLE_AFTER_SETUP or more before the run, in the iPad's management
#   history as that run reads it. A setup that starts again empties the history, so the
#   command of the accepted enrollment can't be read while a new setup is under way. Until
#   the read shows it the iPad waits (setup_not_finished), as it does while Jamf reports it
#   awaiting configuration.
# - The setup's own commands: SETUP_COMMANDS or more completed at or after the accepted
#   enrollment time and before that DeviceConfigured. With fewer the iPad waits the same way.
#   Six Shared iPads had 20 to 36 completed entries between lastEnrolledDate
#   and DeviceConfigured, and the entries older than the enrollment that stayed through a
#   setup start were only "Profile List" (on 2 of the 6). So if an iPad is erased again
#   while Jamf still shows the accepted time, and the old DeviceConfigured is what stays in
#   its emptied history, it does not read as finished: the new setup's commands are dated
#   after it.
# - History mark: the count of the iPad's commands completed at or after the accepted
#   enrollment time and the time of its DeviceConfigured, stored at each such read. A later
#   read that counts fewer, or shows no DeviceConfigured where one was read, means its setup
#   started again: the acceptance is void for good and the iPad waits for a new enrollment
#   time. Commands dated before the enrollment are not counted, so one that stayed through
#   the setup start and leaves the list later changes nothing. Failed commands are not
#   counted: one of five left the list of a 7th generation iPad 22 minutes after it enrolled,
#   with no setup start.
# - The read is made at the iPad's turn to be sent, just before its write, and every write
#   follows one, a write sent again too. An iPad the read does not clear takes no turn.
# - The attestation is not used: a status change alone says nothing of a setup.
#
# History reads are one Jamf call per iPad (0.27 to 0.43 s each on 12 reads, one of 1.76 s),
# and each starts only while its full wait fits the Jamf deadline. The iPads
# never sent take their turns oldest enrollment first: each is read and, when its setup is
# finished, sent on that read. So no release goes ahead of the release of an iPad that
# enrolled earlier and is ready, and the per-run limit leaves the youngest. An iPad sent
# before (Jamf refused the write, or took it and has not applied it) has its turn after all
# of those, so any number of iPads whose writes never land can't take a read or a send from
# a cart.
#
# What a read shows is stored, so a run tells three kinds of iPad never sent: known ready
# (its last read showed its setup finished: ready_at), not known ready (never read, or last
# read in setup) and unreadable (its last read failed: unread_at). Reads of iPads not known
# ready take their turns by enrollment only for READ_FIRST_SECONDS of a run: 60 iPads left
# in Setup Assistant at 1.76 s a read can't take the time of a cart's sends. The ones left
# over are read after those turns, the least recently read first (one never read before
# any other), then those no person has been told of as waiting, then the oldest enrollment,
# so each is read in its turn over the runs. An unreadable iPad is read there too: a history
# Jamf can't return never comes before a send. With the run's sends used up
# (_SENDS_USED_UP) an iPad not known ready is still read while LEARN_SECONDS of the
# deadline are left: the next run then knows it ready, and its wait for a setup ends when
# the setup has.
#
# How long after its setup finished an iPad is released: four times the longest Apple took to
# cancel the installs sent during setup (75 s).
SETTLE_AFTER_SETUP = timedelta(minutes=5)
# Seconds of a run that reads of iPads not known ready may take in the turns that go by
# enrollment (run_release, Turns): once they have, the rest are read after those turns. What
# is left of JAMF_DEADLINE_SECONDS when ten devices whose write and read-back each wait a
# full WRITE_TIMEOUT_SECONDS must all start, the tenth with DEVICE_RESERVE_SECONDS left.
READ_FIRST_SECONDS = (
    JAMF_DEADLINE_SECONDS
    - DEVICE_RESERVE_SECONDS
    - (MAX_UNANSWERED_SENDS - 1) * 2 * WRITE_TIMEOUT_SECONDS
)
# What a read made with the run's sends used up must leave of the Jamf deadline: its own
# wait for a reply, and that of the check of the tracked sends that ends the run.
LEARN_SECONDS = 2 * TIMEOUT_SECONDS
# The management command whose completion is the end of setup.
CONFIGURED = "DeviceConfigured"
# Command times are epoch milliseconds; one past the year 2100 is not a time Jamf can mean.
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
LAST_EPOCH_MS = 4_102_444_800_000
# The most a history mark counts (the store keeps six digits).
_COUNT_MAX = 999_999
# The fewest commands a finished setup shows completed between the enrollment time and its
# DeviceConfigured: half the fewest observed (20 or more on a finished setup).
SETUP_COMMANDS = 10
# The two reasons a held iPad waits (the reason on its release_deferred line).
_ENROLLMENT = "enrollment_not_complete"
_SETUP = "setup_not_finished"

# The record of an iPad with no row in the store.
_NEVER_SEEN = SeenRecord("", "", "", "")

Log = Callable[[dict[str, Any]], None]


def sign_in_refused(e: Exception) -> bool:
    """Say whether a failed Jamf call is a refused sign-in.

    Args:
        e: What the call raised.

    Returns:
        True for an HttpError whose token could not be had, or that carries one of
        AUTH_REFUSALS: Jamf would refuse every later call the same way.
    """
    return isinstance(e, HttpError) and (e.token_failure or e.status in AUTH_REFUSALS)


def unanswered_read(e: Exception) -> bool:
    """Say whether a failed Jamf read says nothing of the iPad it was for.

    Args:
        e: What the read raised.

    Returns:
        True for an HttpError with no status (the call never reached Jamf, or no usable reply
        came) or with one of JAMF_WIDE_READ_FAILURES: the next read would fail the same way.
        False for a refused sign-in (sign_in_refused), for a call the client did not send
        because its deadline had passed, for any other status (that iPad's own failure) and
        for an error that is no HttpError.
    """
    return (
        isinstance(e, HttpError)
        and not e.token_failure
        and not e.deadline_reached
        and (e.status is None or e.status in JAMF_WIDE_READ_FAILURES)
    )


class JamfError(RuntimeError):
    """Jamf answered in a way the job can't act on safely; the run fails and alarms."""


@dataclass(frozen=True)
class Config:
    """One run's settings."""

    hold_group_id: str
    ea_name: str
    ea_id: str | None
    release_after: timedelta
    overdue_after: timedelta
    writes: bool
    # Most held iPads one run sends the release write to; the rest wait for a later run.
    max_releases: int


@dataclass(frozen=True)
class Member:
    """What the job reads about one held device."""

    device_id: str
    shared_ipad: bool | None
    last_enrolled: datetime | None
    release_value: tuple[str, ...]
    # Logged on the overdue and released_early lines only, so a person can find the iPad; never
    # on any other line.
    serial: str | None = None
    asset_tag: str | None = None
    # Whether Jamf reports the iPad still in setup; None when Jamf does not report it (null,
    # missing or another shape).
    awaiting_configuration: bool | None = None


class SetupHistory(NamedTuple):
    """What an iPad's management history shows since one enrollment."""

    count: int  # commands completed at or after it, at most 999999
    configured: datetime | None  # when the newest DeviceConfigured of those completed
    before_configured: int = 0  # how many of those completed before that DeviceConfigured


def _void(rec: SeenRecord, enrolled: str) -> SeenRecord:
    """rec with its acceptance of enrolled made void for good."""
    return rec._replace(
        enrolled="",
        configured_at="",
        void_for=enrolled,
        history_mark="",
        ready_at="",
        unread_at="",
    )


@dataclass
class Summary:
    """One run's counts. attempted == released + failed + sent, and held_seen == due +
    not_yet_due + skipped + enrollment_not_complete + setup_not_finished."""

    writes: bool = False
    held_seen: int = 0
    due: int = 0
    would_release: int = 0
    attempted: int = 0
    released: int = 0
    failed: int = 0
    sent: int = 0
    deferred: int = 0
    already_released: int = 0
    missing_enrolled_date: int = 0
    not_shared_ipad: int = 0
    not_yet_due: int = 0
    overdue: int = 0
    aborted: bool = False
    abort_error: Exception | None = field(default=None, repr=False)
    history_failed: int = 0
    # Reads of an iPad's management history that Jamf answered or refused (one stopped for
    # the run's deadline is neither), and how many of them failed. A run whose reads all
    # failed learned nothing of any iPad's setup; the handler fails it (errors alarm).
    history_reads: int = 0
    history_read_failed: int = 0
    # Held iPads waiting for an enrollment the job can release on; none of due, not yet due,
    # overdue or skipped.
    enrollment_not_complete: int = 0
    # iPads whose release landed after a later enrollment finished.
    released_early: int = 0
    # Held iPads, their enrollment accepted and release_after old, that Jamf reports still in
    # setup, or whose management history, read this run, does not show their setup finished
    # SETTLE_AFTER_SETUP ago; none of due, overdue or skipped.
    setup_not_finished: int = 0
    needs_person: int = 0
    # Set by the handler after the run (notify.py): needs-a-person messages the topic took, and
    # sends, mark reads or mark writes that failed.
    notified: int = 0
    notify_failed: int = 0
    # Each iPad that needs a person, with what its email names (notify.py sends one email per
    # iPad per status per mark key: the entry's "told_for" value when it has one, else its
    # "enrolled" value): overdue ones in NEEDS_PERSON; any with no enrollment time, which is
    # never due or overdue; any that has waited as long as the overdue time for an enrollment
    # or a setup (its "enrolled" is when the wait began, which the email shows, and its
    # "told_for" the enrollment time Jamf shows, so the iPad is emailed once until it enrolls
    # again); and any released during setup (its "enrolled" is the later enrollment). Not a
    # count, so not in counts().
    needing: list[dict[str, Any]] = field(default_factory=list, repr=False)
    # App check hook (app_check.py): (Jamf id, enrollment time) of each release this run newly
    # stored as confirmed; the app check follows each one until its apps are installed.
    confirmed: list[tuple[str, str]] = field(default_factory=list, repr=False)
    # The same of each release stored as confirmed before that this run read Released again
    # for that enrollment (its send is still tracked, or the iPad is still in the hold group).
    # The app check takes any its list lacks, so one a failed store call lost is followed.
    reconfirmed: list[tuple[str, str]] = field(default_factory=list, repr=False)

    # Hold group records the run could not read as an iPad (not an object, or no numeric
    # Jamf id) and skipped; the rest of the group was read and released as usual. The
    # handler fails a run that has any, after its metrics line.
    malformed_member: int = 0

    @property
    def skipped(self) -> int:
        """Members never released this run for a reason other than waiting."""
        return self.already_released + self.missing_enrolled_date + self.not_shared_ipad

    def counts(self) -> dict[str, int]:
        """The counts keyed by COUNT_NAMES, in that order."""
        values = (
            self.held_seen,
            self.due,
            self.would_release,
            self.attempted,
            self.released,
            self.failed,
            self.sent,
            self.deferred,
            self.skipped,
            self.already_released,
            self.missing_enrolled_date,
            self.not_shared_ipad,
            self.malformed_member,
            self.not_yet_due,
            self.overdue,
            int(self.aborted),
            int(self.writes),
            self.history_failed,
            self.history_read_failed,
            self.enrollment_not_complete,
            self.released_early,
            self.setup_not_finished,
            self.needs_person,
            self.notified,
            self.notify_failed,
        )
        return dict(zip(COUNT_NAMES, values, strict=True))


def send_order(
    due: list[tuple[Member, int]], sends: dict[str, int] | None = None
) -> list[tuple[Member, int]]:
    """The due iPads in the order a run tries them: fewest earlier sends for this enrollment
    first, then longest-waiting, then numeric Jamf id.

    An iPad Jamf refused, or took but never applied, moves behind iPads not yet sent, so stuck
    iPads can't hold the slots a cart needs; they still go whenever slots are left. Without a
    history every iPad counts as unsent: plain longest-waiting first.

    Args:
        due: (member, whole minutes since it enrolled) for each due iPad.
        sends: Earlier sends for each Jamf id's current enrollment; a missing id has none.

    Returns:
        The same pairs, sorted.
    """
    sends = sends or {}
    return sorted(due, key=lambda d: (sends.get(d[0].device_id, 0), -d[1], int(d[0].device_id)))


def _iso(value: datetime) -> str:
    # The year is padded here because strftime's %Y writes year 1 as "1" on some platforms, a
    # shape neither _parse_iso nor the store reads back.
    return f"{value.year:04d}" + value.strftime("-%m-%dT%H:%M:%SZ")


def _parse_iso(value: str) -> datetime | None:
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    except ValueError:
        return None


# Statuses that wait on a later run to send the write; with writes off none will.
_WAITS_ON_THE_JOB = frozenset(
    {
        "not_sent",
        "sent_waiting",
        "sent_not_applied",
        "refused_retrying",
        "unknown",
        "history_unreadable",
    }
)


def _with_writes(status: str, writes: bool, member: Member) -> str:
    """The overdue status as the email should give it, with writes on or off.

    Args:
        status: The status from overdue_status.
        writes: Whether this run may write.
        member: The overdue iPad; one already reading Released waits on the hold group, not on a
            send, so it keeps its status.

    Returns:
        "writes_off" for an iPad that waits on a send while writes are off, else status.
    """
    if writes or status not in _WAITS_ON_THE_JOB or member.release_value == (RELEASED,):
        return status
    return "writes_off"


def overdue_status(
    m: Member,
    record: SendRecord | None,
    released_now: bool,
    known: bool,
    now: datetime,
    *,
    unread: bool = False,
) -> str:
    """One overdue iPad's state at the end of a run, for the overdue email.

    Args:
        m: The member as the run read it.
        record: Its send history for this enrollment (after this run's write), or None.
        released_now: This run wrote it and read Released back.
        known: The history could be read this run.
        now: The run's time (UTC).
        unread: Jamf would not return its management history at its turn on this run.

    Returns:
        not_shared_ipad, released_now, group_catching_up, released_still_in_group,
        released_unknown, history_unreadable, unknown, not_sent, refused, refused_retrying,
        read_back_mismatch, sent_waiting or sent_not_applied.
    """
    if m.shared_ipad is not True:
        return "not_shared_ipad"
    if released_now:
        return "released_now"
    if m.release_value == (RELEASED,):
        if not known:
            # Without the history a lagging group can't be told from a stuck one, and the job never
            # writes a Released iPad again, so a person checks.
            return "released_unknown"
        sent = _parse_iso(record.last_sent) if record else None
        if sent is not None and now - sent <= GROUP_LAG:
            return "group_catching_up"
        return "released_still_in_group"
    if unread:
        # Whatever was sent before, nothing goes to it until its history reads.
        return "history_unreadable"
    if record is None:
        return "not_sent" if known else "unknown"
    if record.last_outcome == "refused":
        # The job sends it again each run; one refusal can be a passing Jamf error.
        refusals = record.sends - record.accepted
        return "refused" if refusals >= NOT_APPLIED_AFTER_SENDS else "refused_retrying"
    if record.last_outcome == "mismatch":
        return "read_back_mismatch"
    return "sent_waiting" if record.accepted < NOT_APPLIED_AFTER_SENDS else "sent_not_applied"


def _needing(
    m: Member, status: str, rec: SendRecord | None, now: datetime | None
) -> dict[str, Any]:
    """What one needs-a-person email names, in the overdue and overdue_status lines' fields."""
    enrolled = m.last_enrolled
    return {
        "device_id": m.device_id,
        "status": status,
        "enrolled": _iso(enrolled) if enrolled else None,
        "minutes_since_enrolled": (
            int((now - enrolled).total_seconds() // 60) if enrolled and now else None
        ),
        "serial": m.serial,
        "asset_tag": m.asset_tag,
        "sends": rec.sends if rec else 0,
        "first_sent": rec.first_sent if rec else None,
        "last_sent": rec.last_sent if rec else None,
    }


def log_needing(
    needing: list[dict[str, Any]], run: str, log: Callable[[dict[str, Any]], None]
) -> None:
    """Log one needs_person line per iPad that needs a person, then how many were logged.

    The alarm forwarder builds the needs-person alarm's email from these lines
    (alerting/forwarder.py): the overdue lines name only overdue iPads, and an iPad that
    waits for an enrollment or a setup, was released during setup or is short of apps is not
    overdue. The count line (needs_person_listed) is logged on every run, after the last
    iPad, so the forwarder can tell a run that has logged them all from one still going and
    from one with nobody to name.

    Each line has the fields of the overdue and overdue_status lines and no other (no mark
    key, no app names). A value of another shape is logged as null (sends as 0), so no free
    text from Jamf reaches the log; an entry with no Jamf id or no status in NEEDS_PERSON
    is not logged or counted.

    Args:
        needing: Summary.needing after the app check added its iPads.
        run: The run's start (UTC, ISO), as the overdue lines carry it.
        log: Takes one dict per event line.
    """

    def number(value: Any) -> int | None:
        return (
            value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None
        )

    listed = 0
    for n in needing:
        device_id, status = n.get("device_id"), n.get("status")
        if not isinstance(device_id, str) or not _DIGITS.fullmatch(device_id):
            continue
        if not isinstance(status, str) or status not in NEEDS_PERSON:
            continue
        listed += 1
        log(
            {
                "event": "needs_person",
                "device_id": device_id,
                "status": status,
                "enrolled": _shaped(n.get("enrolled"), _LOGGED_TIME),
                "minutes_since_enrolled": number(n.get("minutes_since_enrolled")),
                "serial": _shaped(n.get("serial"), _SERIAL),
                "asset_tag": _shaped(n.get("asset_tag"), _ASSET_TAG),
                "sends": number(n.get("sends")) or 0,
                "first_sent": _shaped(n.get("first_sent"), _LOGGED_TIME),
                "last_sent": _shaped(n.get("last_sent"), _LOGGED_TIME),
                "run": run,
            }
        )
    log({"event": "needs_person_listed", "count": listed, "run": run})


def check_ea_name(name: str) -> None:
    """Refuse an EA name that could change an RSQL filter.

    Raises:
        ValueError: If the name is empty, longer than 255 characters, or has a quote or backslash.
    """
    if not name or len(name) > 255 or '"' in name or "\\" in name:
        raise ValueError("EA name must be 1 to 255 characters with no quote or backslash")


def resolve_ea_id(transport: Transport, name: str, expected_id: str | None = None) -> str:
    """Find the one mobile device extension attribute with this exact name.

    Args:
        transport: Sends the request and returns parsed JSON.
        name: The EA's display name, e.g. "Shared iPad App Release".
        expected_id: When set (EA_ID), the id found must equal it.

    Returns:
        The EA's Jamf id.

    Raises:
        ValueError: If the name could change the filter.
        JamfError: If no EA or more than one has the name, the id does not match, or 404.
    """
    check_ea_name(name)
    query = urlencode([("filter", f'name=="{name}"'), ("page-size", "100")])
    data = transport("GET", f"/api/v1/mobile-device-extension-attributes?{query}")
    if data is None:
        raise JamfError("GET /api/v1/mobile-device-extension-attributes returned 404")
    hits = [r for r in data.get("results") or [] if r.get("name") == name]
    if not hits:
        raise JamfError(f"no mobile device extension attribute named {name!r}")
    if len(hits) > 1:
        raise JamfError(f"{len(hits)} mobile device extension attributes are named {name!r}")
    found = str(hits[0].get("id"))
    if expected_id is not None and found != expected_id:
        raise JamfError(f"EA_ID {expected_id} does not match {name!r} (Jamf id {found})")
    return found


def _parse_enrolled(value: Any) -> datetime | None:
    # Jamf writes 2 or 3 fraction digits (read live: .99Z and .999Z shapes).
    match = _ENROLLED.fullmatch(value) if isinstance(value, str) else None
    if not match:
        return None
    when = datetime.strptime(match.group(1), "%Y-%m-%dT%H:%M:%S").replace(tzinfo=UTC)
    fraction = (match.group(2) or "").ljust(6, "0")[:6]
    return when.replace(microsecond=int(fraction))


def _release_value(rec: dict[str, Any], ea_id: str, ea_name: str) -> tuple[str, ...]:
    # The schema puts EAs both at the top level (section EXTENSION_ATTRIBUTES) and under general;
    # which one Jamf fills for a text EA is not yet measured here, so both are read.
    # A shape other than a list of objects reads as no value, so one odd record can't stop the
    # run; the device then stays held and is released like any other.
    general = rec.get("general")
    general = general if isinstance(general, dict) else {}
    for entries in (rec.get("extensionAttributes"), general.get("extensionAttributes")):
        if not isinstance(entries, list):
            continue
        for ea in entries:
            if not isinstance(ea, dict):
                continue
            if str(ea.get("id")) == ea_id or ea.get("name") == ea_name:
                value = ea.get("value")
                if isinstance(value, str):
                    return (value,)
                if isinstance(value, list):
                    return tuple(str(v) for v in value)
                return ()
    return ()


def _shaped(value: Any, shape: re.Pattern[str]) -> str | None:
    return value if isinstance(value, str) and shape.fullmatch(value) else None


class _Malformed(JamfError):
    """A device record that can't be read as an iPad; reason is a fixed word for the log."""

    def __init__(self, message: str, reason: str) -> None:
        super().__init__(message)
        self.reason = reason


def _member(rec: Any, ea_id: str, ea_name: str) -> Member:
    if not isinstance(rec, dict):
        raise _Malformed("a held device record is not an object", "not_an_object")
    device_id = str(rec.get("mobileDeviceId") or "")
    if not _DIGITS.fullmatch(device_id):
        raise _Malformed("a held device has no numeric device id", "no_numeric_id")
    general = rec.get("general")
    general = general if isinstance(general, dict) else {}
    shared = general.get("sharedIpad")
    hardware = rec.get("hardware")
    hardware = hardware if isinstance(hardware, dict) else {}
    awaiting = general.get("awaitingConfiguration")
    return Member(
        awaiting_configuration=awaiting if isinstance(awaiting, bool) else None,
        device_id=device_id,
        shared_ipad=shared if isinstance(shared, bool) else None,
        last_enrolled=_parse_enrolled(general.get("lastEnrolledDate")),
        release_value=_release_value(rec, ea_id, ea_name),
        serial=_shaped(hardware.get("serialNumber"), _SERIAL),
        asset_tag=_shaped(general.get("assetTag"), _ASSET_TAG),
    )


def _detail_query(flt: str, page: int) -> str:
    return urlencode(
        [
            ("section", "GENERAL"),
            ("section", "EXTENSION_ATTRIBUTES"),
            ("section", "HARDWARE"),
            ("filter", flt),
            ("page", str(page)),
            ("page-size", str(PAGE_SIZE)),
            ("sort", "mobileDeviceId:asc"),
        ]
    )


def held_members(
    transport: Transport,
    group_id: str,
    ea_id: str,
    ea_name: str,
    *,
    fits: Callable[[float], bool] = lambda _seconds: True,
    malformed: Callable[[str, int, int], None] | None = None,
) -> list[Member]:
    """Read every member of the hold group with what the job needs, in one paged query.

    Args:
        transport: Sends the request and returns parsed JSON.
        group_id: The hold smart group's Jamf id (digits).
        ea_id: The release EA's Jamf id.
        ea_name: The release EA's name.
        fits: Says whether a call of this many seconds still fits the Jamf deadline.
        malformed: Told of each record that can't be read as an iPad, which is then left
            out so one bad record does not hold every other iPad: why ("not_an_object" or
            "no_numeric_id"), and the page and the row of that page Jamf listed it at. None
            for a caller that does not count them: such a record is then an error.

    Returns:
        The members, sorted by Jamf id, each once. Membership changes while the pages are read:
        an iPad joining shifts a later page down so one comes back twice (kept once), and one
        leaving shifts it up so one is missed until the next run.

    Raises:
        ValueError: If group_id is not digits.
        JamfError: On 404, more members than the page cap, pages ending before totalCount, a
            page whose results are not a list, a page that would not fit the Jamf deadline,
            or (with no malformed) a record that can't be read as an iPad.
        ValueError, TypeError: When totalCount is not a number: without a count the pages
            can't be trusted, whoever counts bad records.
    """
    if not _DIGITS.fullmatch(group_id):
        raise ValueError("group id must be digits")
    members: list[Member] = []
    seen: set[str] = set()
    rows = 0  # rows Jamf returned, repeats included, checked against totalCount
    page = 0
    while True:
        if not fits(TIMEOUT_SECONDS):
            raise JamfError(f"reading hold group page {page} would pass the Jamf deadline")
        query = _detail_query(f'groupId=="{group_id}"', page)
        data = transport("GET", f"/api/v2/mobile-devices/detail?{query}")
        if data is None:
            # A 404 must not read as an empty hold group.
            raise JamfError("GET /api/v2/mobile-devices/detail returned 404")
        total = data.get("totalCount")
        if isinstance(total, bool):
            # To Python True is the int 1, which would end the pages after the first.
            raise TypeError("totalCount is not a number")
        total = int(total or 0)
        if total > PAGE_SIZE * MAX_PAGES:
            raise JamfError(f"{total} held devices; cap is {PAGE_SIZE * MAX_PAGES}")
        results = data.get("results") or []
        if not isinstance(results, list):
            raise JamfError(f"hold group page {page} has no list of results")
        rows += len(results)
        for row, r in enumerate(results):
            try:
                m = _member(r, ea_id, ea_name)
            except _Malformed as e:
                if malformed is None:
                    raise
                malformed(e.reason, page, row)
                continue
            if m.device_id not in seen:
                seen.add(m.device_id)
                members.append(m)
        if rows >= total:
            return members
        if len(results) < PAGE_SIZE:
            raise JamfError(f"Jamf listed {total} held devices but pages ended at {rows}")
        page += 1


def read_member(transport: Transport, device_id: str, ea_id: str, ea_name: str) -> Member | None:
    """Read one device the same way the group read does, for the read-back after a write.

    Returns:
        The device, or None when Jamf no longer lists it.

    Raises:
        HttpError: With no_reply True when Jamf has not answered within WRITE_TIMEOUT_SECONDS.
    """
    query = _detail_query(f'mobileDeviceId=="{device_id}"', 0)
    # A 404 raises (HttpError status 404), so it is never read as "not listed".
    data = transport(
        "GET",
        f"/api/v2/mobile-devices/detail?{query}",
        timeout=WRITE_TIMEOUT_SECONDS,
        not_found_ok=False,
    )
    if data is None:
        # An empty 2xx body: Jamf answered, but the write's result is unknown.
        raise HttpError("GET /api/v2/mobile-devices/detail failed: empty read-back", no_reply=True)
    try:
        if not isinstance(data, dict):
            raise TypeError("read-back is not a JSON object")
        results = data.get("results") or []
        hits = [r for r in results if str(r.get("mobileDeviceId")) == device_id]
        return _member(hits[0], ea_id, ea_name) if len(hits) == 1 else None
    except (AttributeError, TypeError, ValueError, JamfError):
        # Jamf answered with a shape the job can't read: the write's result is unknown.
        raise HttpError(
            "GET /api/v2/mobile-devices/detail failed: unreadable read-back", no_reply=True
        ) from None


def read_tracked(
    transport: Transport, device_ids: list[str], ea_id: str, ea_name: str
) -> dict[str, Member]:
    """Read several devices by Jamf id in one detail query, as the group read does, for the
    check of sends that have had time to land.

    Args:
        transport: Sends the request and returns parsed JSON.
        device_ids: Jamf ids (digits), at most PAGE_SIZE of them.
        ea_id: The release EA's Jamf id.
        ea_name: The release EA's name.

    Returns:
        The devices Jamf returned, by Jamf id. One it no longer lists, one that was not asked
        for and a record of the wrong shape are left out.

    Raises:
        ValueError: If an id is not digits, or there are none or more than PAGE_SIZE.
        JamfError: On 404, an empty body or a reply that is not a device list.
        HttpError: When Jamf can't be reached or refuses.
    """
    if not 0 < len(device_ids) <= PAGE_SIZE or not all(_DIGITS.fullmatch(d) for d in device_ids):
        raise ValueError("tracked ids must be 1 to 100 Jamf ids (digits)")
    # RSQL's in operator on the field the read-back filters with ==. As measured against Jamf:
    # a GET of /api/v2/mobile-devices/detail with the filter mobileDeviceId=in=(...) naming four
    # iPads returned exactly those four records. A filter Jamf refuses fails this read, which the
    # run reports (tracked_check_failed) after its sends are done.
    query = _detail_query(f"mobileDeviceId=in=({','.join(device_ids)})", 0)
    data = transport("GET", f"/api/v2/mobile-devices/detail?{query}")
    results = data.get("results") if isinstance(data, dict) else None
    if not isinstance(results, list):
        # A 404 or an odd reply must not read as "Jamf lists none of them".
        raise JamfError("GET /api/v2/mobile-devices/detail returned no device list")
    found: dict[str, Member] = {}
    for rec in results:
        try:
            m = _member(rec, ea_id, ea_name)
        except (AttributeError, TypeError, JamfError):
            continue
        if m.device_id in device_ids:
            found[m.device_id] = m
    return found


def read_command_lists(transport: Transport, device_id: str) -> dict[str, list[Any]]:
    """Read one iPad's management commands from its history (Classic API).

    Args:
        transport: Sends the request and returns parsed JSON.
        device_id: The Jamf id (digits).

    Returns:
        The commands Jamf lists under "completed", "pending" and "failed"; a state Jamf leaves
        out has none.

    Raises:
        ValueError: A bad id.
        JamfError: A 404, an empty body or a reply of another shape.
        HttpError: Jamf can't be reached or refuses.
    """
    if not _DIGITS.fullmatch(device_id):
        raise ValueError("device id must be digits")
    data = transport(
        "GET", f"/JSSResource/mobiledevicehistory/id/{device_id}/subset/ManagementCommands"
    )
    try:
        lists = data["mobile_device_history"]["management_commands"]
        if not isinstance(lists, dict):
            raise TypeError
    except (KeyError, TypeError):
        raise JamfError("GET mobiledevicehistory returned no command list") from None
    found: dict[str, list[Any]] = {}
    for state in ("completed", "pending", "failed"):
        entries = lists.get(state) or []
        if not isinstance(entries, list):
            raise JamfError("GET mobiledevicehistory returned no command list")
        found[state] = entries
    return found


def command_time(value: Any) -> datetime | None:
    """Read the time Jamf gives a management command, in epoch milliseconds.

    Args:
        value: The field as Jamf sent it.

    Returns:
        The time (UTC). None when value is not a number or is not a time: not finite,
        negative, or past the year 2100.
    """
    if isinstance(value, bool) or not isinstance(value, int | float | str):
        return None
    try:
        ms = float(value)
    except (ValueError, OverflowError):
        return None
    if not 0 <= ms <= LAST_EPOCH_MS:
        return None
    return _EPOCH + timedelta(milliseconds=ms)


def setup_history(transport: Transport, device_id: str, since: datetime) -> SetupHistory:
    """Read what one iPad's management history shows since an enrollment.

    Args:
        transport: Sends the request and returns parsed JSON.
        device_id: The Jamf id (digits).
        since: The enrollment time. Commands completed before it, or with no readable
            completion time (date_time_completed_epoch), are a past enrollment's or can't be
            placed, and are left out.

    Returns:
        The count of completed commands, when the newest DeviceConfigured among them
        completed, and how many of them completed before it (none without one). Jamf empties
        the history when the iPad's setup starts.

    Raises:
        ValueError, JamfError, HttpError: As read_command_lists.
    """
    times: list[datetime] = []
    configured = None
    for entry in read_command_lists(transport, device_id)["completed"]:
        if not isinstance(entry, dict):
            continue
        when = command_time(entry.get("date_time_completed_epoch"))
        if when is None or when < since:
            continue
        times.append(when)
        if entry.get("name") == CONFIGURED and (configured is None or when > configured):
            configured = when
    before = 0 if configured is None else sum(when < configured for when in times)
    return SetupHistory(min(len(times), _COUNT_MAX), configured, min(before, _COUNT_MAX))


def set_released(transport: Transport, device_id: str, ea_name: str) -> Any:
    """Set the release EA to Released on one device.

    Returns:
        Jamf's reply (the device record), or None for an empty 2xx body.

    Raises:
        HttpError: With no_reply True when Jamf has not answered within WRITE_TIMEOUT_SECONDS,
            or with status 404 when the device is gone.
    """
    body = {
        "updatedExtensionAttributes": [{"name": ea_name, "type": "STRING", "value": [RELEASED]}]
    }
    # A 404 raises (HttpError status 404, a per-device refusal), so None only ever means Jamf
    # answered with an empty 2xx body.
    return transport(
        "PATCH",
        f"/api/v2/mobile-devices/{device_id}",
        body,
        timeout=WRITE_TIMEOUT_SECONDS,
        not_found_ok=False,
    )


def run_release(
    transport: Transport,
    config: Config,
    now: datetime,
    log: Log,
    *,
    clock: Callable[[], float] = time.monotonic,
    started: float | None = None,
    history: History | None = None,
) -> Summary:
    """One run: read the hold group, release the due members, read each one back.

    A hold group record that can't be read as an iPad (not an object, or no numeric Jamf id)
    is left out, logged malformed_member with where Jamf listed it and counted
    MalformedMember; the rest of the group is released as usual.

    With a history the run releases only on an enrollment time it saw happen:

    - Accept: a held iPad's enrollment time is accepted when it is no older than the last good
      run (FIRST_RUN_LOOKBACK before this run when none is stored) less ACCEPT_MARGIN, or when
      the store holds it as accepted and the last good run, or a run since, saw the iPad held
      and not Released. Every run stores that it saw each such iPad. With no last good run
      stored, or an iPad that run did not see held, a stored acceptance counts for nothing.
    - Wait: a held iPad that is not Released and whose time is not accepted, or is the time the
      job already released it for, waits for a new enrollment. It is not due and not overdue;
      it is logged release_deferred with reason enrollment_not_complete and counted
      EnrollmentNotComplete. Once it has waited overdue_after it needs a person
      (held_without_enrollment).
    - Release: an accepted iPad release_after old that Jamf does not report awaiting
      configuration is due and, when its enrollment is overdue_after old, overdue. While
      Jamf reports it awaiting configuration it waits: it is logged release_deferred with
      reason setup_not_finished and counted SetupNotFinished, on the same wait clock.
    - Setup: a due iPad's management history is read at its turn to be sent, just before
      its write, one Jamf call. The write goes only when the read shows a completed
      DeviceConfigured command dated at or after the enrollment time and SETTLE_AFTER_SETUP
      or more before the run, with SETUP_COMMANDS or more commands completed between the
      enrollment time and it.
      Otherwise the iPad waits for its setup from that run on, as above: it is no longer
      counted due or overdue and has taken no turn, so the run goes on to the next one.
      One whose read shows a setup finished less than SETTLE_AFTER_SETUP before the run
      waits for that time alone: it is deferred with the same reason and count, a wait it
      had is over, and no person is told of it.
    - Restart: each such read stores the count of commands completed since the enrollment
      time and the DeviceConfigured time it shows. A read that counts fewer than the stored
      count, or shows no DeviceConfigured where one was stored, means the setup started
      again: setup_restarted is logged and the acceptance is void for good, so the iPad waits
      like one with no accepted time, for a new enrollment time.
    - Turns: the iPads never sent for their enrollment go first, oldest enrollment first
      (to the second, then the lower Jamf id): each is read and, when ready, sent on that
      read, so no release goes ahead of the release of an iPad that enrolled earlier and
      is ready. Each read stores what it shows: from when the iPad can be released
      (ready_at), or that the read failed (unread_at). Reads of iPads not known ready
      (never read, or last read in setup) take those turns for READ_FIRST_SECONDS of the
      run. The ones left over are read after them, the one whose history was read least
      recently first (each read at a turn stores its run), then those no person has been
      told of as held and waiting in this enrollment (the stored needs-a-person mark, read
      for the iPads whose enrollment is overdue_after old), then the longest held; an iPad
      whose last read failed is read there too. The iPads sent before come last, in
      that same order, then fewest sends first. A due iPad the run does not send
      (per_run_limit, out_of_time and the like) stays due and is deferred. With the sends
      used up (per_run_limit, refusal_limit), one never sent and not known ready is still
      read while LEARN_SECONDS of the Jamf deadline are left, so its row says whether it
      is ready; no other is read. An iPad passed by unread keeps a wait it had, and none
      is started. Once that wait is overdue_after long it needs a person
      (held_without_enrollment) on every run, read or not. An iPad whose last read showed
      its setup finished waits for a send and for no setup: it has no wait, no person is
      told of one, and once its enrollment is overdue_after old it is overdue with the
      status not_sent. A read that fails defers the iPad the same way (state_unavailable) with a
      management_history_unread line, and is counted (HistoryReadFailed). It is that iPad's
      failed read whatever Jamf answered, no reply included: the iPad stays overdue once
      its enrollment is overdue_after old, a wait or not, with the status
      history_unreadable, which needs a person. Only a refused sign-in (sign_in_refused: a
      token failure or one of AUTH_REFUSALS) stops the run's writes like a Jamf-wide write
      failure. After MAX_UNANSWERED_READS reads in a row that were unanswered
      (unanswered_read: the call never reached Jamf, no reply came, or Jamf answered one of
      JAMF_WIDE_READ_FAILURES, busy or unavailable) the run reads no more histories: the
      iPads left are deferred (unanswered_read_limit) and not reported as unreadable on
      this one.
    - Confirm: Released read back after a write, or read on a held member, is stored as the
      time the iPad was released for.
    - Track and verify: every write Jamf took is kept for TRACK_FOR (a later send to the same
      iPad takes the earlier one's place). Each run reads the tracked iPads it did not just
      send: those in the hold group as the group read found them, before this run's sends, and
      the rest in one more detail query.
      One that reads Released with another enrollment time, where the send went out less
      than release_after after that time, or with the time its send was for and a management
      history (read newest send first while a full wait fits the Jamf deadline; a failed read
      is logged and tried again next run) that shows a DeviceConfigured completed after the
      send, or none since that time with a command count below its history mark, was
      released during setup and needs a person (released_during_setup): the time it
      then has is stored as released for and as reported, and once for that send the iPad is
      logged released_early (with serial and Asset Tag, shape-checked, like the overdue
      line) and counted ReleasedEarly and NeedsPerson. It is in needing on each run that
      checks the send, under the time it was reported for, so its one email still goes out
      when an earlier run could not send it. Any other that reads Released with the
      enrollment time its send was for is confirmed.
      When that query fails the run comes back aborted with abort_error set, like a Jamf-wide
      failure while writing.
    - State writes: a failed one is logged (history_unavailable) and counted (HistoryFailed), the
      run writes nothing more to the store, its decisions stand, and the last good run is not
      moved forward, so the next run accepts the same enrollment times again.
    - Fail closed: when the send rows or the run state can't be read, the run sends nothing.
      Every due iPad is logged release_deferred with reason state_unavailable and the failure
      is counted (HistoryFailed). A stored last run or list of recent sends of another shape
      than the job writes is such a failed read (history.MALFORMED_ROW, logged with the
      row's key). The run writes no state after a failed read, so the row stays as it is.
    - One iPad's own row of another shape (its send row or its seen row) sets that iPad
      aside and no other: read as no row, the run would release it without what the row held
      and write a row over it. The row is logged with its key (history_unavailable, with the
      iPad's Jamf id) and counted (HistoryFailed). The iPad is logged release_deferred with
      reason state_unavailable and counted Deferred, whatever Jamf shows for it, and is in no
      other count: it is sent nothing, its management history is not read, it is not overdue
      and needs no person, a tracked send to it is not judged, and none of its rows is
      written. Every other iPad is read, released and stored as on any run, and the run
      stores its start.
    - A needs-a-person mark of another shape, read for the turn order, is logged and counted
      the same way and holds no release: its iPad takes its turn as one nobody was told of.

    Args:
        transport: Sends Jamf requests and returns parsed JSON.
        config: The run's settings.
        now: The current time (UTC).
        log: Takes one dict per event line. Lines carry Jamf device ids only, except the overdue
            and released_early lines (and the needs_person lines of log_needing), which add the
            serial number and Asset Tag (shape-checked, else null) so an email can name the
            iPad. Device names are never logged.
        clock: Monotonic seconds, for the Jamf deadline (JAMF_DEADLINE_SECONDS).
        started: When the run began on that clock (the handler's start); now if None.
        history: The send history and run state, or None for a caller with no store: the run
            then orders by waiting time alone and releases on the enrollment time Jamf reports,
            whatever its age. A run with writes off keeps the run state too.

    Returns:
        The run's counts. A Jamf-wide failure while writing stops the writes and comes back as
        aborted with abort_error set; other read failures raise.

    Raises:
        JamfError, HttpError, ValueError, TypeError: When the EA or the hold group can't be
            read safely (TypeError, like ValueError: the group's totalCount is not a number).
        ValueError: Also when the store refuses the shape of a record the run made (a coding
            fault). A store that can't be read or written is counted and logged
            (HistoryFailed), never raised.
    """
    if started is None:
        started = clock()

    def fits(seconds: float) -> bool:
        return clock() - started + seconds <= JAMF_DEADLINE_SECONDS

    ea_id = resolve_ea_id(transport, config.ea_name, config.ea_id)
    summary = Summary(writes=config.writes)

    def malformed(reason: str, page: int, row: int) -> None:
        # Where Jamf listed it (the group query sorts by Jamf id) and nothing it held.
        summary.malformed_member += 1
        log({"event": "malformed_member", "reason": reason, "page": page, "row": row})

    members = held_members(
        transport, config.hold_group_id, ea_id, config.ea_name, fits=fits, malformed=malformed
    )
    summary.held_seen = len(members)
    run = _iso(now)
    at = now.replace(microsecond=0)
    held_ids = [m.device_id for m in members]
    records: dict[str, SendRecord] = {}
    known = False
    # The run state, or None when there is no store or it could not be read.
    state: RunState | None = None
    # The recent sends by Jamf id (_recent).
    tracked: dict[str, Tracked] = {}
    # The iPads with a stored row of their own in another shape than the job writes: the
    # run can't tell what it has sent them or accepted for them, so it leaves each alone.
    set_aside: set[str] = set()

    def other_shape(step: str, prefix: str, device_ids: frozenset[str]) -> None:
        """Count and log each iPad whose own row, read at step, has another shape."""
        for device_id in sorted(device_ids, key=int):
            summary.history_failed += 1
            log(
                {
                    "event": "history_unavailable",
                    "step": step,
                    "error": f"{MALFORMED_ROW}:{prefix}{device_id}",
                    "device_id": device_id,
                }
            )

    if history is not None:
        readable = True
        if members:
            try:
                records = history.load(held_ids)
                known = True
                set_aside |= records.malformed
                other_shape("load", "", records.malformed)
            except HistoryError as e:
                readable = False
                summary.history_failed += 1
                log({"event": "history_unavailable", "step": "load", "error": str(e)})
        if readable:
            try:
                state = history.load_state(held_ids)
                tracked = _recent(state.tracked, at)
                # The rows of tracked iPads that have left the hold group, so a release
                # already stored as confirmed is not written again on every run.
                gone = sorted(set(tracked) - set(held_ids), key=int)
                if gone:
                    more = history.load_state(gone)
                    state = state._replace(
                        seen={**more.seen, **state.seen},
                        malformed=state.malformed | more.malformed,
                    )
                set_aside |= state.malformed
                other_shape("load_state", SEEN_PREFIX, state.malformed)
            except HistoryError as e:
                state, tracked = None, {}
                summary.history_failed += 1
                log({"event": "history_unavailable", "step": "load_state", "error": str(e)})
    seen: dict[str, SeenRecord] = dict(state.seen) if state is not None else {}
    last_run = _parse_iso(state.last_run) if state is not None and state.last_run else None
    # Times are compared by their difference, which no time Jamf or the store can hold overflows.
    last_ok = last_run or at - FIRST_RUN_LOOKBACK
    # State is written only after a good read, and no store write is tried after one fails, so a
    # failing table costs the run at most one call's budget (history.CALL_SECONDS).
    writing = [True]

    def write(step: str, call: Callable[[], Any], device_id: str | None = None) -> None:
        if state is None or not writing[0]:
            return
        try:
            call()
        except HistoryError as e:
            writing[0] = False
            summary.history_failed += 1
            line = {"event": "history_unavailable", "step": step, "error": str(e)}
            if device_id is not None:
                line["device_id"] = device_id
            log(line)

    def put_seen(device_id: str, record: SeenRecord) -> None:
        # The run goes by the record whether or not the store took it.
        seen[device_id] = record
        if history is not None:
            write("save_seen", lambda: history.save_seen(device_id, record), device_id)

    def confirm(device_id: str, enrolled: str, *, early: bool = False) -> None:
        """Store enrolled as the time device_id was released for, unless it already is.

        With early, also as the time its release during setup was reported for.
        """
        rec = seen.get(device_id, _NEVER_SEEN)
        early_for = enrolled if early else rec.early_for
        # App check hook (app_check.py).
        offer = (device_id, enrolled)
        if rec.released_for != enrolled:
            summary.confirmed.append(offer)
        elif offer not in summary.confirmed and offer not in summary.reconfirmed:
            summary.reconfirmed.append(offer)
        if rec.released_for != enrolled or rec.early_for != early_for:
            put_seen(
                device_id,
                rec._replace(
                    released_for=enrolled, waiting_since="", waiting_seen="", early_for=early_for
                ),
            )

    def restarted(device_id: str, signal: str) -> None:
        log({"event": "setup_restarted", "device_id": device_id, "signal": signal})

    # The iPads whose management history Jamf would not return on this run, the failure
    # being that iPad's own.
    unread: set[str] = set()
    # History reads in a row, up to now, that were unanswered (unanswered_read).
    unanswered_reads = [0]

    def read(device_id: str, since: datetime) -> SetupHistory | str:
        """The iPad's management history since an enrollment, or why it was not read:
        unanswered_read_limit (MAX_UNANSWERED_READS reads in a row were unanswered, as
        unanswered_read sorts them, so the run makes no more), out_of_time (a full wait for
        the reply does not fit the Jamf deadline) or state_unavailable (the read failed:
        logged and counted, and the iPad's own failure unless Jamf refused the sign-in, which
        stops the run's writes)."""
        if unanswered_reads[0] >= MAX_UNANSWERED_READS:
            return "unanswered_read_limit"
        if not fits(TIMEOUT_SECONDS):
            return "out_of_time"
        try:
            got = setup_history(transport, device_id, since)
        except (HttpError, JamfError) as e:
            if isinstance(e, HttpError) and e.deadline_reached:
                return "out_of_time"
            summary.history_reads += 1
            summary.history_read_failed += 1
            reason = _reason(e) if isinstance(e, HttpError) else "unreadable"
            log({"event": "management_history_unread", "device_id": device_id, "reason": reason})
            if isinstance(e, HttpError) and sign_in_refused(e):
                summary.aborted = True
                summary.abort_error = e
                return "state_unavailable"
            unread.add(device_id)
            if unanswered_read(e):
                unanswered_reads[0] += 1
            else:
                unanswered_reads[0] = 0
            return "state_unavailable"
        summary.history_reads += 1
        unanswered_reads[0] = 0
        return got

    def cleared(m: Member, rec: SeenRecord, since: datetime) -> tuple[SeenRecord, str | None]:
        """Read the management history of m, accepted for the enrollment at since.

        Returns:
            rec with what the read shows (not stored here), and why m is not released on it:
            None when it shows the setup finished SETTLE_AFTER_SETUP ago; setup_not_finished;
            enrollment_not_complete when it shows the setup started again (logged, and rec is
            then void); or a reason of read.
        """
        got = read(m.device_id, since)
        if isinstance(got, str):
            return rec, got
        fell = rec.history_mark != "" and got.count < int(rec.history_mark)
        gone = rec.configured_at != "" and got.configured is None
        if fell or gone:
            restarted(m.device_id, "history")
            return _void(rec, _iso(since)), _ENROLLMENT
        # A finished setup: a DeviceConfigured with a setup's own commands before it.
        done = got.configured
        if done is not None and got.before_configured < SETUP_COMMANDS:
            done = None
        rec = rec._replace(
            history_mark=str(got.count),
            configured_at="" if got.configured is None else _iso(got.configured),
            ready_at="" if done is None else _iso(done + SETTLE_AFTER_SETUP),
        )
        if done is None or now - done < SETTLE_AFTER_SETUP:
            return rec, _SETUP
        return rec, None

    def judge(m: Member, enrolled: str) -> tuple[SeenRecord, str | None]:
        """What this run makes of m, held and not Released, with enrollment time enrolled,
        before any read of its management history.

        Returns:
            Its record with what this run saw, not yet stored, and why it can't be released
            (None when its enrollment is accepted and Jamf does not report it in setup).
        """
        rec = seen.get(m.device_id, _NEVER_SEEN)
        if enrolled in (rec.released_for, rec.void_for):
            return rec, _ENROLLMENT
        # A stored acceptance counts only if the last good run, or a run since, saw the iPad
        # held: one that was out of the hold group for a good run may have been released on it.
        held_at = _parse_iso(rec.held_seen)
        kept = (
            rec.enrolled == enrolled
            and last_run is not None
            and held_at is not None
            and held_at >= last_run
        )
        if not kept:
            if m.last_enrolled is None or last_ok - m.last_enrolled > ACCEPT_MARGIN:
                if rec.enrolled == enrolled:
                    # The acceptance is void for good: the record is stored without it, so
                    # being seen held from here on does not bring it back.
                    rec = rec._replace(
                        enrolled="",
                        configured_at="",
                        history_mark="",
                        ready_at="",
                        unread_at="",
                    )
                return rec, _ENROLLMENT
            # Accepted on this run. A wait, a finished setup or a count stored before it was
            # another enrollment's, or this one's before the iPad left the hold group.
            rec = rec._replace(
                enrolled=enrolled,
                waiting_since="",
                waiting_seen="",
                configured_at="",
                history_mark="",
                read_at="",
                ready_at="",
                unread_at="",
            )
        if m.awaiting_configuration is True:
            # Jamf reports it in setup now, whatever an earlier read of its history showed.
            return rec._replace(ready_at=""), _SETUP
        return rec, None

    def waiting(rec: SeenRecord) -> datetime | None:
        """When the wait rec holds began; None when it holds none, or one no run has seen
        for WAIT_GAP."""
        since, last = _parse_iso(rec.waiting_since), _parse_iso(rec.waiting_seen)
        return None if since is None or last is None or at - last > WAIT_GAP else since

    def wait(m: Member, rec: SeenRecord, reason: str, *, settling: bool = False) -> None:
        """m waits from this run on, or goes on waiting. settling: the read just made showed
        its setup finished, less than SETTLE_AFTER_SETUP ago. It waits for that time and for
        no setup: a wait it had is over, and no person is told of it."""
        if settling:
            put_seen(m.device_id, rec._replace(waiting_since="", waiting_seen="", held_seen=run))
            summary.setup_not_finished += 1
            log({"event": "release_deferred", "device_id": m.device_id, "reason": reason})
            return
        since = waiting(rec) or at
        put_seen(
            m.device_id, rec._replace(waiting_since=_iso(since), waiting_seen=run, held_seen=run)
        )
        if reason == _SETUP:
            summary.setup_not_finished += 1
        else:
            summary.enrollment_not_complete += 1
        log({"event": "release_deferred", "device_id": m.device_id, "reason": reason})
        waited_long(m, since)

    def waited_long(m: Member, since: datetime) -> None:
        """m waits since then. Once that is overdue_after it needs a person, on every run,
        read at its turn or passed by: notify sends the one email of its wait on the first
        run that can.

        The email is kept under the enrollment time Jamf shows (told_for), accepted or not:
        an iPad waiting for a new enrollment shows the old one for the whole wait, so a wait
        that starts over (no run saw it for WAIT_GAP: the job did not run, or the iPad left
        the hold group and came back) is not emailed a second time. The wait's start stands
        in only for an iPad Jamf shows no enrollment time for."""
        waited = at - since
        if waited < config.overdue_after:
            return
        told_for = m.last_enrolled if m.last_enrolled is not None else since
        summary.needs_person += 1
        summary.needing.append(
            {
                "device_id": m.device_id,
                "status": "held_without_enrollment",
                "enrolled": _iso(since),
                "told_for": _iso(told_for),
                "minutes_since_enrolled": int(waited.total_seconds() // 60),
                "serial": m.serial,
                "asset_tag": m.asset_tag,
                "sends": 0,
                "first_sent": None,
                "last_sent": None,
            }
        )

    # Only sends for the iPad's current enrollment count; an older row is a past enrollment's.
    current: dict[str, SendRecord] = {
        m.device_id: records[m.device_id]
        for m in members
        if m.device_id in records
        and m.last_enrolled is not None
        and records[m.device_id].enrolled == _iso(m.last_enrolled)
    }
    # The members held overdue_after since enrolling, but for the ones that wait. Counted
    # and logged at the end of the run (finish): an iPad due here may be put to wait when its
    # management history is read.
    overdue_members: list[Member] = []
    released_now: set[str] = set()
    due: list[tuple[Member, int]] = []
    # The accepted iPads old enough to release: each one's record as this run judged it,
    # seen held now. It is stored with what the run makes of the iPad: at its turn, or when
    # the run passes it by.
    pending: dict[str, SeenRecord] = {}
    for m in members:
        if m.device_id in set_aside:
            summary.deferred += 1
            log(
                {
                    "event": "release_deferred",
                    "device_id": m.device_id,
                    "reason": "state_unavailable",
                }
            )
            continue
        if (
            state is not None
            and m.shared_ipad is True
            and m.release_value != (RELEASED,)
            and m.last_enrolled is not None
        ):
            rec, reason = judge(m, _iso(m.last_enrolled))
            young = now - m.last_enrolled < config.release_after
            if reason == _SETUP and young:
                # Too soon after enrolling to release whatever setup shows: not yet due.
                reason = None
            if reason is not None:
                wait(m, rec, reason)
                continue
            if young:
                put_seen(
                    m.device_id, rec._replace(waiting_since="", waiting_seen="", held_seen=run)
                )
            else:
                pending[m.device_id] = rec._replace(held_seen=run)
        if (
            state is not None
            and m.shared_ipad is True
            and m.release_value == (RELEASED,)
            and m.last_enrolled is not None
        ):
            confirm(m.device_id, _iso(m.last_enrolled))
        # Anything still in the hold group this long after enrolling has no auto-install apps,
        # whatever the reason, including a Released value the group has not caught up with.
        age = None if m.last_enrolled is None else now - m.last_enrolled
        if age is not None and age >= config.overdue_after:
            overdue_members.append(m)
        reason = None
        if m.shared_ipad is not True:
            # Defense in depth: the hold group should hold only Shared iPads.
            reason = "not_shared_ipad"
            summary.not_shared_ipad += 1
        elif m.release_value == (RELEASED,):
            # Smart group membership can lag the write by a run; never write twice.
            reason = "already_released"
            summary.already_released += 1
        elif m.last_enrolled is None:
            reason = "missing_enrolled_date"
            summary.missing_enrolled_date += 1
        if reason == "missing_enrolled_date":
            summary.needing.append(_needing(m, "no_enrolled_date", None, None))
        if reason or m.last_enrolled is None:
            log({"event": "skipped", "device_id": m.device_id, "reason": reason})
            continue
        age = now - m.last_enrolled
        if age < config.release_after:
            summary.not_yet_due += 1
            continue
        due.append((m, int(age.total_seconds() // 60)))
    summary.due = len(due)
    due = send_order(due, {d: r.sends for d, r in current.items()})

    # The iPads a person has been told of as held and waiting in their current enrollment:
    # those whose needs-a-person mark has it for the waiting family, with one of
    # WAITING_STATUSES. Only an iPad whose enrollment is overdue_after old can have one, so
    # only those are asked for.
    told_of: set[str] = set()
    ask = {m.device_id: _iso(m.last_enrolled) for m in overdue_members if m.last_enrolled}
    ask = {d: enrolled for d, enrolled in ask.items() if d in pending}
    if history is not None and ask:
        try:
            told_marks = history.load_notified(sorted(ask, key=int))
            marks = told_marks.marks
            # A mark orders the turns and decides no release, so its iPad keeps its turn.
            other_shape("load_notified", NOTIFIED_PREFIX, told_marks.malformed)
        except HistoryError as e:
            marks = {}
            summary.history_failed += 1
            log({"event": "history_unavailable", "step": "load_notified", "error": str(e)})
        waits = {d: mark[WAITING_FAMILY] for d, mark in marks.items() if WAITING_FAMILY in mark}
        told_of = {
            d
            for d, (told_for, statuses) in waits.items()
            if ask.get(d) == told_for and statuses & WAITING_STATUSES
        }

    def told(m: Member) -> bool:
        return m.device_id in told_of

    def read_last(m: Member) -> str:
        return pending.get(m.device_id, _NEVER_SEEN).read_at

    # The order of the turns that do not go by enrollment (take_turns). The iPads never sent
    # for their enrollment keep theirs ahead of every iPad sent before (send_order). Among
    # each, the one read least recently goes first, so the iPads a run had no time to read
    # are the first the next run reads; then those a person has been told of as held and
    # waiting go last.
    due.sort(key=lambda d: (d[0].device_id in current, read_last(d[0]), told(d[0])))

    def passed_by(m: Member, reason: str) -> None:
        """m, due, is not sent on this run and its history said nothing of it: its turn did
        not come, or its read failed. It stays due and is deferred. A wait it had goes on,
        so the read that next finds it waiting does not begin another and tell a person
        twice; none is started. While that wait goes on an iPad whose turn did not come was
        last read waiting for its setup, so it is not overdue. One whose read Jamf failed
        stays overdue whatever it waited for: a failed read says nothing of its setup, and
        its overdue status (history_unreadable) is how a person hears of it. One whose turn
        did not come needs a person once its wait is overdue_after long, like one read at
        its turn (waited_long): a wait in pending is a wait for its setup. One whose last
        read showed its setup finished (ready_at) waits for a send and for no setup: a wait
        its row holds is ended, and no person is told of one."""
        rec = pending.pop(m.device_id, None)
        if rec is not None:
            since = waiting(rec)
            if rec.ready_at != "":
                # Its last read showed its setup finished: it waits for a send.
                rec = rec._replace(waiting_since="", waiting_seen="")
            elif since is not None:
                rec = rec._replace(waiting_seen=run)
                if m.device_id not in unread:
                    if m in overdue_members:
                        overdue_members.remove(m)
                    waited_long(m, since)
            put_seen(m.device_id, rec)
        summary.deferred += 1
        log({"event": "release_deferred", "device_id": m.device_id, "reason": reason})

    def turn(m: Member) -> str | None:
        """m's turn to be sent: read its management history and store what it shows.

        Returns:
            None to send m. enrollment_not_complete or setup_not_finished when the read did
            not clear it: m waits from here, is neither due nor overdue, and took no turn.
            Any other reason (of read): the read failed, and m is still to be passed by.
        """
        rec = pending.pop(m.device_id, None)
        if rec is None or m.last_enrolled is None:
            return None  # no store: the run goes by what Jamf reports
        rec, why = cleared(m, rec, m.last_enrolled)
        if why not in _NOT_READ:
            # Jamf answered or failed: a read was made.
            failed = why not in (None, _SETUP, _ENROLLMENT)
            rec = rec._replace(read_at=run, unread_at=run if failed else "")
        if why is None:
            put_seen(m.device_id, rec._replace(waiting_since="", waiting_seen=""))
        elif why in (_SETUP, _ENROLLMENT):
            summary.due -= 1
            if m in overdue_members:
                overdue_members.remove(m)
            wait(m, rec, why, settling=why == _SETUP and rec.ready_at != "")
        else:
            pending[m.device_id] = rec
        return why

    def not_sent(m: Member, read_before: str) -> None:
        """m's read at its turn showed it ready, and the run had no time left to send it.
        Its record goes back to the read it had before, so where turns go by the last read
        the next run reads it in the place it had on this one, not behind every iPad this
        run did not get to."""
        rec = seen.get(m.device_id)
        if rec is not None:  # None with no store: nothing was stamped
            put_seen(m.device_id, rec._replace(read_at=read_before))

    # Send rows are written only after a good read (a write with no row read first would store
    # sends=1 over the real count) and stop after the first failed store write. After a good read
    # a send whose row was not written is still counted for this run's overdue status lines, so
    # the email never calls an iPad this run sent "not sent yet"; the next run reads the table
    # and has lost it.
    def note(m: Member, outcome: str) -> None:
        if history is None or m.last_enrolled is None or not known:
            return
        enrolled, previous = _iso(m.last_enrolled), current.get(m.device_id)
        if outcome != "refused" and state is not None:
            # Jamf took the write: the runs that follow check where it landed.
            tracked[m.device_id] = Tracked(m.device_id, enrolled, run)
        current[m.device_id] = next_record(previous, enrolled, outcome, run)
        if writing[0]:
            try:
                current[m.device_id] = history.record(m.device_id, enrolled, outcome, run, previous)
            except HistoryError as e:
                writing[0] = False
                summary.history_failed += 1
                log(
                    {
                        "event": "history_unavailable",
                        "step": "record",
                        "error": str(e),
                        "device_id": m.device_id,
                    }
                )
        if outcome == "released":
            confirm(m.device_id, enrolled)

    def verify(kept: tuple[Tracked, ...]) -> None:
        """Check each tracked send against what Jamf reads now.

        An iPad in the hold group is checked as the group read found it. That covers every
        iPad this run just sent: each was read held and not Released, so a write that may not
        have landed yet is never judged by this run. A send to an iPad set aside for its
        row is not judged: it stays tracked, for TRACK_FOR, for a run that can read the row.
        """
        kept = tuple(t for t in kept if t.device_id not in set_aside)
        found = {m.device_id: m for m in members}
        ask = [t.device_id for t in kept if t.device_id not in found][:PAGE_SIZE]
        if ask and not summary.aborted:
            skipped = not fits(TIMEOUT_SECONDS)
            if not skipped:
                try:
                    found.update(read_tracked(transport, ask, ea_id, config.ea_name))
                except (HttpError, JamfError) as e:
                    if isinstance(e, HttpError) and e.deadline_reached:
                        skipped = True
                    else:
                        reason = _reason(e) if isinstance(e, HttpError) else "unreadable"
                        log({"event": "tracked_check_failed", "reason": reason})
                        summary.aborted = True
                        summary.abort_error = e
            if skipped:
                # The sends stay tracked, so the next run checks them.
                log({"event": "tracked_check_skipped", "reason": "out_of_time", "count": len(ask)})
        # A send whose iPad still shows the enrollment time it was for is judged by its
        # management history, read newest send first while the run has time.
        moved: set[str] = set()
        check: list[tuple[Tracked, datetime]] = []
        for t in kept:
            m = found.get(t.device_id)
            if (
                m is None
                or m.release_value != (RELEASED,)
                or m.last_enrolled is None
                or _iso(m.last_enrolled) != t.enrolled
            ):
                continue
            if seen.get(t.device_id, _NEVER_SEEN).early_for == t.enrolled:
                # Already reported for this send.
                moved.add(t.device_id)
                continue
            check.append((t, m.last_enrolled))
        for t, since in reversed(check):
            if summary.aborted:
                break
            got = read(t.device_id, since)
            if got in _NOT_READ:
                break
            if isinstance(got, str):
                continue
            rec, sent = seen.get(t.device_id, _NEVER_SEEN), _parse_iso(t.sent_at)
            if got.configured is None:
                # No finished setup since the time it was released for: one that started
                # again emptied the history.
                counted = rec.enrolled == t.enrolled and rec.history_mark != ""
                if counted and got.count < int(rec.history_mark):
                    moved.add(t.device_id)
            elif sent is not None and got.configured > sent:
                moved.add(t.device_id)
        for t in kept:
            m = found.get(t.device_id)
            if m is None or m.release_value != (RELEASED,) or m.last_enrolled is None:
                continue
            enrolled, sent = _iso(m.last_enrolled), _parse_iso(t.sent_at)
            # The release landed during a setup when an enrollment finished after it was
            # decided, or when its history shows a setup started or ended since the send.
            during_setup = t.device_id in moved or (
                sent is not None
                and enrolled != t.enrolled
                and sent - m.last_enrolled < config.release_after
            )
            if not during_setup:
                if enrolled == t.enrolled:
                    confirm(t.device_id, enrolled)
                continue
            reported = seen.get(t.device_id, _NEVER_SEEN).early_for
            if reported not in (enrolled, t.enrolled):
                # The iPad now counts as released for that time, so erased again and held
                # with the same time it waits; and the report is stored, so the line and
                # the counts are made once for this send.
                reported = enrolled
                confirm(t.device_id, enrolled, early=True)
                summary.released_early += 1
                summary.needs_person += 1
                log(
                    {
                        "event": "released_early",
                        "device_id": t.device_id,
                        "enrolled": enrolled,
                        "sent_at": t.sent_at,
                        "serial": m.serial,
                        "asset_tag": m.asset_tag,
                    }
                )
            else:
                # Reported on an earlier run; the enrollment time may have changed since.
                confirm(t.device_id, enrolled)
            # Listed on every run that checks the send, under the time it was reported for:
            # notify emails an iPad once for that time, so this only sends an email an
            # earlier run could not.
            summary.needing.append(
                {
                    "device_id": t.device_id,
                    "status": "released_during_setup",
                    "enrolled": reported,
                    "minutes_since_enrolled": int((at - m.last_enrolled).total_seconds() // 60),
                    "serial": m.serial,
                    "asset_tag": m.asset_tag,
                    "sends": 1,
                    "first_sent": t.sent_at,
                    "last_sent": t.sent_at,
                }
            )

    def finish() -> None:
        """The end of a run that read its state (or has no store): store the recent sends,
        check them, store the run's start, then log each overdue iPad and its status."""
        if history is not None and state is not None:
            kept = tuple(sorted(tracked.values(), key=lambda t: (t.sent_at, int(t.device_id))))
            if kept != state.tracked:
                write("save_tracked", lambda: history.save_tracked(kept))
            verify(kept)
            write("save_last_run", lambda: history.save_last_run(run))
        statuses()

    def statuses() -> None:
        summary.overdue = len(overdue_members)
        for m in overdue_members:
            enrolled = m.last_enrolled or now
            log(
                {
                    "event": "overdue",
                    "device_id": m.device_id,
                    "minutes_since_enrolled": int((now - enrolled).total_seconds() // 60),
                    "enrolled": _iso(enrolled),
                    "serial": m.serial,
                    "asset_tag": m.asset_tag,
                    "run": _iso(now),
                }
            )
        for m in overdue_members:
            rec = current.get(m.device_id)
            status = _with_writes(
                overdue_status(
                    m, rec, m.device_id in released_now, known, now, unread=m.device_id in unread
                ),
                config.writes,
                m,
            )
            if status in NEEDS_PERSON:
                summary.needs_person += 1
                summary.needing.append(_needing(m, status, rec, now))
            log(
                {
                    "event": "overdue_status",
                    "device_id": m.device_id,
                    "status": status,
                    "sends": rec.sends if rec else 0,
                    "first_sent": rec.first_sent if rec else None,
                    "last_sent": rec.last_sent if rec else None,
                    "run": _iso(now),
                }
            )

    if history is not None and state is None:
        # The run can't tell which enrollment times it has accepted or released, so it sends
        # nothing and writes nothing over rows it did not read.
        for m, _minutes in due:
            summary.deferred += 1
            log(
                {
                    "event": "release_deferred",
                    "device_id": m.device_id,
                    "reason": "state_unavailable",
                }
            )
        statuses()
        return summary

    # The due iPads never sent for their enrollment are of three kinds. Unreadable: its last
    # read failed (unread_at). Known ready: the last read of its management history showed
    # its setup finished (ready_at). Unknown: never read, or last read with no finished
    # setup.
    def kind_of(m: Member) -> str:
        rec = pending.get(m.device_id, _NEVER_SEEN)
        if rec.unread_at != "":
            return "unreadable"
        return "known" if rec.ready_at != "" else "unknown"

    def oldest_first(entry: tuple[Member, int, str]) -> tuple[datetime, int]:
        m = entry[0]
        return (m.last_enrolled or now, int(m.device_id))

    never_sent = [(m, minutes, kind_of(m)) for m, minutes in due if m.device_id not in current]
    in_order = sorted((e for e in never_sent if e[2] != "unreadable"), key=oldest_first)
    last = [e for e in never_sent if e[2] == "unreadable"]
    again = [(m, minutes, "sent") for m, minutes in due if m.device_id in current]

    # Set once a call was stopped for the run's time: the run starts no other device.
    out_of_time = [False]
    # Seconds this run's reads of iPads not known ready have taken (READ_FIRST_SECONDS).
    spent = [0.0]

    def take_turns(
        blocked: Callable[[], str | None], send: Callable[[Member, int, str], None]
    ) -> None:
        """The run's turns (run_release, Turns): the iPads never sent by enrollment, then
        the ones those turns left unread and the unreadable ones, then the iPads sent
        before.

        Args:
            blocked: Why the run sends no more now (a release_deferred reason), or None.
            send: Sends to an iPad just read ready: the member, its whole minutes since
                enrolling, and the read it had before this run's.
        """

        def take(m: Member, minutes: int, kind: str) -> None:
            reason = blocked()
            if reason is not None:
                # With the run's sends used up, an iPad never sent and not known ready is
                # still read, to learn whether it is, while that leaves the time of the
                # steps that follow.
                learn = kind in ("unknown", "unreadable") and reason in _SENDS_USED_UP
                if not (learn and fits(LEARN_SECONDS)):
                    passed_by(m, reason)
                    return
            read_before = read_last(m)
            began = clock()
            why = turn(m)
            if kind == "unknown":
                spent[0] += clock() - began
            if why in (_SETUP, _ENROLLMENT):
                return
            if why is not None or reason is not None:
                # Its read failed, or it is ready and the run's sends are used up.
                out_of_time[0] = out_of_time[0] or why == "out_of_time"
                passed_by(m, why or reason or "")
                return
            send(m, minutes, read_before)

        over: list[tuple[Member, int, str]] = []
        for m, minutes, kind in in_order:
            if kind == "unknown" and spent[0] >= READ_FIRST_SECONDS:
                over.append((m, minutes, kind))
            else:
                take(m, minutes, kind)
        # never_sent is in the order of due: the least recently read first.
        late = {e[0].device_id for e in (*over, *last)}
        for m, minutes, kind in (*(e for e in never_sent if e[0].device_id in late), *again):
            take(m, minutes, kind)

    if not config.writes:
        # A preview can't know which writes Jamf would refuse, so it shows the first ones a
        # live run tries; a live run goes further down the list for each refusal.
        def preview_blocked() -> str | None:
            if summary.aborted:
                return "run_aborted"
            if summary.would_release >= config.max_releases:
                return "per_run_limit"
            return None

        def would_send(m: Member, minutes: int, _read_before: str) -> None:
            summary.would_release += 1
            log(
                {
                    "event": "would_release",
                    "device_id": m.device_id,
                    "minutes_since_enrolled": minutes,
                }
            )

        take_turns(preview_blocked, would_send)
        finish()
        return summary
    # Unanswered calls (a write or its read-back) on this run.
    unanswered = [0]
    # Writes Jamf answered with a per-device error (PER_DEVICE_REFUSALS) don't count toward the
    # per-run limit, which caps the writes Jamf took or may still be working on, so iPads Jamf
    # refuses every run can't hold the slots a cart needs. A run still stops after twice the
    # limit in refusals, so a Jamf refusing every write gets a bounded number of them.
    refused = [0]

    def blocked() -> str | None:
        if summary.aborted:
            # Jamf-wide failure earlier in this run: log the rest so none goes unrecorded.
            return "run_aborted"
        if refused[0] >= 2 * config.max_releases:
            return "refusal_limit"
        if summary.attempted - refused[0] >= config.max_releases:
            return "per_run_limit"
        # Two tokens (TOKEN_TIMEOUT_SECONDS each), the write and the read-back
        # (WRITE_TIMEOUT_SECONDS each): DEVICE_RESERVE_SECONDS. A 401
        # refetch can take longer; then the transport's own deadline stops the call (JamfClient
        # deadline).
        if out_of_time[0] or not fits(DEVICE_RESERVE_SECONDS):
            return "out_of_time"
        if unanswered[0] >= MAX_UNANSWERED_SENDS:
            return "unanswered_limit"
        return None

    def send(m: Member, _minutes: int, read_before: str) -> None:
        if not fits(DEVICE_RESERVE_SECONDS):
            out_of_time[0] = True
            not_sent(m, read_before)
            passed_by(m, "out_of_time")
            return
        summary.attempted += 1
        try:
            set_released(transport, m.device_id, config.ea_name)
        except HttpError as e:
            if e.deadline_reached:
                # Never sent: this one and the rest wait for the next run.
                summary.attempted -= 1
                summary.deferred += 1
                out_of_time[0] = True
                not_sent(m, read_before)
                log(
                    {"event": "release_deferred", "device_id": m.device_id, "reason": "out_of_time"}
                )
                return
            if e.no_reply:
                # Jamf finishes it later; confirmation is the iPad leaving the hold group.
                summary.sent += 1
                unanswered[0] += 1
                log(
                    {
                        "event": "release_sent",
                        "device_id": m.device_id,
                        "reason": "no_reply",
                    }
                )
                note(m, "sent")
                return
            summary.failed += 1
            log({"event": "release_failed", "device_id": m.device_id, "reason": _reason(e)})
            if e.status in PER_DEVICE_REFUSALS and not e.token_failure:
                refused[0] += 1
                note(m, "refused")
                return
            summary.aborted = True
            summary.abort_error = e
            return
        try:
            back = read_member(transport, m.device_id, ea_id, config.ea_name)
        except HttpError as e:
            if e.deadline_reached:
                # Jamf answered the write; the read-back was never sent.
                summary.sent += 1
                out_of_time[0] = True
                log(
                    {
                        "event": "release_sent",
                        "device_id": m.device_id,
                        "reason": "read_back_not_sent",
                    }
                )
                note(m, "sent")
                return
            if e.no_reply:
                # Jamf took the write; a slow read-back says nothing about it failing.
                summary.sent += 1
                unanswered[0] += 1
                log(
                    {
                        "event": "release_sent",
                        "device_id": m.device_id,
                        "reason": "read_back_no_response",
                    }
                )
                note(m, "sent")
                return
            # Jamf accepted the write, so the device is sent, never failed: failed means Jamf
            # refused or never received the write, or a read-back showed it did not stick. A
            # Jamf-wide refusal (or a call that never reached Jamf) still stops the run, and the
            # run's error alarm reports it.
            summary.sent += 1
            log(
                {
                    "event": "release_sent",
                    "device_id": m.device_id,
                    "reason": (
                        "read_back_token_failed"
                        if e.token_failure
                        else f"read_back_http_{e.status}"
                        if e.status is not None
                        else "read_back_not_reached"
                    ),
                }
            )
            note(m, "sent")
            if e.status in PER_DEVICE_REFUSALS and not e.token_failure:
                return
            summary.aborted = True
            summary.abort_error = e
            return
        if back is None or back.release_value != (RELEASED,):
            summary.failed += 1
            log(
                {
                    "event": "release_failed",
                    "device_id": m.device_id,
                    "reason": "read_back_mismatch",
                }
            )
            note(m, "mismatch")
        else:
            summary.released += 1
            released_now.add(m.device_id)
            log({"event": "released", "device_id": m.device_id})
            note(m, "released")

    take_turns(blocked, send)
    finish()
    return summary


def _recent(sends: tuple[Tracked, ...], at: datetime) -> dict[str, Tracked]:
    """The tracked sends a run keeps, by Jamf id.

    Args:
        sends: The stored list.
        at: The run's time (UTC, whole seconds).

    Returns:
        The sends no older than TRACK_FOR whose id is digits and whose time reads. A later send
        to the same iPad takes the place of its earlier one, so a send is never checked against
        an enrollment the job has since released on.
    """
    kept: dict[str, Tracked] = {}
    for t in sends:
        sent = _parse_iso(t.sent_at)
        if sent is None or at - sent > TRACK_FOR or not _DIGITS.fullmatch(t.device_id):
            continue
        earlier = kept.get(t.device_id)
        if earlier is None or earlier.sent_at <= t.sent_at:
            kept[t.device_id] = t
    return kept


def _reason(e: HttpError) -> str:
    if e.token_failure:
        return "token_failed"
    return f"http_{e.status}" if e.status is not None else "no_response"
