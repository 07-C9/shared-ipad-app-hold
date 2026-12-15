# ABOUTME: Alarm forwarder: one plain email per CloudWatch alarm from SNS to the alert recipient,
# ABOUTME: with a sentence subject, what happened, means and to do, and each iPad the log names.
from __future__ import annotations

import json
import os
import re
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any, NamedTuple

# Alert email layout: subject
# "[Project] <plain sentence>" with no state words, "(RECOVERED)" on a clear and "(HEALTH)" for
# the forwarder's own alarms; body opens What happened / What it means / What to do, then
# labeled fields, the evidence rows (capped at 25), a short "For reference" block and a footer.
# Never CloudWatch's reason text, the alarm description or "old -> new" states.

# Read from the function's environment at call time (Terraform sets them), so one package serves
# any Jamf Pro server. A value of the wrong shape falls back to the default.
DEFAULT_REPO_URL = "https://github.com/example/shared-ipad-app-hold"
DEFAULT_JAMF_URL = "https://jamf.example.org"
# Jamf's own name for the inventory field the release job reads (general.assetTag).
DEFAULT_ASSET_TAG_LABEL = "Asset Tag"
# The name of the release extension attribute the emails tell a person to set (release_ea_name).
DEFAULT_EA_NAME = "Shared iPad App Release"
# The Region for console links when Lambda's AWS_REGION is missing (the preview CLI).
DEFAULT_REGION = "us-east-1"
# Time zone for the times in alert emails; each time is also given in UTC.
DEFAULT_TIME_ZONE = "America/Los_Angeles"
_URL = re.compile(
    r"https://[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]{0,200})?", re.ASCII
)
_ZONE = re.compile(r"[A-Za-z][A-Za-z0-9_+-]{0,30}(/[A-Za-z0-9_+-]{1,30}){0,2}", re.ASCII)
_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9 #._-]{0,39}", re.ASCII)
_EA_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9 #._()-]{0,99}", re.ASCII)
_REGION = re.compile(r"[a-z]{2}(-[a-z]+)+-[0-9]", re.ASCII)


def _setting(name: str, shape: re.Pattern[str], default: str) -> str:
    """The environment value of name when it matches shape in full, else default."""
    value = os.environ.get(name, "").strip()
    return value if shape.fullmatch(value) else default


def jamf_url() -> str:
    """The Jamf Pro base URL the email links use (JAMF_URL), without a trailing slash."""
    return _setting("JAMF_URL", _URL, DEFAULT_JAMF_URL).rstrip("/")


def repo_url() -> str:
    """The code link in each email's footer (REPO_URL)."""
    return _setting("REPO_URL", _URL, DEFAULT_REPO_URL)


def asset_tag_label() -> str:
    """The label for the Jamf asset tag in subjects and rows (ASSET_TAG_LABEL)."""
    return _setting("ASSET_TAG_LABEL", _LABEL, DEFAULT_ASSET_TAG_LABEL)


def ea_name() -> str:
    """The release extension attribute's name in each "set it by hand" step (EA_NAME)."""
    return _setting("EA_NAME", _EA_NAME, DEFAULT_EA_NAME)


def aws_region() -> str:
    """The Region of the console links (AWS_REGION, which Lambda sets to the function's Region)."""
    return _setting("AWS_REGION", _REGION, DEFAULT_REGION)


def _named(text: str) -> str:
    """A next step with the release extension attribute's name filled in ({ea_name})."""
    return text.format(ea_name=ea_name())


_PREFIX = "jamf-automations-"
OVERDUE_KEY = "shared-ipad-release-overdue"
NEEDS_PERSON_KEY = "shared-ipad-release-needs-person"
# The alarms whose email lists each held iPad from the release log.
LIST_KEYS = frozenset({OVERDUE_KEY, NEEDS_PERSON_KEY})
# The overdue alarm's period is 5 minutes and the job runs every 5 minutes, so 15 minutes before
# the alarm's state change covers the runs that tripped it with room for a late datapoint.
LOG_WINDOW = timedelta(minutes=15)
# One FilterLogEvents page holds up to 10,000 events or 1 MB; 10 pages cover far more lines than
# the hold group can produce.
MAX_LOG_PAGES = 10
# The logs and SES clients' limits (botocore Config; its defaults are 60 s connect and 60 s read,
# past the forwarder's 30 s timeout). One attempt: a failed log read still sends the email, with
# the read error in it; a failed send fails the invocation, Lambda retries it, and the dead-letter
# queue keeps it.
CLIENT_CONFIG: dict[str, Any] = {
    "connect_timeout": 2,
    "read_timeout": 5,
    "retries": {"total_max_attempts": 1, "mode": "standard"},
}
# The longest one page read can take at those limits, and the time kept for composing and sending
# the email after the last page (one SES call at those limits). A page starts only if both still
# fit in the invocation.
LOG_CALL_SECONDS = 8
SEND_SECONDS = 10
MAX_ROWS = 25
_DIGITS = re.compile(r"[0-9]{1,12}", re.ASCII)
_SERIAL = re.compile(r"[A-Z0-9]{8,14}", re.ASCII)
_ASSET_TAG = re.compile(r"[0-9]{1,20}", re.ASCII)
_ENROLLED = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", re.ASCII)


class Alarm(NamedTuple):
    """The plain words for one alarm."""

    topic: str  # what the alarm watches, for "can't be checked" mail
    subject: str  # the alarm's subject sentence
    recovered: str  # the clear's subject sentence (also its What happened line)
    happened: str
    means: str
    todo: str


# Alarm name (after the prefix) -> its words. Every alarm in infra/aws/alarms.tf has an entry;
# tests/test_alerting_infra.py checks that, and tests/test_alerting_forwarder.py checks each one
# renders. The overdue subject and What happened lines are built with the iPad count instead.
ALARMS: dict[str, Alarm] = {
    "shared-ipad-release-errors": Alarm(
        "Shared iPad release run failures",
        "A Shared iPad release run failed",
        "Shared iPad release runs are working again",
        "A run of the Shared iPad release job failed with a Lambda error.",
        "A failed run may have released none, some or all of the held iPads that were due; "
        "Logs says which. A refused write still releases the rest; a send history or state "
        "that can't be read releases nothing that run; a run whose management history reads "
        "all failed releases nothing either; a hold group record the job can't read as an "
        "iPad is left out and the rest are released; a Jamf outage stops the run, and the "
        "iPads it had not sent wait. Nothing is lost: later runs release every held "
        "iPad that is due, up to the per-run limit each run.",
        "Open Logs for the error. A Jamf 401 or 403 points at the API client or its secret "
        "(README, Jamf API client); history_unavailable names the error; "
        "management_history_unread names the iPad whose management history Jamf would not "
        "return (open its record in Jamf); malformed_member gives the page and row Jamf "
        "listed such a record at (100 a page, by Jamf id), so check that device in the hold "
        "group; anything else, fix "
        "the cause and the next scheduled run retries.",
    ),
    "shared-ipad-release-throttles": Alarm(
        "Shared iPad release run throttles",
        "A Shared iPad release run was throttled",
        "Shared iPad release runs are starting again",
        "Lambda refused to start a release run because the function's one reserved slot was "
        "in use.",
        "Lambda tries a throttled run again for up to 4 minutes, then drops it. A run still "
        "going when the next one is due usually means Jamf is slow; held iPads wait for the "
        "next run that starts.",
        "Check the duration of recent runs in the Console and the Jamf API response times in Logs.",
    ),
    "shared-ipad-release-duration": Alarm(
        "Shared iPad release run times",
        "A Shared iPad release run came close to its time limit",
        "Shared iPad release runs are back inside their time limit",
        "A release run took more than 80 percent of the function's time limit.",
        "A slightly slower run would be stopped part way, and the iPads it had not reached "
        "would wait for the next run.",
        "Check Logs for slow Jamf calls and how many iPads were held. Raise the timeout by PR "
        "only once the cause is known.",
    ),
    "shared-ipad-release-failed": Alarm(
        "Shared iPad release write failures",
        "Jamf refused the release write on one or more held Shared iPads",
        "Shared iPad release writes are working again",
        "Jamf refused the release job's write of the extension attribute Shared iPad App "
        "Release on one or more held iPads, the request never reached Jamf, the job could not "
        "get a Jamf sign-in token before the write, or Jamf read the value back wrong. A slow "
        "reply is not counted here; the overdue alarm covers that.",
        "Those iPads stay held and have no auto-install apps yet. Later runs try them again, "
        "so this repeats until the write works.",
        "Find each iPad by its release_failed line in Logs (it names the Jamf id), check its "
        "record in Jamf, then watch the next run.",
    ),
    OVERDUE_KEY: Alarm(
        "Shared iPads held past their overdue time",
        "Shared iPads are still held past their overdue time and have no apps",
        "Held Shared iPads are getting their apps again",
        "Shared iPads are still in the app hold group past their overdue time.",
        "Those iPads have none of their auto-install apps yet. Each one below has its own "
        "status from the release job's last finished run.",
        "Follow each iPad's Status. Only an iPad whose status says to set its value by hand, "
        "check the hold group, or open it in Jamf needs a person; the others leave the hold group "
        "by themselves unless the errors alarm also went off. If one of them later needs a "
        "person, it gets its own email naming it.",
    ),
    NEEDS_PERSON_KEY: Alarm(
        "Shared iPads that need a person",
        "Shared iPads need a person to get their apps",
        "No Shared iPad needs a person now",
        "Shared iPads have a status that needs a person.",
        "The release job can't finish those iPads on its own, so they stay without their "
        "auto-install apps, or some of them, until someone acts. The ones that need a person "
        "are listed first, then any other overdue iPad.",
        "Follow each iPad's Status. This alarm email comes once while it stays on, but every "
        "iPad that needs a person, now or later, also gets its own email naming it and its "
        "fix.",
    ),
    "shared-ipad-release-not-run": Alarm(
        "Shared iPad release job runs",
        "The Shared iPad release job has not run in 15 minutes",
        "The Shared iPad release job is running again",
        "The release job has not completed a run in the last 15 minutes.",
        "Held Shared iPads are not being released, so newly set-up iPads stay without their "
        "auto-install apps until it runs again.",
        "Check the schedule state and the function in the Console; a run errors alarm "
        "usually says why.",
    ),
    "shared-ipad-release-schedule-dlq-depth": Alarm(
        "scheduled Shared iPad release run starts",
        "A scheduled Shared iPad release run could not start",
        "Scheduled Shared iPad release runs are starting again",
        "EventBridge Scheduler could not start a release run.",
        "That run did not happen. The next run 5 minutes later reads the hold group again, so "
        "nothing is lost unless this keeps happening.",
        "Read the message in the schedule dead-letter queue (it names the error), fix the "
        "cause, then purge the queue so the alarm clears.",
    ),
    "forwarder-dlq-depth": Alarm(
        "undelivered alert emails",
        "An alert email from jamf-automations could not be delivered",
        "The jamf-automations alert dead-letter queue is empty again",
        "An alarm notification failed delivery and is waiting in the forwarder dead-letter queue.",
        "An alarm happened that nobody was emailed about.",
        "Read the message in the queue in the Console and check the alarm it names.",
    ),
    "forwarder-throttles": Alarm(
        "alert forwarder throttles",
        "The jamf-automations alert forwarder was throttled",
        "The jamf-automations alert forwarder is no longer throttled",
        "The function that emails alarms was throttled.",
        "Alarm emails from jamf-automations may be delayed or lost.",
        "Check the account's Lambda concurrency in the Console.",
    ),
    "forwarder-errors": Alarm(
        "alert forwarder errors",
        "The jamf-automations alert forwarder is failing",
        "The jamf-automations alert forwarder is working again",
        "The function that emails alarms is failing.",
        "Alarms from jamf-automations may not be reaching the alert recipient.",
        "Open the forwarder's logs in the Console; failed alarms wait in the dead-letter queue "
        "meanwhile.",
    ),
}
HEALTH = frozenset({"forwarder-errors", "forwarder-dlq-depth", "forwarder-throttles"})


class Ipad(NamedTuple):
    """One overdue iPad as read from the release log; None where a field had the wrong shape."""

    device_id: str
    asset_tag: str | None
    serial: str | None
    # When it enrolled and the minutes since; for the status held_without_enrollment, when the job
    # first saw it waiting and the minutes it has waited.
    enrolled: datetime | None
    minutes: int | None
    status: Status | None = None


class Status(NamedTuple):
    """One iPad's overdue_status line from the release job (release.py overdue_status)."""

    name: str  # a key of STATUS_TEXT
    sends: int
    first_sent: datetime | None
    last_sent: datetime | None


# The next steps below are templates: {ea_name} is filled in when an email is composed.
SET_BY_HAND = "set {ea_name} to Released by hand"
CHECK_GROUP = "check the hold group's criteria in Jamf"
FINISH_SETUP = (
    "finish setup on the iPad; if it is already set up and in use (its value was cleared by "
    "hand, or it was held by mistake), " + SET_BY_HAND
)
CHECK_APPS = (
    "check on the iPad that the managed apps are there; if any are missing, erase and enroll it "
    "again"
)
HELD_WITHOUT_ENROLLMENT = "held_without_enrollment"
RELEASED_DURING_SETUP = "released_during_setup"
# An overdue iPad whose management history Jamf would not return to the job (release.py).
HISTORY_UNREADABLE = "history_unreadable"
CHECK_HISTORY = (
    "open its record in Jamf and check that its Management History loads, and "
    + SET_BY_HAND
    + " only after confirming on the iPad that setup has finished"
)
# A released iPad the job's app check found short of apps (shared_ipad_release/app_check.py).
APPS_MISSING = "apps_missing"
# Jamf's article for an app that did not install: "Remove the device(s) from
# scope of the application using an exclusion. Cancel the pending/failed commands; then remove
# the exclusion to add the device(s) back in scope", and "Update the device's inventory to kick
# off the install app command."
JAMF_APP_ARTICLE = (
    "https://support.jamf.com/en/articles/11037810-no-license-was-found-for-app-appbundleid-or-"
    "license-not-found-with-jamf-pro"
)
# For an iPad Jamf sent no Install App command since its enrollment (apps_expected 0). The
# managed apps exclude the hold group, and the article above has the inventory update.
NO_APP_COMMANDS = "Jamf sent no Install App command since enrollment"
SEND_APPS = (
    "open its record in Jamf and check that it has left the hold group and is in the scope of "
    "the managed apps, then update its inventory, which starts the install commands"
)
RECOVER_APPS = (
    "check on the iPad that the managed apps are there; for each one missing, follow Jamf's "
    "steps for an app that did not install: exclude the iPad from the app's scope, cancel the "
    "pending and failed commands in its Management History, update its inventory, then remove "
    "the exclusion"
)
# The app names an apps_missing message may carry, as the job checks them (app_check.py);
# anything else is not copied into the email.
_APP_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9 .,:;&'()+!/®™-]{0,79}")
MAX_APP_NAMES = 50
# Every status the release job logs, as the plain next step the email shows for it.
STATUS_TEXT = {
    "not_sent": "not sent yet (the run sent others first, ran out of time or stopped); "
    "nothing to do unless the errors alarm also went off",
    "sent_waiting": "sent {sends}{last}; single writes have applied within about 4 minutes; "
    "nothing to do yet",
    "sent_not_applied": "sent {sends}{first} and Jamf has not applied it; " + SET_BY_HAND,
    "refused": "Jamf refused the release write 3 or more times; " + SET_BY_HAND,
    "refused_retrying": "Jamf refused the last release write (sent {sends}{last}); the job sends "
    "it again each run and asks for a person after 3 refusals; nothing to do yet",
    "read_back_mismatch": "Jamf took the write but reads back another value or none; "
    + SET_BY_HAND,
    "released_now": "released in the last run; nothing to do",
    "group_catching_up": "reads Released and the write went out within the last three runs, so the "
    "hold group may still be catching up; nothing to do yet",
    "released_still_in_group": "reads Released but is still in the hold group; " + CHECK_GROUP,
    "not_shared_ipad": "Jamf does not report it as a Shared iPad but it is in the hold group; "
    + CHECK_GROUP,
    "writes_off": "writes are off, so the job is not sending it; set {ea_name} to Released by "
    "hand, or turn writes back on",
    "no_enrolled_date": "Jamf reports no enrollment time for it, so the job never releases it; "
    + SET_BY_HAND
    + " once it has finished setup",
    "released_unknown": "reads Released but the send history could not be read (the errors alarm "
    "says why), so whether the hold group is only catching up is not known; the job won't write it "
    "again; if it is still held, " + CHECK_GROUP,
    "unknown": "not known (the send history could not be read; the errors alarm says why); the job "
    "releases nothing until it can read it, so nothing to do unless that alarm stays on",
    HELD_WITHOUT_ENROLLMENT: "held with no finished setup the job has seen (no new enrollment, or "
    "one whose Setup Assistant has not ended), so the job is not releasing it and it has no apps; "
    + FINISH_SETUP,
    RELEASED_DURING_SETUP: "released too soon after its newest enrollment (the release reached "
    "Jamf after it had enrolled again), so apps may have been cancelled during setup; "
    + CHECK_APPS,
    APPS_MISSING: "released, but Jamf does not show its apps installed; " + RECOVER_APPS,
    HISTORY_UNREADABLE: "Jamf would not return its management history, so the job can't tell "
    "whether its setup finished and is not releasing it; " + CHECK_HISTORY,
}
# Statuses whose next step needs a person (release.py NEEDS_PERSON; a test keeps them equal).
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
        HELD_WITHOUT_ENROLLMENT,
        RELEASED_DURING_SETUP,
        APPS_MISSING,
        HISTORY_UNREADABLE,
    }
)
# The release job's message for one iPad that needs a person (notify.py), as opposed to a
# CloudWatch alarm; every field is shape-checked like the overdue log lines.
NEEDS_PERSON_KIND = "shared-ipad-needs-person"
# One message for the iPads a run found with the same needs-a-person status, past the three
# single emails a status gets within the hour and then at most every 30 minutes
# (shared_ipad_release/notify.py LIST_KIND). It gives their count and up to MAX_ROWS of them.
NEEDS_PERSON_LIST_KIND = "shared-ipad-needs-person-list"
_KINDS = (NEEDS_PERSON_KIND, NEEDS_PERSON_LIST_KIND)
# What a list email says of the statuses with no list wording of their own: why the iPads
# need a person, and each one's next step (the step STATUS_TEXT gives; a test keeps them
# equal). A list message carries no send counts, so none of this text has any.
LIST_TEXT = {
    "sent_not_applied": (
        "the job sent each its release 3 or more times and Jamf has not applied it",
        SET_BY_HAND,
    ),
    "refused": ("Jamf refused the release write for each 3 or more times", SET_BY_HAND),
    "read_back_mismatch": (
        "Jamf took the write for each but reads back another value or none",
        SET_BY_HAND,
    ),
    "released_still_in_group": ("each reads Released but is still in the hold group", CHECK_GROUP),
    "released_unknown": (
        "each reads Released but the send history could not be read (the errors alarm says "
        "why), so whether the hold group is only catching up is not known, and the job won't "
        "write them again",
        "if it is still held, " + CHECK_GROUP,
    ),
    "not_shared_ipad": (
        "Jamf does not report them as Shared iPads but they are in the hold group",
        CHECK_GROUP,
    ),
    "writes_off": (
        "writes are off, so the job is not sending them",
        "set {ea_name} to Released by hand, or turn writes back on",
    ),
    "no_enrolled_date": (
        "Jamf reports no enrollment time for them, so the job never releases them",
        SET_BY_HAND + " once it has finished setup",
    ),
}
# Statuses the release job gives only to an iPad it has sent a write to.
SENT_STATUSES = frozenset(
    {"sent_waiting", "sent_not_applied", "refused", "refused_retrying", "read_back_mismatch"}
)
NO_STATUS = "not known (no status in the release log); open it in Jamf"


class OverdueList(NamedTuple):
    """The overdue iPads in the window, or why they could not be read."""

    ipads: list[Ipad]
    error: str | None = None
    truncated: str = ""  # "pages" (MAX_LOG_PAGES reached), "time" (no time for a page), or ""
    # Asked for by the needs-person alarm: one entry per iPad per status from the run's
    # needs_person lines (release.py log_needing), which also name iPads that are not overdue.
    needing: tuple[Ipad, ...] = ()


class _RunLines(NamedTuple):
    """One run's lines in the window: the latest overdue line and status of each Jamf id, and
    one needs_person line for each Jamf id and status (a run logs one)."""

    overdue: dict[str, tuple[int, Ipad]]
    statuses: dict[str, tuple[int, Status | None]]
    needing: dict[tuple[str, str], Ipad]


# The lines the overdue alarm's email is built from, and those the needs-person alarm's adds.
_OVERDUE_EVENTS = ("overdue", "overdue_status")
_NEEDING_EVENTS = ("needs_person", "needs_person_listed")


def alert_time_zone() -> str:
    """The IANA time zone alert emails show times in (ALERT_TIME_ZONE)."""
    return _setting("ALERT_TIME_ZONE", _ZONE, DEFAULT_TIME_ZONE)


def _local_parts(when: datetime) -> tuple[str, str, str]:
    """(date, clock time like 1:58 PM, zone) in the alert time zone; UTC if it can't be loaded."""
    try:
        from zoneinfo import ZoneInfo

        local = when.astimezone(ZoneInfo(alert_time_zone()))
        zone = local.strftime("%Z")
    except (ImportError, KeyError, OSError, ValueError):
        local, zone = when.astimezone(UTC), "UTC"
    hour = local.hour % 12 or 12
    clock = f"{hour}:{local.minute:02d} {'AM' if local.hour < 12 else 'PM'}"
    return local.strftime("%Y-%m-%d"), clock, zone


def _clock_zone(when: datetime) -> str:
    _day, clock, zone = _local_parts(when)
    return f"{clock} {zone}"


def _local_time(when: datetime) -> str:
    day, clock, zone = _local_parts(when)
    return f"{day} {clock} {zone}"


def _when(value: Any) -> datetime:
    try:
        return datetime.fromisoformat(str(value).replace("+0000", "+00:00")).astimezone(UTC)
    except ValueError:
        return datetime.now(UTC)


def _ms(when: datetime) -> int:
    return int(when.timestamp() * 1000)


def _ipad(rec: dict[str, Any]) -> Ipad | None:
    """Check every field's shape, so free text in a log line never reaches the email."""
    device_id = rec.get("device_id")
    if not isinstance(device_id, str) or not _DIGITS.fullmatch(device_id):
        return None

    def shaped(value: Any, shape: re.Pattern[str]) -> str | None:
        return value if isinstance(value, str) and shape.fullmatch(value) else None

    enrolled_text = shaped(rec.get("enrolled"), _ENROLLED)
    enrolled = (
        datetime.strptime(enrolled_text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
        if enrolled_text
        else None
    )
    minutes = rec.get("minutes_since_enrolled")
    valid_minutes = (
        isinstance(minutes, int) and not isinstance(minutes, bool) and 0 <= minutes < 10**6
    )
    return Ipad(
        device_id=device_id,
        asset_tag=shaped(rec.get("asset_tag"), _ASSET_TAG),
        serial=shaped(rec.get("serial"), _SERIAL),
        enrolled=enrolled,
        minutes=minutes if valid_minutes else None,
    )


def _status(rec: dict[str, Any]) -> Status | None:
    """Check an overdue_status line's shape; anything off means the status is not trusted."""
    name = rec.get("status")
    sends = rec.get("sends")
    if not isinstance(name, str) or name not in STATUS_TEXT:
        return None
    if not isinstance(sends, int) or isinstance(sends, bool) or not 0 <= sends < 10**6:
        return None
    if sends == 0 and name in SENT_STATUSES:
        return None

    def at(value: Any) -> datetime | None:
        if isinstance(value, str) and _ENROLLED.fullmatch(value):
            return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
        return None

    return Status(name, sends, at(rec.get("first_sent")), at(rec.get("last_sent")))


def _status_text(status: Status | None) -> str:
    if status is None:
        return NO_STATUS
    times = "1 time" if status.sends == 1 else f"{status.sends} times"
    last = f", last at {_clock_zone(status.last_sent)}" if status.last_sent else ""
    first = f" since {_clock_zone(status.first_sent)}" if status.first_sent else ""
    return STATUS_TEXT[status.name].format(sends=times, last=last, first=first, ea_name=ea_name())


def _error_name(e: Exception) -> str:
    response = getattr(e, "response", None)
    if isinstance(response, dict):
        code = (response.get("Error") or {}).get("Code")
        if isinstance(code, str) and re.fullmatch(r"[A-Za-z.]{1,64}", code):
            return code
    return type(e).__name__


def overdue_ipads(
    logs: Any,
    log_group: str,
    until: datetime,
    time_left: Callable[[], float] | None = None,
    *,
    needing: bool = False,
) -> OverdueList:
    """Read the overdue lines the release job logged in the LOG_WINDOW before the alarm.

    Args:
        logs: A CloudWatch Logs client (filter_log_events), or None.
        log_group: The release job's log group name.
        until: The alarm's state change time (UTC).
        time_left: Seconds left in the invocation, or None for no limit. A page starts only if
            LOG_CALL_SECONDS + SEND_SECONDS still fit; otherwise the list is cut there.
        needing: Read the needs_person lines too, in the same read, and go by the newest run
            that logged its needs_person_listed line: a run logs it after its last
            needs_person line, on every run, so a run still going and a run with nobody to
            name are told apart. With no such run in the window both lists are empty.

    Returns:
        One entry per Jamf id from the newest run in the window (its latest line), longest
        held first; or the reason the read
        failed in error, with an empty list. Never raises for a read failure, so the alarm
        email is still sent. With needing, also that run's needs_person lines in needing: one
        entry per Jamf id and status, longest first, the status None where the line's status
        is not one that needs a person or has another shape.
    """
    if logs is None:
        return OverdueList([], "no logs client")
    if not log_group:
        return OverdueList([], "RELEASE_LOG_GROUP is not set")
    from botocore.exceptions import BotoCoreError, ClientError

    # Lines by run (the run's start time each line carries); the email uses only the newest run
    # that logged its statuses (a run logs them at its end, so a newer run may still be going), so
    # an iPad an earlier run in the window logged, which has left the hold group since, is not
    # listed. A line with no run or a bad one counts as the oldest run.
    runs: dict[str, _RunLines] = {}
    listed: set[str] = set()
    events = (*_OVERDUE_EVENTS, *_NEEDING_EVENTS) if needing else _OVERDUE_EVENTS
    params: dict[str, Any] = {
        "logGroupName": log_group,
        "startTime": _ms(until - LOG_WINDOW),
        "endTime": _ms(until),
        "filterPattern": "{ " + " || ".join(f'($.event = "{name}")' for name in events) + " }",
    }
    truncated = ""
    try:
        for page_number in range(MAX_LOG_PAGES):
            if time_left is not None and time_left() < LOG_CALL_SECONDS + SEND_SECONDS:
                truncated = "time"
                break
            page = logs.filter_log_events(**params)
            for order, ev in enumerate(page.get("events") or []):
                try:
                    rec = json.loads(str(ev.get("message", "")).strip())
                except ValueError:
                    continue
                if not isinstance(rec, dict) or rec.get("event") not in events:
                    continue
                stamp = ev.get("timestamp")
                timed = isinstance(stamp, int) and not isinstance(stamp, bool)
                key = (stamp if timed else 0) * 100000 + order
                run = rec.get("run")
                run = run if isinstance(run, str) and _ENROLLED.fullmatch(run) else ""
                latest, statuses, needs = runs.setdefault(run, _RunLines({}, {}, {}))
                if rec.get("event") == "needs_person_listed":
                    listed.add(run)
                    continue
                if rec.get("event") == "needs_person":
                    ipad, status = _ipad(rec), _status(rec)
                    if ipad is None:
                        continue
                    if status is not None and status.name not in NEEDS_PERSON:
                        status = None
                    which = (ipad.device_id, status.name if status else "")
                    needs[which] = ipad._replace(status=status)
                    continue
                if rec.get("event") == "overdue_status":
                    dev = rec.get("device_id")
                    valid = isinstance(dev, str) and _DIGITS.fullmatch(dev) is not None
                    if valid and (dev not in statuses or key >= statuses[dev][0]):
                        statuses[dev] = (key, _status(rec))
                    continue
                ipad = _ipad(rec)
                if ipad is None:
                    continue
                if ipad.device_id not in latest or key >= latest[ipad.device_id][0]:
                    latest[ipad.device_id] = (key, ipad)
            token = page.get("nextToken")
            if not token:
                break
            params["nextToken"] = token
            truncated = "pages" if page_number == MAX_LOG_PAGES - 1 else ""
    except (BotoCoreError, ClientError) as e:
        return OverdueList([], _error_name(e))
    if needing:
        finished = sorted(listed)
        chosen = runs.get(finished[-1]) if finished else None
    else:
        finished = [run for run, lines in runs.items() if lines.statuses]
        chosen = runs[max(finished or runs)] if runs else None
    latest, statuses, needs = chosen or _RunLines({}, {}, {})

    def longest_first(i: Ipad) -> tuple[int, int, str]:
        minutes = i.minutes if i.minutes is not None else -1
        return (-minutes, int(i.device_id), i.status.name if i.status else "")

    ipads = sorted(
        (
            ipad._replace(status=statuses.get(ipad.device_id, (0, None))[1])
            for _key, ipad in latest.values()
        ),
        key=lambda i: (-(i.minutes if i.minutes is not None else -1), int(i.device_id)),
    )
    named = tuple(sorted(needs.values(), key=longest_first))
    return OverdueList(ipads, None, truncated, named)


def _ipad_line(i: Ipad, *, with_status: bool = True) -> str:
    at = _local_time(i.enrolled) if i.enrolled else "unknown"
    held = f"{i.minutes} min" if i.minutes is not None else "unknown"
    name = i.status.name if i.status else ""
    if name == HELD_WITHOUT_ENROLLMENT:
        times = f"Held since {at} | Held {held}"
    elif name in (RELEASED_DURING_SETUP, APPS_MISSING):
        # It has left the hold group, so it has no time held; the time is its newest enrollment.
        times = f"Enrolled {at}"
    else:
        times = f"Enrolled {at} | Held {held}"
    status = f"Status: {_status_text(i.status)} | " if with_status else ""
    return (
        f"iPad: {asset_tag_label()} {i.asset_tag or 'unknown'} | Serial {i.serial or 'unknown'} | "
        f"Jamf id {i.device_id} | {times} | {status}"
        f"Jamf: {jamf_url()}/mobileDevices.html?id={i.device_id}&o=r"
    )


def _overdue(
    key: str,
    project: str,
    when: datetime,
    environ: dict[str, str],
    logs: Any,
    time_left: Callable[[], float] | None = None,
) -> tuple[str, list[str], list[str]]:
    """Subject, opening lines and fields (with the iPad rows) for an alarm in LIST_KEYS."""
    entry = ALARMS[key]
    minutes = environ.get("OVERDUE_AFTER_MINUTES", "")
    minutes = minutes if _DIGITS.fullmatch(minutes) else ""
    past = f"past {minutes} minutes" if minutes else "past their overdue time"
    found = overdue_ipads(
        logs, environ.get("RELEASE_LOG_GROUP", ""), when, time_left, needing=key == NEEDS_PERSON_KEY
    )
    count = len(found.ipads)
    if key == NEEDS_PERSON_KEY:
        return _needs_person(project, when, entry, minutes, found)
    if found.error is None and count == 1:
        subject = f"1 Shared iPad is still held {past} and has no apps"
    elif found.error is None and count > 1:
        subject = f"{count} Shared iPads are still held {past} and have no apps"
    else:
        subject = f"Shared iPads are still held {past} and have no apps"
    held = (
        f"more than {minutes} minutes after they enrolled" if minutes else "past their overdue time"
    )
    if found.error is None and count == 1:
        happened = f"1 Shared iPad is still in the app hold group {held.replace('they', 'it')}."
    elif found.error is None and count > 1:
        happened = f"{count} Shared iPads are still in the app hold group {held}."
    else:
        happened = f"Shared iPads are still in the app hold group {held}."
    lines = [
        f"What happened: {happened}",
        f"What it means: {entry.means}",
        f"What to do: {entry.todo}",
    ]
    return f"[{project}] {subject}", lines, _list_fields(when, minutes, found, found.ipads)


def _needs_person(
    project: str, when: datetime, entry: Alarm, minutes: str, found: OverdueList
) -> tuple[str, list[str], list[str]]:
    """Subject, opening lines and fields for the needs-person alarm.

    The iPads of the run's needs_person lines are counted and listed first, a row for each
    status one has; the run's other overdue iPads follow."""
    named = {i.device_id for i in found.needing}
    rows = [*found.needing, *(i for i in found.ipads if i.device_id not in named)]
    n = len(named) if found.error is None else 0
    if n == 1:
        subject = "1 Shared iPad needs a person to get its apps"
        happened = "1 Shared iPad now has a status that needs a person."
    elif n > 1:
        subject = f"{n} Shared iPads need a person to get their apps"
        happened = f"{n} Shared iPads now have a status that needs a person."
    else:
        subject = entry.subject
        happened = entry.happened
    lines = [
        f"What happened: {happened}",
        f"What it means: {entry.means}",
        f"What to do: {entry.todo}",
    ]
    fields = _list_fields(when, minutes, found, rows, "needs_person and overdue")
    return f"[{project}] {subject}", lines, fields


def _list_fields(
    when: datetime, minutes: str, found: OverdueList, rows: list[Ipad], read: str = "overdue"
) -> list[str]:
    """The fields and iPad rows (in the order given) for an alarm in LIST_KEYS; read names the
    log lines the rows come from."""
    count = len(rows)
    _day, start_clock, _zone = _local_parts(when - LOG_WINDOW)
    _day, end_clock, zone = _local_parts(when)
    window = f"{read} lines in the release job's log from {start_clock} to {end_clock} {zone}"
    fields = [f"Overdue after: {minutes} minutes"] if minutes else []
    fields.append(f"When: {_local_time(when)} ({when.strftime('%Y-%m-%d %H:%M')} UTC)")
    if found.error is not None:
        fields.append(
            f"iPads: the list could not be read from the release job's log ({found.error}); "
            "open Logs below."
        )
    elif count == 0:
        fields.append(f"iPads: none found (no {window}); open Logs below.")
    else:
        shown = rows[:MAX_ROWS]
        cut = f", first {MAX_ROWS} shown" if count > MAX_ROWS else ""
        fields.append(f"iPads: {count}{cut} ({window})")
        fields.extend(_ipad_line(i) for i in shown)
        if count > MAX_ROWS:
            fields.append(f"  - ...and {count - MAX_ROWS} more (see logs)")
    if found.truncated == "pages":
        fields.append(
            f"NOTE: the log read stopped at {MAX_LOG_PAGES} pages; the list may be incomplete."
        )
    elif found.truncated == "time":
        fields.append("NOTE: the log read stopped early; the list may be incomplete.")
    return fields


def compose(
    raw: str,
    environ: dict[str, str],
    logs: Any = None,
    time_left: Callable[[], float] | None = None,
) -> tuple[str, str]:
    """Build the subject and plain-text body for one SNS message.

    Args:
        raw: The SNS message (a CloudWatch alarm as JSON).
        environ: PROJECT, LOG_GROUP, and for the overdue alarm RELEASE_LOG_GROUP and
            OVERDUE_AFTER_MINUTES.
        logs: A CloudWatch Logs client; read only for the overdue alarm going off.
        time_left: Seconds left in the invocation, or None for no limit (overdue_ipads).

    Returns:
        (subject cut at 200 characters, body).

    Raises:
        KeyError: environ has no PROJECT.
    """
    project = environ["PROJECT"]
    log_group = environ.get("LOG_GROUP", "")
    footer = (
        f"Sent by {project} (alarm forwarder). Code: {repo_url()}. An alarm emails once when it "
        "goes off, not again while it stays on. The errors, failed and not-run alarms also "
        "email once when they clear."
    )
    try:
        m = json.loads(raw)
        if not isinstance(m, dict) or ("Kind" in m and m.get("Kind") not in _KINDS):
            raise ValueError("not an alarm")
    except (ValueError, TypeError):
        body = "\n".join(
            [
                "What happened: The alert topic received a message that is not a CloudWatch alarm.",
                "What it means: Something other than an alarm published to the topic.",
                "What to do: Check the topic's publishers in the Console (text not copied here).",
                "",
                footer,
            ]
        )
        subject = f"[{project}] The alert topic received a message that is not an alarm"
        return subject[:200], body

    if m.get("Kind") == NEEDS_PERSON_KIND:
        return _one_needing_ipad(m, project, log_group)
    if m.get("Kind") == NEEDS_PERSON_LIST_KIND:
        return _needing_list(m, project, log_group)
    name = str(m.get("AlarmName", "?"))
    state = str(m.get("NewStateValue", "?"))
    key = name[len(_PREFIX) :] if name.startswith(_PREFIX) else name
    entry = ALARMS.get(key)
    when = _when(m.get("StateChangeTime"))
    fields = [f"When: {_local_time(when)} ({when.strftime('%Y-%m-%d %H:%M')} UTC)"]
    if state == "OK":
        recovered = entry.recovered if entry else "An alarm with no plain-language wording cleared"
        subject = f"[{project}] {recovered} (RECOVERED)"
        lines = [
            f"What happened: {recovered}.",
            "What it means: The condition this alarm watches is back to normal.",
            "What to do: Nothing; it cleared itself.",
        ]
    elif state == "INSUFFICIENT_DATA":
        topic = entry.topic if entry else f"the alarm {name}"
        subject = (
            f"[{project}] {topic[0].upper()}{topic[1:]} can't be checked: the alarm has no data"
        )
        lines = [
            f"What happened: The alarm that watches {topic} has no data to evaluate.",
            "What it means: The metric it watches stopped reporting, so the alarm cannot say "
            "whether the condition holds.",
            "What to do: Check that the function is still deployed and its schedule is on.",
        ]
    elif key in LIST_KEYS:
        subject, lines, fields = _overdue(key, project, when, environ, logs, time_left)
    elif entry:
        tag = " (HEALTH)" if key in HEALTH else ""
        subject = f"[{project}] {entry.subject}{tag}"
        lines = [
            f"What happened: {entry.happened}",
            f"What it means: {entry.means}",
            f"What to do: {entry.todo}",
        ]
    else:
        subject = f"[{project}] An alarm with no plain-language wording went off"
        lines = [
            f"What happened: The alarm {name} went off, and the forwarder has no wording for it.",
            "What it means: This alarm has no plain-language entry in the forwarder yet.",
            "What to do: Read the alarm in the Console (link below), then add it to ALARMS.",
        ]
    arn = str(m.get("AlarmArn") or "")
    region = arn.split(":")[3] if arn.count(":") >= 4 else aws_region()
    console = f"https://{region}.console.aws.amazon.com/cloudwatch/home?region={region}"
    body = "\n".join(
        [
            *lines,
            "",
            *fields,
            "",
            "For reference",
            f"Alarm: {name}",
            f"Console: {console}#alarmsV2:alarm/{name}",
            f"Logs: {console}#logsV2:log-groups/log-group/{log_group.replace('/', '$252F')}",
            "",
            footer,
        ]
    )
    return subject[:200], body


def _one_needing_ipad(m: dict[str, Any], project: str, log_group: str) -> tuple[str, str]:
    """The email for one iPad the release job says needs a person (notify.py)."""
    ipad = _ipad(m)
    status = _status(m)
    once = "Each held iPad gets one email for each status that needs a person, once per enrollment."
    if status is not None and status.name == HELD_WITHOUT_ENROLLMENT:
        once = "An iPad held with no finished setup gets one email per enrollment."
    elif status is not None and status.name == RELEASED_DURING_SETUP:
        once = "An iPad released during setup gets one email per enrollment."
    elif status is not None and status.name == APPS_MISSING:
        once = "A released iPad missing apps gets one email per enrollment."
    elif status is not None and status.name == HISTORY_UNREADABLE:
        once = "An iPad whose management history can't be read gets one email per enrollment."
    footer = (
        f"Sent by {project} (Shared iPad release job, through the alarm forwarder). Code: "
        f"{repo_url()}. {once} A message the job could not hand over is sent on the next 5-minute "
        "run; an email the forwarder could not send waits in its dead-letter queue, which has its "
        "own alarm."
    )
    region = aws_region()
    console = f"https://{region}.console.aws.amazon.com/cloudwatch/home?region={region}"
    logs_link = f"Logs: {console}#logsV2:log-groups/log-group/{log_group.replace('/', '$252F')}"
    if ipad is None or status is None or status.name not in NEEDS_PERSON:
        subject = (
            f"[{project}] The release job reported an iPad that needs a person, but the message "
            "could not be read"
        )
        lines = [
            "What happened: The release job sent a message about a held Shared iPad that needs a "
            "person, and a field in it had the wrong shape (text not copied here).",
            "What it means: A held iPad may be without its auto-install apps, and this email "
            "can't say which.",
            "What to do: Read the newest needs_person_notified and overdue_status lines in Logs "
            "(link below) and follow that iPad's Status.",
        ]
        body = "\n".join([*lines, "", "For reference", logs_link, "", footer])
        return subject[:200], body
    sent_at = m.get("SentAt")
    when = (
        datetime.strptime(sent_at, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
        if isinstance(sent_at, str) and _ENROLLED.fullmatch(sent_at)
        else datetime.now(UTC)
    )
    label = (
        f"{asset_tag_label()} {ipad.asset_tag}" if ipad.asset_tag else f"Jamf id {ipad.device_id}"
    )
    extra: list[str] = []
    reference: list[str] = []
    named = f"Shared iPad {label} (Jamf id {ipad.device_id})"
    if status.name == HELD_WITHOUT_ENROLLMENT:
        held = (
            f"has been held for {ipad.minutes} minutes" if ipad.minutes is not None else "is held"
        )
        subject = f"[{project}] Shared iPad {label} is held with no apps and no finished setup"
        happened = (
            f"{named} {held}, and the release job has seen no finished setup for it (no new "
            "enrollment, or one whose Setup Assistant has not ended), so the job is not releasing "
            "it."
        )
        means = (
            "It has no auto-install apps while it waits. Another email comes for this iPad only "
            "if its status changes or it enrolls again."
        )
        todo = _named(FINISH_SETUP)
    elif status.name == RELEASED_DURING_SETUP:
        subject = (
            f"[{project}] Shared iPad {label} was released during setup and may be missing apps"
        )
        happened = (
            f"{named} was released too soon after its newest enrollment: the release job's write "
            "reached Jamf after the iPad had enrolled again."
        )
        means = (
            "Apps may have been cancelled during setup, so it may be missing managed apps. "
            "Another email comes for this iPad only if its status changes or it enrolls again."
        )
        todo = CHECK_APPS
    elif status.name == APPS_MISSING:
        installed, expected, names = _apps(m)
        subject = f"[{project}] Shared iPad {label} is missing apps after its release"
        shown = (
            f"Jamf shows {installed} of the {expected} apps it sent installed"
            if installed is not None and expected is not None
            else "Jamf does not show every app it sent installed"
        )
        after = f", {ipad.minutes} minutes after it enrolled" if ipad.minutes is not None else ""
        happened = f"{named} was released, and {shown}{after}."
        means = (
            "Students on it are missing managed apps. The release job does not install apps "
            "again. Another email comes for this iPad only if its status changes or it enrolls "
            "again."
        )
        todo = RECOVER_APPS
        counted = (
            f"{installed} of {expected} installed"
            if installed is not None and expected is not None
            else "unknown"
        )
        extra = [f"Apps: {counted} | Not installed: {', '.join(names) if names else 'not named'}"]
        reference = [f"Jamf's steps: {JAMF_APP_ARTICLE}"]
        if expected == 0:
            happened = f"{named} was released, and {NO_APP_COMMANDS}{after}."
            means = (
                "No app install is under way, so students on it are missing managed apps. The "
                "release job does not install apps. Another email comes for this iPad only if "
                "its status changes or it enrolls again."
            )
            todo = SEND_APPS
            extra = [f"Apps: {NO_APP_COMMANDS}"]
    elif status.name == HISTORY_UNREADABLE:
        held = f" {ipad.minutes} minutes after enrolling" if ipad.minutes is not None else ""
        subject = (
            f"[{project}] Shared iPad {label} is held because Jamf would not return its "
            "management history"
        )
        happened = (
            f"{named} is still held{held}: Jamf would not return its management history to the "
            "release job, so the job can't tell whether its setup finished and is not releasing "
            "it."
        )
        means = (
            "It has no auto-install apps. The job releases it on the first run that can read "
            "its history and shows its setup finished; until then nothing else does. Another "
            "email comes for this iPad only if its status changes or it enrolls again."
        )
        todo = _named(CHECK_HISTORY)
    else:
        held = f" {ipad.minutes} minutes after enrolling" if ipad.minutes is not None else ""
        subject = f"[{project}] Shared iPad {label} needs a person to get its apps"
        happened = f"{named} is still held{held}, and the release job can't finish it on its own."
        means = (
            "It has no auto-install apps until someone acts. Another email comes for this iPad "
            "only if its status changes or it enrolls again."
        )
        todo = _status_text(status)
    lines = [
        f"What happened: {happened}",
        f"What it means: {means}",
        f"What to do: {todo[0].upper()}{todo[1:]} (Jamf link below).",
    ]
    body = "\n".join(
        [
            *lines,
            "",
            f"When: {_local_time(when)} ({when.strftime('%Y-%m-%d %H:%M')} UTC)",
            _ipad_line(ipad._replace(status=status)),
            *extra,
            "",
            "For reference",
            logs_link,
            *reference,
            "",
            footer,
        ]
    )
    return subject[:200], body


def _listed(m: dict[str, Any]) -> tuple[str, int, list[Ipad]] | None:
    """Check a list message's shape: (status, count, iPads), or None when any part is off."""
    name, count, entries = m.get("status"), m.get("count"), m.get("ipads")
    if not isinstance(name, str) or name not in NEEDS_PERSON:
        return None
    if not isinstance(entries, list) or not 1 <= len(entries) <= MAX_ROWS:
        return None
    if not isinstance(count, int) or isinstance(count, bool):
        return None
    if not len(entries) <= count < 10**6:
        return None
    ipads = [_ipad(e) if isinstance(e, dict) else None for e in entries]
    if any(i is None for i in ipads):
        return None
    status = Status(name, 0, None, None)
    return name, count, [i._replace(status=status) for i in ipads if i is not None]


def _needing_list(m: dict[str, Any], project: str, log_group: str) -> tuple[str, str]:
    """The one email for many iPads the release job found in the same status (notify.py)."""
    region = aws_region()
    console = f"https://{region}.console.aws.amazon.com/cloudwatch/home?region={region}"
    logs_link = f"Logs: {console}#logsV2:log-groups/log-group/{log_group.replace('/', '$252F')}"
    sender = (
        f"Sent by {project} (Shared iPad release job, through the alarm forwarder). Code: "
        f"{repo_url()}."
    )
    handover = (
        "A message the job could not hand over is sent on the next 5-minute run; an email the "
        "forwarder could not send waits in its dead-letter queue, which has its own alarm."
    )
    found = _listed(m)
    if found is None:
        subject = (
            f"[{project}] The release job reported iPads that need a person, but the message "
            "could not be read"
        )
        lines = [
            "What happened: The release job sent a list of Shared iPads that need a person, and "
            "a field in it had the wrong shape (text not copied here).",
            "What it means: Shared iPads may be without their auto-install apps, and this email "
            "can't say which.",
            "What to do: Read the newest needs_person_list_notified and needs_person_notified "
            "lines in Logs (link below), and open those iPads in Jamf.",
        ]
        body = "\n".join([*lines, "", "For reference", logs_link, "", f"{sender} {handover}"])
        return subject[:200], body
    name, count, ipads = found
    sent_at = m.get("SentAt")
    when = (
        datetime.strptime(sent_at, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
        if isinstance(sent_at, str) and _ENROLLED.fullmatch(sent_at)
        else datetime.now(UTC)
    )
    # The job never holds an iPad released during setup for a list (notify.py NEVER_HELD).
    holds = (
        ""
        if name == RELEASED_DURING_SETUP
        else ", and holds later ones up to 30 minutes so they go together"
    )
    again = (
        "When a status would take more than 3 emails within an hour, the job sends its iPads in "
        f"lists instead{holds}. Another email comes for one of them only if its status changes "
        "or it enrolls again."
    )
    reference: list[str] = []
    if name == HELD_WITHOUT_ENROLLMENT:
        subject = f"[{project}] {count} Shared iPads are held with no apps and no finished setup"
        happened = (
            f"{count} Shared iPads are held, and the release job has seen no finished setup for "
            "them (no new enrollment, or one whose Setup Assistant has not ended), so the job is "
            "not releasing them."
        )
        means = f"They have no auto-install apps while they wait. {again}"
        todo = _named(FINISH_SETUP)
    elif name == RELEASED_DURING_SETUP:
        subject = (
            f"[{project}] {count} Shared iPads were released during setup and may be missing apps"
        )
        happened = (
            f"{count} Shared iPads were released too soon after their newest enrollment: the "
            "release job's write reached Jamf after each had enrolled again."
        )
        means = (
            "Apps may have been cancelled during setup, so they may be missing managed apps. "
            f"{again}"
        )
        todo = CHECK_APPS
    elif name == APPS_MISSING:
        subject = f"[{project}] {count} Shared iPads are missing apps after their release"
        happened = (
            f"{count} Shared iPads were released, and Jamf does not show their apps installed."
        )
        means = (
            "Students on them are missing managed apps. The release job does not install apps "
            f"again. This list does not name the apps. {again}"
        )
        todo = RECOVER_APPS
        reference = [f"Jamf's steps: {JAMF_APP_ARTICLE}"]
    elif name in LIST_TEXT:
        why, todo = LIST_TEXT[name]
        todo = _named(todo)
        subject = f"[{project}] {count} Shared iPads need a person to get their apps"
        happened = (
            f"{count} Shared iPads are still held, and the release job can't finish them on its "
            f"own: {why}."
        )
        means = f"They have no auto-install apps until someone acts. {again}"
    else:
        subject = (
            f"[{project}] {count} Shared iPads are held because Jamf would not return their "
            "management history"
        )
        happened = (
            f"{count} Shared iPads are still held: Jamf would not return their management "
            "history to the release job, so the job can't tell whether their setup finished and "
            "is not releasing them."
        )
        means = (
            "They have no auto-install apps. The job releases each on the first run that can "
            "read its history and shows its setup finished; until then nothing else does. "
            f"{again}"
        )
        todo = _named(CHECK_HISTORY)
    cut = f", first {len(ipads)} shown" if count > len(ipads) else ""
    rows = [_ipad_line(i, with_status=False) for i in ipads]
    if count > len(ipads):
        rows.append(
            f"  - ...and {count - len(ipads)} more (see logs: a needs_person_notified line names "
            "each by Jamf id)"
        )
    footer = (
        f"{sender} An iPad in this list, shown or only counted, gets no email of its own for "
        f"this enrollment. {handover}"
    )
    body = "\n".join(
        [
            f"What happened: {happened}",
            f"What it means: {means}",
            f"What to do: For each iPad, {todo} (Jamf links below).",
            "",
            f"When: {_local_time(when)} ({when.strftime('%Y-%m-%d %H:%M')} UTC)",
            f"iPads: {count}{cut}",
            *rows,
            "",
            "For reference",
            logs_link,
            *reference,
            "",
            footer,
        ]
    )
    return subject[:200], body


def _apps(m: dict[str, Any]) -> tuple[int | None, int | None, list[str] | None]:
    """An apps_missing message's installed and expected counts and missing app names, each
    shape-checked (None when it has another shape), so free text never reaches the email."""

    def count(value: Any) -> int | None:
        ok = isinstance(value, int) and not isinstance(value, bool) and 0 <= value < 1000
        return value if ok else None

    names = m.get("apps_missing")
    good = (
        isinstance(names, list)
        and 0 < len(names) <= MAX_APP_NAMES
        and all(isinstance(n, str) and _APP_NAME.fullmatch(n) for n in names)
    )
    return (
        count(m.get("apps_installed")),
        count(m.get("apps_expected")),
        sorted(names) if good else None,
    )


def forward(
    event: dict[str, Any],
    environ: dict[str, str],
    ses: Any,
    logs: Any = None,
    time_left: Callable[[], float] | None = None,
) -> dict[str, Any]:
    """Email every alarm in an SNS event, or return previews when PREVIEW=1.

    Args:
        event: The SNS event Lambda receives.
        environ: PROJECT, LOG_GROUP, RELEASE_LOG_GROUP, OVERDUE_AFTER_MINUTES, ALERT_SENDER,
            ALERT_RECIPIENT, CONFIGURATION_SET, PREVIEW.
        ses: An SES (v1) client.
        logs: A CloudWatch Logs client for the overdue iPad list, or None.
        time_left: Seconds left in the invocation, or None for no limit (overdue_ipads).

    Returns:
        {"forwarded": n}, plus "previews" (subject and body per alarm) when PREVIEW=1.

    Raises:
        Any SES error: the invocation fails, Lambda retries, and the dead-letter queue keeps it.
    """
    preview = environ.get("PREVIEW") == "1"
    previews: list[dict[str, str]] = []
    sent = 0
    for rec in event.get("Records", []):
        subject, body = compose(
            (rec.get("Sns") or {}).get("Message") or "", environ, logs, time_left
        )
        if preview:
            previews.append({"subject": subject, "body": body})
            continue
        ses.send_email(
            Source=environ["ALERT_SENDER"],
            Destination={"ToAddresses": [environ["ALERT_RECIPIENT"]]},
            Message={"Subject": {"Data": subject}, "Body": {"Text": {"Data": body}}},
            ConfigurationSetName=environ["CONFIGURATION_SET"],
        )
        sent += 1
    return {"forwarded": sent, "previews": previews} if preview else {"forwarded": sent}


def lambda_handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    """AWS Lambda entry point for the alarm forwarder and the health notifier.

    Both clients get CLIENT_CONFIG. The logs client is made only where RELEASE_LOG_GROUP is set
    (the forwarder, not the health notifier, whose role has no log read), and the log read stops
    while the invocation still has time to send the email.

    Args:
        event: The SNS event.
        context: The Lambda context (get_remaining_time_in_millis), or None for no time limit.

    Returns:
        forward's result.
    """
    import boto3
    from botocore.config import Config

    environ = dict(os.environ)
    ses = boto3.client("ses", config=Config(**CLIENT_CONFIG))
    logs = (
        boto3.client("logs", config=Config(**CLIENT_CONFIG))
        if environ.get("RELEASE_LOG_GROUP")
        else None
    )
    time_left = (
        (lambda: context.get_remaining_time_in_millis() / 1000) if context is not None else None
    )
    return forward(event, environ, ses, logs, time_left)


class _SampleLogs:
    """Serves two sample overdue lines, their status lines and the needs_person lines of the
    one that needs a person, for the local preview; no AWS call."""

    def __init__(self, until: datetime) -> None:
        self.until = until

    def filter_log_events(self, **_kw: Any) -> dict[str, Any]:
        def line(dev_id: str, minutes: int, serial: str, asset_tag: str) -> dict[str, Any]:
            enrolled = (self.until - timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")
            rec = {
                "job": "shared-ipad-release",
                "event": "overdue",
                "device_id": dev_id,
                "minutes_since_enrolled": minutes,
                "enrolled": enrolled,
                "serial": serial,
                "asset_tag": asset_tag,
            }
            return {"timestamp": _ms(self.until), "message": json.dumps(rec) + "\n"}

        def status(dev_id: str, name: str, sends: int) -> dict[str, Any]:
            at = (self.until - timedelta(minutes=12)).strftime("%Y-%m-%dT%H:%M:%SZ")
            rec = {
                "job": "shared-ipad-release",
                "event": "overdue_status",
                "device_id": dev_id,
                "status": name,
                "sends": sends,
                "first_sent": at if sends else None,
                "last_sent": at if sends else None,
            }
            return {"timestamp": _ms(self.until), "message": json.dumps(rec) + "\n"}

        def needs(dev_id: str, name: str, sends: int) -> dict[str, Any]:
            rec = json.loads(line(dev_id, 43, "TESTSERIAL02", "10000000000002")["message"])
            rec.update(json.loads(status(dev_id, name, sends)["message"]), event="needs_person")
            return {"timestamp": _ms(self.until), "message": json.dumps(rec) + "\n"}

        counted = {"job": "shared-ipad-release", "event": "needs_person_listed", "count": 1}
        return {
            "events": [
                line("1001", 41, "TESTSERIAL01", "10000000000001"),
                line("1002", 43, "TESTSERIAL02", "10000000000002"),
                status("1001", "not_sent", 0),
                status("1002", "sent_not_applied", 3),
                needs("1002", "sent_not_applied", 3),
                {"timestamp": _ms(self.until), "message": json.dumps(counted) + "\n"},
            ]
        }


def main(argv: list[str]) -> int:
    """Print the email each alarm would send, from a sample alarm going off; sends nothing.

    The overdue email is rendered from a sample release log with two iPads, and the key
    NEEDS_PERSON_KIND prints the per-iPad needs-a-person email from a sample message for each
    status in SAMPLE_STATUSES, then a list email for each entry of SAMPLE_LISTS.

    Args:
        argv: Alarm keys (the alarm name after "jamf-automations-") or NEEDS_PERSON_KIND; none
            means every alarm and the per-iPad emails.

    Returns:
        0, or 2 when a key is not in ALARMS.
    """
    import sys

    keys = argv or [*sorted(ALARMS), NEEDS_PERSON_KIND]
    for key in keys:
        if key not in ALARMS and key != NEEDS_PERSON_KIND:
            print(f"unknown alarm key: {key}", file=sys.stderr)
            return 2
    release_log = "/aws/lambda/jamf-automations-shared-ipad-release"
    environ = {
        "PROJECT": "jamf-automations",
        "LOG_GROUP": release_log,
        "RELEASE_LOG_GROUP": release_log,
        "OVERDUE_AFTER_MINUTES": "40",
    }
    now = datetime.now(UTC).replace(microsecond=0)
    for key in keys:
        if key == NEEDS_PERSON_KIND:
            samples = [_sample_needing(now, status) for status in SAMPLE_STATUSES]
            samples += [_sample_list(now, status, count) for status, count in SAMPLE_LISTS]
            for message in samples:
                subject, body = compose(json.dumps(message), environ)
                print(f"Subject: {subject}\n\n{body}\n")
            continue
        sample = {
            "AlarmName": _PREFIX + key,
            "NewStateValue": "ALARM",
            "OldStateValue": "OK",
            "AlarmDescription": "(the alarm's description from alarms.tf)",
            "NewStateReason": "(CloudWatch's reason text)",
            "StateChangeTime": now.isoformat(),
            "AlarmArn": f"arn:aws:cloudwatch:{aws_region()}:000000000000:alarm:{_PREFIX}{key}",
        }
        subject, body = compose(json.dumps(sample), environ, _SampleLogs(now))
        print(f"Subject: {subject}\n\n{body}\n")
    return 0


# The statuses the local preview prints a per-iPad email for: one with sends, and those whose
# email has its own subject and opening lines (apps_missing aside, whose message carries more).
SAMPLE_STATUSES = (
    "sent_not_applied",
    HELD_WITHOUT_ENROLLMENT,
    RELEASED_DURING_SETUP,
    HISTORY_UNREADABLE,
)


# The list emails the local preview prints, as (status, how many iPads): each list wording
# once, one of them past the rows a list shows.
SAMPLE_LISTS = (
    (HELD_WITHOUT_ENROLLMENT, 12),
    (HISTORY_UNREADABLE, 31),
    ("refused", 30),
    (RELEASED_DURING_SETUP, 12),
    (APPS_MISSING, 12),
)


def _sample_needing(now: datetime, status: str) -> dict[str, Any]:
    """A sample release job message for one iPad that needs a person (notify.py).

    Args:
        now: The time the sample is sent.
        status: The needs-a-person status the sample carries.

    Returns:
        The message, with no sends for an iPad held with no finished setup and no minutes
        for one released during setup.
    """
    at = (now - timedelta(minutes=45)).strftime("%Y-%m-%dT%H:%M:%SZ")
    sent = (now - timedelta(minutes=35)).strftime("%Y-%m-%dT%H:%M:%SZ")
    unsent = status in (HELD_WITHOUT_ENROLLMENT, HISTORY_UNREADABLE)
    sends = 0 if unsent else 1 if status == RELEASED_DURING_SETUP else 3
    return {
        "Kind": NEEDS_PERSON_KIND,
        "SentAt": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "device_id": "5512",
        "status": status,
        "enrolled": at,
        "minutes_since_enrolled": None if status == RELEASED_DURING_SETUP else 45,
        "serial": "TESTSERIAL01",
        "asset_tag": "10000000000001",
        "sends": sends,
        "first_sent": sent if sends else None,
        "last_sent": sent if sends else None,
    }


def _sample_list(now: datetime, status: str, count: int) -> dict[str, Any]:
    """A sample release job list message (notify.py LIST_KIND).

    Args:
        now: The time the sample is sent.
        status: The needs-a-person status every iPad in it has.
        count: How many iPads it counts; it names MAX_ROWS of them at most.

    Returns:
        The message, its iPads held from 45 minutes down.
    """
    at = (now - timedelta(minutes=45)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "Kind": NEEDS_PERSON_LIST_KIND,
        "SentAt": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "status": status,
        "count": count,
        "ipads": [
            {
                "device_id": str(5601 + n),
                "enrolled": at,
                "minutes_since_enrolled": 45,
                "serial": f"TESTSERIAL{n + 1:02d}",
                "asset_tag": str(10000000000001 + n),
            }
            for n in range(min(count, MAX_ROWS))
        ],
    }


if __name__ == "__main__":
    import sys

    raise SystemExit(main(sys.argv[1:]))
