# ABOUTME: Lambda entry for the Shared iPad release job: reads settings from the environment,
# ABOUTME: builds the Jamf client from its secret, runs one release pass, prints one EMF line.
from __future__ import annotations

import json
import os
import re
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from jamf_automations.aws_calls import LoggedClient
from jamf_automations.jamf import (
    HttpError,
    JamfClient,
    OpenUrl,
    default_open,
    load_client_credentials,
)
from jamf_automations.shared_ipad_release.app_check import (
    APP_COUNT_NAMES,
    AppCounts,
    DynamoAppStore,
    check_apps,
)
from jamf_automations.shared_ipad_release.history import CLIENT_CONFIG, DynamoHistory
from jamf_automations.shared_ipad_release.notify import notify
from jamf_automations.shared_ipad_release.release import (
    COUNT_NAMES,
    JAMF_DEADLINE_SECONDS,
    MAX_UNANSWERED_SENDS,
    RUN_DEADLINE_SECONDS,
    Config,
    Summary,
    check_ea_name,
    log_needing,
    run_release,
)

__all__ = ["METRIC_NAMES", "NAMESPACE", "HttpError", "Settings", "handle", "handler"]

# Embedded metric format, one line per run.
# The alarms read these names in this namespace with the one dimension Job=shared-ipad-release.
NAMESPACE = "jamf-automations"
JOB = "shared-ipad-release"
METRIC_NAMES = (*COUNT_NAMES, *APP_COUNT_NAMES, "RunCompleted", "LiveRunCompleted")

_DIGITS = re.compile(r"[0-9]+", re.ASCII)
# DynamoDB table names: 3 to 255 of letters, digits, underscore, hyphen and period.
_TABLE = re.compile(r"[A-Za-z0-9_.-]{3,255}", re.ASCII)
# One of this app's own SNS topics (Terraform names every topic jamf-automations-*).
_TOPIC = re.compile(
    r"arn:aws:sns:[a-z0-9-]{1,32}:[0-9]{12}:jamf-automations-[A-Za-z0-9_-]{1,200}", re.ASCII
)

Emit = Callable[[str], None]


class ReleaseAlarm(RuntimeError):
    """The run finished but something needs a person; raised after the metrics line."""


class ReleaseFailed(ReleaseAlarm):
    """At least one release write did not stick."""


class HistoryUnavailable(ReleaseAlarm):
    """The send history or run state could not be read or written, or a stored row has
    another shape than the job writes. After a failed read of the send rows or the run state
    (a last run or list of recent sends of another shape is one) the run released nothing.
    One iPad's send row or seen row of another shape set that iPad aside and the rest were
    released. After a failed read of the email marks for the turn order (or a mark of another
    shape), or a failed write, its releases stood."""


class HistoryReadsFailed(ReleaseAlarm):
    """Every management history read the run made failed, so it learned nothing of any iPad's
    setup and released none of the iPads it read. One failed read among good ones is counted
    (HistoryReadFailed) and does not raise."""


class MalformedMembers(ReleaseAlarm):
    """The hold group read had records that could not be read as an iPad (logged as
    malformed_member, counted MalformedMember). The run left them out and released the rest."""


class NotifyFailed(ReleaseAlarm):
    """A needs-a-person message could not be sent or marked; the next run sends it again.
    Or an iPad's mark has another shape than the job writes: its messages wait until the mark
    is fixed or gone, and the other iPads' went out."""


class AppCheckFailed(ReleaseAlarm):
    """The app check could not read an iPad's apps, or load or save its list (app_check.py).
    The iPads it tracks stay tracked, and a release the list could not take is taken by the
    next run that still reports it."""


@dataclass(frozen=True)
class Settings:
    """The function's settings, from its environment (set in Terraform)."""

    jamf_url: str
    secret_arn: str
    hold_group_id: str
    ea_name: str
    ea_id: str | None
    release_after_minutes: int
    overdue_after_minutes: int
    writes: bool
    max_releases: int
    history_table: str | None = None
    alert_topic_arn: str | None = None

    @classmethod
    def from_env(cls, env: dict[str, str]) -> Settings:
        """Read and check every setting.

        Raises:
            ValueError: Naming the setting that is missing or wrong, never its value.
        """

        def need(key: str) -> str:
            value = env.get(key, "").strip()
            if not value:
                raise ValueError(f"setting {key} is missing")
            return value

        def positive(key: str, default: int) -> int:
            value = env.get(key, "").strip()
            if not value:
                return default
            if not _DIGITS.fullmatch(value) or int(value) < 1:
                raise ValueError(f"setting {key} must be a whole number of at least 1")
            return int(value)

        url = need("JAMF_URL")
        if not url.startswith("https://"):
            raise ValueError("setting JAMF_URL must be an https URL")
        group = need("HOLD_GROUP_ID")
        if not _DIGITS.fullmatch(group):
            raise ValueError("setting HOLD_GROUP_ID must be a Jamf group id (digits)")
        ea_name = need("EA_NAME")
        try:
            check_ea_name(ea_name)
        except ValueError:
            raise ValueError("setting EA_NAME has a quote or backslash or is too long") from None
        ea_id = env.get("EA_ID", "").strip() or None
        if ea_id is not None and not _DIGITS.fullmatch(ea_id):
            raise ValueError("setting EA_ID must be a Jamf extension attribute id (digits)")
        release_after = positive("RELEASE_AFTER_MINUTES", 10)
        overdue_after = positive("OVERDUE_AFTER_MINUTES", 30)
        if overdue_after <= release_after:
            raise ValueError(
                "setting OVERDUE_AFTER_MINUTES must be greater than RELEASE_AFTER_MINUTES"
            )
        history_table = env.get("HISTORY_TABLE", "").strip() or None
        if history_table is not None and not _TABLE.fullmatch(history_table):
            raise ValueError("setting HISTORY_TABLE must be a DynamoDB table name")
        # Only the exact string "true" turns writes on; anything else is a dry run.
        writes = env.get("WRITES_ENABLED") == "true"
        if writes and history_table is None:
            # The table holds which enrollment times the job has accepted and released on;
            # without it a live run would release on whatever time Jamf reports.
            raise ValueError("setting HISTORY_TABLE is required when WRITES_ENABLED is true")
        topic = env.get("ALERT_TOPIC_ARN", "").strip() or None
        if topic is not None and not _TOPIC.fullmatch(topic):
            raise ValueError("setting ALERT_TOPIC_ARN must be a jamf-automations SNS topic ARN")
        max_releases = positive("MAX_RELEASES_PER_RUN", 10)
        if max_releases > MAX_UNANSWERED_SENDS:
            raise ValueError(f"setting MAX_RELEASES_PER_RUN must be at most {MAX_UNANSWERED_SENDS}")
        return cls(
            jamf_url=url,
            secret_arn=need("JAMF_SECRET_ARN"),
            hold_group_id=group,
            ea_name=ea_name,
            ea_id=ea_id,
            release_after_minutes=release_after,
            overdue_after_minutes=overdue_after,
            writes=writes,
            max_releases=max_releases,
            history_table=history_table,
            alert_topic_arn=topic,
        )


def _utc_now() -> datetime:
    return datetime.now(UTC)


def peak_memory_mb(status_path: str = "/proc/self/status") -> int | None:
    """The most memory the process has held, in MB, from the Linux process status (VmHWM).

    Args:
        status_path: The process status file to read.

    Returns:
        The high-water mark in whole MB; None where there is no such file (a laptop) or it is
        not in the usual shape.
    """
    try:
        with open(status_path) as f:
            for line in f:
                if line.startswith("VmHWM:"):
                    return int(line.split()[1]) // 1024
    except (OSError, ValueError, IndexError):
        pass
    return None


def handle(
    environ: dict[str, str],
    *,
    secrets: Any,
    open_url: OpenUrl = default_open,
    now: Callable[[], datetime] = _utc_now,
    emit: Emit = print,
    monotonic: Callable[[], float] = time.monotonic,
    dynamodb: Any = None,
    sns: Any = None,
) -> dict[str, int]:
    """Run one release pass.

    Args:
        environ: The function's environment.
        secrets: A boto3 Secrets Manager client.
        open_url: HTTP opener (verified TLS, no redirects in production).
        now: UTC clock.
        emit: Takes each output line (JSON); print in Lambda, so CloudWatch Logs gets it.
        monotonic: The clock for the Jamf and run deadlines (JAMF_DEADLINE_SECONDS and
            RUN_DEADLINE_SECONDS from the start).
        dynamodb: A boto3 DynamoDB client for the send history and run state (HISTORY_TABLE),
            or None; a run with writes on needs one.
        sns: A boto3 SNS client for the needs-a-person messages (ALERT_TOPIC_ARN), or None.

    Returns:
        The metric values printed in the EMF line.

    Raises:
        ValueError: For a bad setting or secret, or writes on with no DynamoDB client.
        ReleaseFailed: A release did not stick.
        HistoryUnavailable: The send history or run state failed: a failed read of the send
            rows or the run state released nothing; one iPad's send row or seen row of
            another shape set that iPad aside; a failed read of the email marks for the turn
            order, or a failed write, left the run's releases standing.
        HistoryReadsFailed: Every management history read the run made failed, so it
            released none of the iPads it read.
        MalformedMembers: The hold group had records the run could not read as an iPad;
            it left them out and released the rest.
        NotifyFailed: A needs-a-person message failed; the next run sends it again. Or an
            iPad's mark has another shape than the job writes, and its messages wait.
        AppCheckFailed: The app check could not read an iPad's apps or load or save its
            list; the run's releases stand.
        HttpError, JamfError: Jamf could not be read or stopped answering mid-run.
        Exception: Any other error that stopped the run (an AWS error reading the secret, a
            hold group count that is no number, a coding fault), as it came, after a
            run_failed line that names its type.
        Once settings parse, every raise comes after the metrics line, so a failed run still reports
        RunCompleted 0. A bad setting raises before it; the errors and not-run alarms catch that.
    """
    started = monotonic()
    settings = Settings.from_env(environ)
    if settings.writes and dynamodb is None:
        # Settings already require the table; without a client there is still no store.
        raise ValueError("a live run needs a DynamoDB client for HISTORY_TABLE")
    config = Config(
        hold_group_id=settings.hold_group_id,
        ea_name=settings.ea_name,
        ea_id=settings.ea_id,
        release_after=timedelta(minutes=settings.release_after_minutes),
        overdue_after=timedelta(minutes=settings.overdue_after_minutes),
        writes=settings.writes,
        max_releases=settings.max_releases,
    )

    def log(record: dict[str, Any]) -> None:
        emit(json.dumps({"job": JOB, **record}))

    def phase_done(phase: str, began: float) -> None:
        log({"event": "phase_done", "phase": phase, "ms": int((monotonic() - began) * 1000)})

    def run_end(outcome: str) -> None:
        log(
            {
                "event": "run_end",
                "outcome": outcome,
                "ms": int((monotonic() - started) * 1000),
                "seconds_left": int(RUN_DEADLINE_SECONDS - (monotonic() - started)),
                "peak_memory_mb": peak_memory_mb(),
            }
        )

    # Every Jamf and AWS call logs a start and an end line, so a run that stalls or is killed
    # at its limit leaves its last call as the last line.
    secrets = LoggedClient(secrets, "secretsmanager", log, monotonic)
    dynamodb = LoggedClient(dynamodb, "dynamodb", log, monotonic) if dynamodb is not None else None
    sns = LoggedClient(sns, "sns", log, monotonic) if sns is not None else None
    log({"event": "run_start", "writes": settings.writes, "max_releases": settings.max_releases})
    app_counts = AppCounts()
    try:
        client = JamfClient(
            settings.jamf_url,
            load_client_credentials(secrets, settings.secret_arn),
            open_url=open_url,
            deadline=started + JAMF_DEADLINE_SECONDS,
            monotonic=monotonic,
            log=log,
        )
        history = (
            DynamoHistory(
                dynamodb,
                settings.history_table,
                time_left=lambda: RUN_DEADLINE_SECONDS - (monotonic() - started),
            )
            if settings.history_table and dynamodb is not None
            else None
        )
        run_at = now()
        began = monotonic()
        summary = run_release(
            client.request, config, run_at, log, clock=monotonic, started=started, history=history
        )
        phase_done("release", began)
        began = monotonic()
        # App check hook (app_check.py): follows released iPads until their apps are installed;
        # its apps_missing iPads join summary.needing before the emails below.
        app_counts = check_apps(
            client.request,
            summary,
            DynamoAppStore(history) if history is not None else None,
            run_at,
            log,
            ea_name=config.ea_name,
            fits=lambda seconds: monotonic() - started + seconds <= JAMF_DEADLINE_SECONDS,
            writes=config.writes,
        )
        phase_done("app_check", began)
        # Every iPad that needs a person, overdue or not, for the needs-person alarm's email.
        log_needing(summary.needing, run_at.strftime("%Y-%m-%dT%H:%M:%SZ"), log)
        topic = settings.alert_topic_arn
        if topic and sns is not None:

            def publish(message: str) -> None:
                sns.publish(TopicArn=topic, Message=message)

            # The release pass is done and its counts are real, so a fault in the email step
            # must not turn the run into "not completed" (that feeds the not-run alarm). It is
            # logged by type, counted as NotifyFailed and raised as NotifyFailed below, so the
            # errors alarm still fires; nothing is swallowed.
            try:
                summary.notified, summary.notify_failed, waiting = notify(
                    summary.needing,
                    history,
                    publish,
                    run_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    log,
                    time_left=lambda: RUN_DEADLINE_SECONDS - (monotonic() - started),
                )
            except Exception as e:  # counted and raised as NotifyFailed below
                log(
                    {
                        "event": "needs_person_notify_failed",
                        "step": "notify",
                        "error": type(e).__name__,
                    }
                )
                summary.notify_failed += 1
                waiting = 0
            if waiting:
                log({"event": "needs_person_notify_waiting", "count": waiting})
    except Exception as e:
        # Logged by type only: messages here name paths and statuses, but a type is always safe.
        log({"event": "run_failed", "error": type(e).__name__})
        run_end("failed")
        # Only the completion counts: the job counts were not measured, and a 0 here would read
        # as a real 0 and clear an alarm that should stay (those alarms ignore missing data).
        emit(_metrics_line({"RunCompleted": 0, "LiveRunCompleted": 0}))
        raise
    counts = _counts(summary, completed=not summary.aborted, apps=app_counts)
    error = _error_to_raise(summary, app_counts)
    run_end("failed" if error else "finished")
    emit(_metrics_line(counts))
    if error is not None:
        raise error
    return counts


def _error_to_raise(summary: Summary, app_counts: AppCounts) -> Exception | None:
    """The error a finished run ends with, the first of these that applies; None for a clean run."""
    if summary.abort_error is not None:
        return summary.abort_error
    if summary.failed:
        return ReleaseFailed(f"{summary.failed} of {summary.attempted} releases failed")
    if summary.history_failed:
        return HistoryUnavailable(f"{summary.history_failed} send history reads or writes failed")
    if summary.history_reads and summary.history_read_failed == summary.history_reads:
        return HistoryReadsFailed(f"all {summary.history_reads} management history reads failed")
    if summary.malformed_member:
        return MalformedMembers(f"{summary.malformed_member} hold group records could not be read")
    if summary.notify_failed:
        return NotifyFailed(f"{summary.notify_failed} needs-a-person message sends or marks failed")
    if app_counts.app_check_failed:
        return AppCheckFailed(f"{app_counts.app_check_failed} app check reads or writes failed")
    return None


def _counts(summary: Summary, *, completed: bool, apps: AppCounts | None = None) -> dict[str, int]:
    # A failed write is still a run that read and checked everything, so it counts
    # as completed; only an error that stopped the run leaves RunCompleted at 0.
    # LiveRunCompleted is what the "has not run" alarm watches: a dry run is not a live run,
    # so a preview run never clears it.
    counts = {**summary.counts(), **(apps or AppCounts()).counts()}
    live = int(completed and counts.get("WritesEnabled", 0) == 1)
    return {**counts, "RunCompleted": int(completed), "LiveRunCompleted": live}


def _metrics_line(counts: dict[str, int]) -> str:
    return json.dumps(
        {
            "_aws": {
                "Timestamp": time.time_ns() // 1_000_000,
                "CloudWatchMetrics": [
                    {
                        "Namespace": NAMESPACE,
                        "Dimensions": [["Job"]],
                        "Metrics": [{"Name": k, "Unit": "Count"} for k in counts],
                    }
                ],
            },
            "Job": JOB,
            **counts,
        }
    )


def handler(event: Any, context: Any) -> dict[str, int]:
    """AWS Lambda entry point. The schedule's event is not read: the environment decides
    everything, so a hand invoke behaves exactly like a scheduled run."""
    import boto3
    from botocore.config import Config

    env = dict(os.environ)
    dynamodb = (
        boto3.client("dynamodb", config=Config(**CLIENT_CONFIG))
        if env.get("HISTORY_TABLE")
        else None
    )
    # Both AWS clients get the history limits (CLIENT_CONFIG): botocore's defaults (60 s connect,
    # 60 s read, retries) could hold the run past its 180 s timeout before any Jamf call.
    secrets = boto3.client("secretsmanager", config=Config(**CLIENT_CONFIG))
    sns = (
        boto3.client("sns", config=Config(**CLIENT_CONFIG)) if env.get("ALERT_TOPIC_ARN") else None
    )
    return handle(env, secrets=secrets, dynamodb=dynamodb, sns=sns)
