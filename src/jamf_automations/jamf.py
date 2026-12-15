# ABOUTME: Jamf Pro API client for the release job: OAuth client-credentials token, verified TLS,
# ABOUTME: no redirects, one token refetch on 401, and errors that never carry a secret or a body.
from __future__ import annotations

import http.client
import json
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from typing import Any

# Verified TLS, redirects refused
# so the Authorization header never follows one to another host, the secret only in the token
# POST body, a token renewed before it expires and fetched again once on a 401.
#
# Nothing here sleeps and retries on 429 or 5xx. Jamf's scalability guide (developer.jamf.com/
# jamf-pro/docs/jamf-pro-api-scalability-best-practices) says "Limit your
# interactions with Jamf APIs to no more than 5 concurrent connections" and that Jamf Pro has no
# built-in request rate limit. The job makes one request at a time, and a failed call fails
# the run; the next scheduled run is the retry.

# A Jamf Pro API call that takes this long means Jamf is in trouble; fail rather than wait.
TIMEOUT_SECONDS = 30
# The least a token request waits, even before a call that waits less (a release write waits
# 5 s). A token is fetched before nearly every call, so a token endpoint a little slower than a
# short call's wait would otherwise fail every call. In measured runs tokens took about a second or
# less (inferred from send spacing, not timed); 10 s is ten times that.
TOKEN_TIMEOUT_SECONDS = 10
RENEW_BEFORE_SECONDS = 60
TOKEN_PATH = "/api/oauth/token"
# A reply is read this many bytes at a time, so the call's whole time can be checked between reads.
_READ_PIECE = 65536
_MIN_TOKEN_LENGTH = 20

OpenUrl = Callable[[urllib.request.Request, float], Any]
# (method, path with query, JSON body or None) -> parsed JSON reply, None for 404 or empty
Transport = Callable[..., Any]


class HttpError(RuntimeError):
    """A request failed. The message names the method, path and status, never a body or secret."""

    def __init__(
        self,
        message: str,
        *,
        status: int | None = None,
        no_reply: bool = False,
        deadline_reached: bool = False,
        token_failure: bool = False,
    ) -> None:
        super().__init__(message)
        # The HTTP status, or None when no response came back (timeout, connection refused).
        self.status = status
        # True only when the request was sent and no usable reply came back. urllib raises
        # errors from connecting or sending as URLError, and passes errors from waiting for or
        # reading the reply through unwrapped (AbstractHTTPHandler.do_open, Python 3.13). A
        # token failure is never a missing reply to the call: that request was never sent.
        self.no_reply = no_reply
        # True when the call was never sent because the client's deadline had passed.
        self.deadline_reached = deadline_reached
        # True when the bearer token could not be had, whatever the status: no call can go out
        # until that is fixed, so a caller must never read it as one device's refusal.
        self.token_failure = token_failure


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str
    ) -> None:
        return None


def no_redirect_opener() -> urllib.request.OpenerDirector:
    """An opener with verified TLS that returns a redirect as an error instead of following it."""
    return urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ssl.create_default_context()), _NoRedirect()
    )


def default_open(req: urllib.request.Request, timeout: float) -> Any:
    """Open a request with verified TLS and no redirects."""
    return no_redirect_opener().open(req, timeout=timeout)


def load_client_credentials(secrets: Any, secret_id: str) -> dict[str, str]:
    """Read a Jamf Pro API client's credentials from a Secrets Manager secret.

    Args:
        secrets: A boto3 Secrets Manager client.
        secret_id: ARN or name of the secret holding JSON {"client_id", "client_secret"}.

    Returns:
        {"client_id": ..., "client_secret": ...}; any other keys in the secret are ignored.

    Raises:
        ValueError: If the secret is not that JSON or a value is empty. The message names the
            secret, never its contents.
    """
    try:
        data = json.loads(secrets.get_secret_value(SecretId=secret_id)["SecretString"])
    except (json.JSONDecodeError, KeyError, TypeError):
        raise ValueError(f"secret {secret_id} is not the expected JSON") from None
    if not isinstance(data, dict):
        raise ValueError(f"secret {secret_id} is not the expected JSON")
    creds = {k: data.get(k) for k in ("client_id", "client_secret")}
    if not all(isinstance(v, str) and v for v in creds.values()):
        raise ValueError(f"secret {secret_id} needs client_id and client_secret")
    return {k: str(v) for k, v in creds.items()}


class JamfClient:
    """JSON calls to one Jamf Pro server with a client-credentials bearer token."""

    def __init__(
        self,
        base_url: str,
        creds: dict[str, str],
        *,
        open_url: OpenUrl = default_open,
        clock: Callable[[], float] = time.time,
        deadline: float | None = None,
        monotonic: Callable[[], float] = time.monotonic,
        log: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        """Set up the client; no request is sent until the first call.

        Args:
            base_url: e.g. https://jamf.example.org (a trailing slash is dropped).
            creds: {"client_id", "client_secret"} from load_client_credentials.
            open_url: HTTP opener (verified TLS, no redirects in production).
            clock: Seconds since the epoch, for token renewal.
            deadline: A time on the monotonic clock by which every call must be done. Each wait
                is cut to the time left, and no call starts after it, so no retry or token
                refetch can run past it. None for no deadline.
            monotonic: The clock the deadline is on.
            log: Takes one dict per call: jamf_call_start before it is sent and jamf_call after
                it answers or fails, with the method and path (no query string), the status or
                the error's type, and the milliseconds taken. A call killed in flight leaves
                only its start line. None for no lines.

        Raises:
            ValueError: If base_url is not https.
        """
        if not base_url.startswith("https://"):
            raise ValueError("Jamf URL must be https")
        self._base = base_url.rstrip("/")
        self._id = creds["client_id"]
        self._secret = creds["client_secret"]
        self._open = open_url
        self._clock = clock
        self._deadline = deadline
        self._monotonic = monotonic
        self._log = log
        self._token: str | None = None
        self._expires = 0.0

    def request(
        self,
        method: str,
        path: str,
        body: Any = None,
        *,
        timeout: float = TIMEOUT_SECONDS,
        not_found_ok: bool = True,
    ) -> Any:
        """Send one request and return the parsed JSON reply.

        Args:
            method: GET, POST, PATCH, PUT or DELETE.
            path: Path and query, starting with "/".
            body: JSON body, or None.
            timeout: Seconds to wait for the reply; a write that Jamf finishes late passes less.
            not_found_ok: True returns None for a 404; False raises it, so a caller can tell a
                404 from an empty 2xx body (which also comes back as None).

        Returns:
            The parsed reply; None for an empty body, or for a 404 when not_found_ok is True.

        Raises:
            HttpError: On any other failure, after one token refetch for a 401.
        """
        for attempt in range(2):
            if attempt:
                self._token = None
            status, text = self._send(
                method, path, body, self._bearer(max(timeout, TOKEN_TIMEOUT_SECONDS)), timeout
            )
            if status != 401:
                break
        if status == 404 and not_found_ok:
            return None
        if status >= 300:
            raise HttpError(
                f"{method} {path.split('?', 1)[0]} failed: HTTP {status}", status=status
            )
        if not text.strip():
            return None
        try:
            return json.loads(text)
        except ValueError:
            # Answered, but not with JSON (a proxy or maintenance page): the request went out
            # and its result is unknown, the same as a reply that never came.
            raise HttpError(
                f"{method} {path.split('?', 1)[0]} failed: reply is not JSON", no_reply=True
            ) from None

    def _bearer(self, timeout: float = TIMEOUT_SECONDS) -> str:
        if self._token is None or self._clock() > self._expires - RENEW_BEFORE_SECONDS:
            form = urllib.parse.urlencode(
                {
                    "grant_type": "client_credentials",
                    "client_id": self._id,
                    "client_secret": self._secret,
                }
            ).encode()
            req = urllib.request.Request(
                self._base + TOKEN_PATH,
                data=form,
                method="POST",
                headers={
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Accept": "application/json",
                },
            )
            try:
                status, text = self._call(req, timeout)
            except HttpError as e:
                # A token request that fails once the client's deadline has passed is the run out
                # of time, not Jamf failing the token; with time left it is a token failure.
                spent = self._deadline is not None and self._deadline - self._monotonic() <= 0
                raise HttpError(
                    str(e),
                    status=e.status,
                    deadline_reached=e.deadline_reached or spent,
                    token_failure=True,
                ) from None
            token = ""
            expires_in = 0
            if status == 200:
                try:
                    info = json.loads(text)
                    token = str(info.get("access_token") or "")
                    expires_in = int(info.get("expires_in") or 0)
                except (json.JSONDecodeError, AttributeError, ValueError):
                    token = ""
            if len(token) < _MIN_TOKEN_LENGTH:
                raise HttpError(
                    f"token request to {TOKEN_PATH} failed: HTTP {status}",
                    status=status if status >= 300 else None,
                    token_failure=True,
                )
            self._token = token
            self._expires = self._clock() + expires_in
        return self._token

    def _send(
        self, method: str, path: str, body: Any, token: str, timeout: float = TIMEOUT_SECONDS
    ) -> tuple[int, str]:
        headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
        data = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body).encode()
        req = urllib.request.Request(self._base + path, data=data, method=method, headers=headers)
        return self._call(req, timeout)

    def _call(
        self, req: urllib.request.Request, timeout: float = TIMEOUT_SECONDS
    ) -> tuple[int, str]:
        if self._deadline is not None:
            left = self._deadline - self._monotonic()
            if left <= 0:
                raise HttpError(
                    f"{self._name(req)} not sent: deadline reached", deadline_reached=True
                )
            timeout = min(timeout, left)
            whole = left  # a reply that keeps flowing may use the time left, never more
        else:
            whole = timeout
        name = self._name(req)
        started = self._monotonic()
        self._emit({"event": "jamf_call_start", "call": name})
        try:
            with self._open(req, timeout) as resp:
                status = int(resp.status)
                text = self._read_reply(resp, started + whole)
            self._emit_end(name, started, status=status)
            return status, text
        except urllib.error.HTTPError as e:
            self._emit_end(name, started, status=int(e.code))
            return int(e.code), ""
        except urllib.error.URLError as e:
            self._emit_end(name, started, error=type(e).__name__)
            raise HttpError(f"{name} failed: {type(e).__name__}") from None
        except (OSError, http.client.HTTPException) as e:
            # Raised while waiting for or reading the reply (timeout, reset, a broken reply),
            # after the request went out, so Jamf may still apply it.
            self._emit_end(name, started, error=type(e).__name__)
            raise HttpError(f"{name} failed: {type(e).__name__}", no_reply=True) from None

    def _read_reply(self, resp: Any, end: float) -> str:
        """Read the reply as it arrives and stop once it is still arriving after `end`.

        urllib's timeout is the wait for each socket read, so a reply that keeps arriving a
        little at a time would never time out by itself. http.client's read(n) waits until n
        bytes have arrived or the reply ends, so the clock is only checked between reads that
        return what has arrived so far (read1) where the reply has it.

        Raises:
            TimeoutError: The reply was still arriving after `end` on the monotonic clock.
        """
        read = getattr(resp, "read1", resp.read)
        pieces = []
        while True:
            piece = read(_READ_PIECE)
            if not piece:
                break
            pieces.append(piece)
            if self._monotonic() > end:
                raise TimeoutError("reply took longer than the time the call had")
        return b"".join(pieces).decode("utf-8", "replace")

    def _emit(self, record: dict[str, Any]) -> None:
        if self._log is not None:
            self._log(record)

    def _emit_end(
        self, name: str, started: float, *, status: int | None = None, error: str | None = None
    ) -> None:
        if self._log is None:
            return
        line: dict[str, Any] = {"event": "jamf_call", "call": name}
        if error is not None:
            line["error"] = error
        else:
            line["status"] = status
        line["ms"] = int((self._monotonic() - started) * 1000)
        self._log(line)

    def _name(self, req: urllib.request.Request) -> str:
        return f"{req.get_method()} {req.full_url.split('?', 1)[0].removeprefix(self._base)}"
