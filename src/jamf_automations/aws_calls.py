# ABOUTME: Wraps a boto3 client so every call it makes logs a start line and an end line with the
# ABOUTME: operation and milliseconds taken, never the arguments or the reply.
from __future__ import annotations

import time
from collections.abc import Callable
from typing import Any

_OWN = frozenset({"_client", "_service", "_log", "_monotonic"})


class LoggedClient:
    """A boto3 client whose operations log before they run and after they return or raise.

    Attribute reads that are not calls (a client's `exceptions`, `meta`) pass through. The
    arguments and the reply are never logged: they hold table keys, send rows and secrets.
    A call the run is killed in leaves its start line as the last line of the run's log.
    """

    def __init__(
        self,
        client: Any,
        service: str,
        log: Callable[[dict[str, Any]], None],
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        """Args:
        client: A boto3 client.
        service: Its service's name as the log shows it (for example "dynamodb").
        log: Takes one dict per line: aws_call_start, then aws_call with the error's type when
            the call raised, and the milliseconds it took.
        monotonic: The clock the milliseconds are read on.
        """
        self._client = client
        self._service = service
        self._log = log
        self._monotonic = monotonic

    def __getattr__(self, name: str) -> Any:
        if name in _OWN:
            # Not set yet (a copy or an unpickled object starts empty): looking it up again
            # below would never end.
            raise AttributeError(name)
        attr = getattr(self._client, name)
        if name.startswith("_") or not callable(attr):
            return attr

        def call(*args: Any, **kwargs: Any) -> Any:
            where = {"service": self._service, "operation": name}
            started = self._monotonic()
            self._log({"event": "aws_call_start", **where})
            try:
                result = attr(*args, **kwargs)
            except Exception as e:
                self._log(
                    {
                        "event": "aws_call",
                        **where,
                        "error": type(e).__name__,
                        "ms": int((self._monotonic() - started) * 1000),
                    }
                )
                raise
            self._log(
                {
                    "event": "aws_call",
                    **where,
                    "ms": int((self._monotonic() - started) * 1000),
                }
            )
            return result

        return call
