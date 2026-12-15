# ABOUTME: Tests for the shared Jamf Pro client: OAuth token, renewal, one refetch on 401, no
# ABOUTME: redirects, errors without secrets, credentials from Secrets Manager, and the test guard.
import http.client
import io
import json
import urllib.error
import urllib.request

import boto3
import pytest

from jamf_automations.jamf import (
    TIMEOUT_SECONDS,
    TOKEN_TIMEOUT_SECONDS,
    HttpError,
    JamfClient,
    default_open,
    load_client_credentials,
    no_redirect_opener,
)


class FakeOpen:
    """Answers each request from a queue of (status, body) and records what was sent."""

    def __init__(self, *answers):
        self.answers = list(answers)
        self.requests = []
        self.timeouts = []

    def __call__(self, req, timeout):
        self.requests.append(req)
        self.timeouts.append(timeout)
        status, body = self.answers.pop(0)
        if isinstance(status, Exception):
            raise status
        if status >= 400:
            raise urllib.error.HTTPError(req.full_url, status, "err", {}, io.BytesIO(body.encode()))
        return _Resp(status, body)


class _Resp:
    def __init__(self, status, body):
        self.status, self._body = status, body.encode()

    def read(self, size=-1):
        chunk, self._body = (
            (self._body, b"") if size < 0 else (self._body[:size], self._body[size:])
        )
        return chunk

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return None


TOKEN = json.dumps({"access_token": "t" * 120, "expires_in": 1200})
TOKEN2 = json.dumps({"access_token": "u" * 120, "expires_in": 1200})
BASE = "https://jamf.example.org:8443"
CREDS = {"client_id": "cid", "client_secret": "s3cr3t-value"}


def client(opener, clock=lambda: 1000.0, base=BASE):
    return JamfClient(base, CREDS, open_url=opener, clock=clock)


# Guard: no test reaches the network or AWS. These fail if tests/conftest.py's guard is removed.


def test_guard_blocks_the_real_https_opener():
    req = urllib.request.Request("https://guard-check.invalid/")
    with pytest.raises(RuntimeError, match="real network call blocked"):
        default_open(req, 1)


def test_guard_blocks_urlopen():
    with pytest.raises(RuntimeError, match="real network call blocked"):
        urllib.request.urlopen("https://guard-check.invalid/", timeout=1)


def test_guard_blocks_boto3_clients():
    with pytest.raises(RuntimeError, match="real AWS client blocked"):
        boto3.client("secretsmanager", region_name="us-east-1")
    with pytest.raises(RuntimeError, match="real AWS client blocked"):
        boto3.session.Session(region_name="us-east-1").client("secretsmanager")


# Client


def test_first_call_fetches_a_token_with_the_secret_only_in_the_post_body():
    o = FakeOpen((200, TOKEN), (200, '{"results": []}'))
    assert client(o).request("GET", "/api/v2/mobile-devices/detail?x=1") == {"results": []}
    tok, call = o.requests
    assert (tok.get_method(), tok.full_url) == ("POST", BASE + "/api/oauth/token")
    assert b"grant_type=client_credentials" in tok.data
    assert b"client_secret=s3cr3t-value" in tok.data
    assert "s3cr3t-value" not in tok.full_url
    assert call.get_header("Authorization") == "Bearer " + "t" * 120
    assert call.full_url == BASE + "/api/v2/mobile-devices/detail?x=1"
    assert o.timeouts == [TIMEOUT_SECONDS, TIMEOUT_SECONDS]


def test_a_trailing_slash_on_the_url_is_dropped():
    o = FakeOpen((200, TOKEN), (200, "{}"))
    client(o, base=BASE + "/").request("GET", "/a")
    assert o.requests[1].full_url == BASE + "/a"


def test_patch_sends_json_and_parses_the_reply():
    o = FakeOpen((200, TOKEN), (200, '{"id": "5512"}'))
    assert client(o).request("PATCH", "/api/v2/mobile-devices/5512", {"a": 1}) == {"id": "5512"}
    call = o.requests[1]
    assert call.get_method() == "PATCH"
    assert call.get_header("Content-type") == "application/json"
    assert json.loads(call.data) == {"a": 1}


def test_token_is_reused_until_a_minute_before_it_expires():
    now = [1000.0]
    o = FakeOpen((200, TOKEN), (200, "{}"), (200, "{}"), (200, TOKEN2), (200, "{}"))
    c = client(o, clock=lambda: now[0])
    c.request("GET", "/a")
    now[0] = 1000.0 + 1139
    c.request("GET", "/b")
    now[0] = 1000.0 + 1141
    c.request("GET", "/c")
    assert [r.full_url.rsplit("/", 1)[-1] for r in o.requests] == ["token", "a", "b", "token", "c"]


def test_a_401_fetches_a_new_token_once_then_succeeds():
    o = FakeOpen((200, TOKEN), (401, ""), (200, TOKEN2), (200, '{"ok": 1}'))
    assert client(o).request("GET", "/a") == {"ok": 1}
    assert o.requests[3].get_header("Authorization") == "Bearer " + "u" * 120


def test_a_second_401_is_an_error_not_a_loop():
    o = FakeOpen((200, TOKEN), (401, ""), (200, TOKEN2), (401, ""))
    with pytest.raises(HttpError, match="401") as e:
        client(o).request("GET", "/a")
    assert e.value.status == 401
    assert len(o.requests) == 4


@pytest.mark.parametrize("status", [400, 403, 409, 429, 500, 503])
def test_other_http_errors_are_raised_without_retry_and_without_the_body(status):
    o = FakeOpen((200, TOKEN), (status, '{"secret": "s3cr3t-value"}'))
    with pytest.raises(HttpError) as e:
        client(o).request("GET", "/a?filter=x")
    assert e.value.status == status
    assert str(e.value) == f"GET /a failed: HTTP {status}"
    assert "s3cr3t" not in str(e.value)
    assert len(o.requests) == 2


def test_a_404_comes_back_as_none():
    o = FakeOpen((200, TOKEN), (404, ""))
    assert client(o).request("GET", "/a") is None


def test_an_empty_body_comes_back_as_none():
    o = FakeOpen((200, TOKEN), (204, ""))
    assert client(o).request("PATCH", "/a", {}) is None


def test_no_response_is_an_error_with_no_status():
    o = FakeOpen((200, TOKEN), (TimeoutError("timed out"), ""))
    with pytest.raises(HttpError, match="GET /a failed: TimeoutError") as e:
        client(o).request("GET", "/a?q=1")
    assert e.value.status is None
    # A bare TimeoutError comes from waiting for the reply, after the request was sent.
    assert e.value.no_reply is True


@pytest.mark.parametrize(
    "err",
    [
        urllib.error.URLError(ConnectionRefusedError("refused")),
        urllib.error.URLError(TimeoutError("connect timed out")),
        urllib.error.URLError("name not known"),
    ],
)
def test_a_failure_before_the_request_was_sent_is_not_a_missing_reply(err):
    # urllib wraps errors raised while connecting or sending in URLError (do_open).
    o = FakeOpen((200, TOKEN), (err, ""))
    with pytest.raises(HttpError) as e:
        client(o).request("PATCH", "/api/v2/mobile-devices/5512", {"a": 1}, timeout=10)
    assert (e.value.status, e.value.no_reply) == (None, False)


def test_a_refused_token_carries_its_status_and_is_not_a_missing_reply():
    o = FakeOpen((403, ""))
    with pytest.raises(HttpError) as e:
        client(o).request("PATCH", "/api/v2/mobile-devices/5512", {"a": 1}, timeout=10)
    assert (e.value.status, e.value.no_reply) == (403, False)
    assert len(o.requests) == 1


def test_a_token_request_that_times_out_is_not_a_missing_reply_to_the_call():
    o = FakeOpen((TimeoutError("timed out"), ""))
    with pytest.raises(HttpError) as e:
        client(o).request("PATCH", "/api/v2/mobile-devices/5512", {"a": 1}, timeout=10)
    assert e.value.no_reply is False
    assert len(o.requests) == 1


def test_token_failure_names_the_status_and_never_the_secret():
    o = FakeOpen((400, '{"error": "invalid_client", "client_secret": "s3cr3t-value"}'))
    with pytest.raises(HttpError) as e:
        client(o).request("GET", "/a")
    assert str(e.value) == "token request to /api/oauth/token failed: HTTP 400"
    assert "s3cr3t" not in str(e.value)


@pytest.mark.parametrize(
    "reply",
    [(400, ""), (403, ""), (500, ""), (200, '{"access_token": "short"}'), (TimeoutError("t"), "")],
)
def test_every_token_failure_is_marked_as_a_token_failure(reply):
    o = FakeOpen(reply)
    with pytest.raises(HttpError) as e:
        client(o).request("PATCH", "/api/v2/mobile-devices/5512", {"a": 1}, timeout=10)
    assert e.value.token_failure is True


def test_a_refused_call_is_not_a_token_failure():
    o = FakeOpen((200, TOKEN), (500, ""))
    with pytest.raises(HttpError) as e:
        client(o).request("PATCH", "/api/v2/mobile-devices/5512", {"a": 1}, timeout=10)
    assert (e.value.status, e.value.token_failure) == (500, False)


def test_a_short_token_is_refused():
    o = FakeOpen((200, json.dumps({"access_token": "short", "expires_in": 1200})))
    with pytest.raises(HttpError, match="token"):
        client(o).request("GET", "/a")


def test_a_url_that_is_not_https_is_refused():
    with pytest.raises(ValueError, match="https"):
        JamfClient("http://jamf.example.org", CREDS, open_url=FakeOpen())


def test_redirects_are_not_followed():
    handlers = no_redirect_opener().handlers
    redirect = next(h for h in handlers if isinstance(h, urllib.request.HTTPRedirectHandler))
    req = urllib.request.Request(
        "https://jamf.example.org/a", headers={"Authorization": "Bearer x"}
    )
    assert redirect.redirect_request(req, None, 302, "Found", {}, "https://evil.example/") is None


# Credentials


class FakeSecrets:
    def __init__(self, value):
        self.value = value
        self.asked = []

    def get_secret_value(self, SecretId):
        self.asked.append(SecretId)
        return {"SecretString": self.value}


ARN = "arn:aws:secretsmanager:us-east-1:111122223333:secret:jamf-automations-jamf-AbCdEf"


def test_credentials_come_from_one_secret_by_arn():
    sm = FakeSecrets(json.dumps({"client_id": "a", "client_secret": "b", "note": "ignored"}))
    assert load_client_credentials(sm, ARN) == {"client_id": "a", "client_secret": "b"}
    assert sm.asked == [ARN]


@pytest.mark.parametrize(
    "value",
    [
        json.dumps({"client_id": "a"}),
        json.dumps({"client_id": "", "client_secret": "s3cr3t-value"}),
        json.dumps({"client_id": 5, "client_secret": "s3cr3t-value"}),
        json.dumps(["s3cr3t-value"]),
        "not json s3cr3t-value",
    ],
)
def test_bad_credentials_are_refused_without_echoing_them(value):
    with pytest.raises(ValueError) as e:
        load_client_credentials(FakeSecrets(value), ARN)
    assert "s3cr3t" not in str(e.value)
    assert ARN in str(e.value)


def test_a_call_waits_the_default_timeout_unless_it_passes_its_own():
    o = FakeOpen((200, TOKEN), (200, "{}"), (200, "{}"))
    c = client(o)
    c.request("GET", "/api/v1/x")
    c.request("PATCH", "/api/v2/mobile-devices/5512", {"a": 1}, timeout=10)
    # The token call and the plain GET use the default; only the PATCH waits less.
    assert o.timeouts == [TIMEOUT_SECONDS, TIMEOUT_SECONDS, 10]


def test_a_token_fetched_for_a_short_call_waits_only_that_long():
    o = FakeOpen((200, TOKEN), (200, "{}"))
    client(o).request("PATCH", "/api/v2/mobile-devices/5512", {"a": 1}, timeout=10)
    assert o.timeouts == [10, 10]


@pytest.mark.parametrize(
    "err",
    [
        ConnectionResetError("reset by peer"),
        http.client.RemoteDisconnected("closed"),
        http.client.IncompleteRead(b""),
        http.client.BadStatusLine("x"),
    ],
)
def test_a_reply_that_breaks_after_the_request_was_sent_is_a_missing_reply(err):
    # urllib passes errors from getresponse and read through unwrapped (do_open), so anything
    # but URLError here came after the request went out; Jamf may still apply it.
    o = FakeOpen((200, TOKEN), (err, ""))
    with pytest.raises(HttpError) as e:
        client(o).request("PATCH", "/api/v2/mobile-devices/5512", {"a": 1}, timeout=10)
    assert (e.value.status, e.value.no_reply) == (None, True)


@pytest.mark.parametrize("method", ["PATCH", "GET"])
def test_a_2xx_reply_that_is_not_json_is_a_missing_reply(method):
    # A proxy or maintenance page answering 200 with HTML: the request went out, the result
    # is unknown.
    o = FakeOpen((200, TOKEN), (200, "<html>maintenance</html>"))
    with pytest.raises(HttpError) as e:
        client(o).request(method, "/api/v2/mobile-devices/5512", None)
    assert (e.value.status, e.value.no_reply) == (None, True)
    assert "<html>" not in str(e.value)


class Ticker:
    """A monotonic clock that moves on only when told."""

    def __init__(self, t=0.0):
        self.t = t

    def __call__(self):
        return self.t


def test_no_call_starts_once_the_deadline_has_passed():
    o = FakeOpen((200, TOKEN))
    tick = Ticker(100.0)
    c = JamfClient(BASE, CREDS, open_url=o, deadline=100.0, monotonic=tick)
    with pytest.raises(HttpError) as e:
        c.request("PATCH", "/api/v2/mobile-devices/5512", {"a": 1}, timeout=10)
    assert (e.value.status, e.value.no_reply, e.value.deadline_reached) == (None, False, True)
    assert o.requests == []


def test_each_wait_is_cut_to_the_time_left():
    o = FakeOpen((200, TOKEN), (200, "{}"))
    c = JamfClient(BASE, CREDS, open_url=o, deadline=104.0, monotonic=Ticker(100.0))
    c.request("PATCH", "/api/v2/mobile-devices/5512", {"a": 1}, timeout=10)
    assert o.timeouts == [4.0, 4.0]


def test_a_401_refetch_path_cannot_run_past_the_deadline():
    # Token, PATCH answered 401, token again, PATCH again: each call uses 10 s on this clock.
    tick = Ticker(0.0)

    class SlowOpen(FakeOpen):
        def __call__(self, req, timeout):
            assert tick.t + timeout <= 25.0
            try:
                return super().__call__(req, timeout)
            finally:
                tick.t += 10

    o = SlowOpen((200, TOKEN), (401, ""), (200, TOKEN), (200, "{}"))
    c = JamfClient(BASE, CREDS, open_url=o, deadline=25.0, monotonic=tick)
    with pytest.raises(HttpError) as e:
        c.request("PATCH", "/api/v2/mobile-devices/5512", {"a": 1}, timeout=10)
    assert e.value.deadline_reached is True
    assert len(o.requests) == 3


def test_without_a_deadline_waits_are_not_cut():
    o = FakeOpen((200, TOKEN), (200, "{}"))
    client(o).request("GET", "/a")
    assert o.timeouts == [TIMEOUT_SECONDS, TIMEOUT_SECONDS]


def test_a_404_raises_when_the_caller_says_not_found_is_an_error():
    o = FakeOpen((200, TOKEN), (404, ""))
    with pytest.raises(HttpError) as e:
        client(o).request("PATCH", "/api/v2/mobile-devices/5512", {"a": 1}, not_found_ok=False)
    assert (e.value.status, e.value.no_reply) == (404, False)


def test_an_empty_2xx_still_comes_back_as_none_when_not_found_is_an_error():
    o = FakeOpen((200, TOKEN), (204, ""))
    assert (
        client(o).request("PATCH", "/api/v2/mobile-devices/5512", {"a": 1}, not_found_ok=False)
        is None
    )


def test_a_token_wait_cut_short_by_the_deadline_is_out_of_time_not_a_jamf_failure():
    # The token wait was cut to the 3 s left and ran out: the run's deadline caused it, so the
    # caller must defer, never read it as Jamf refusing a token.
    tick = Ticker(100.0)

    class SlowToken(FakeOpen):
        def __call__(self, req, timeout):
            tick.t += timeout
            return super().__call__(req, timeout)

    o = SlowToken((TimeoutError("timed out"), ""))
    c = JamfClient(BASE, CREDS, open_url=o, deadline=103.0, monotonic=tick)
    with pytest.raises(HttpError) as e:
        c.request("PATCH", "/api/v2/mobile-devices/5512", {"a": 1}, timeout=5)
    assert (e.value.deadline_reached, e.value.token_failure) == (True, True)


def test_a_token_that_times_out_with_time_left_is_still_a_token_failure():
    tick = Ticker(100.0)

    class SlowToken(FakeOpen):
        def __call__(self, req, timeout):
            tick.t += timeout
            return super().__call__(req, timeout)

    o = SlowToken((TimeoutError("timed out"), ""))
    c = JamfClient(BASE, CREDS, open_url=o, deadline=170.0, monotonic=tick)
    with pytest.raises(HttpError) as e:
        c.request("PATCH", "/api/v2/mobile-devices/5512", {"a": 1}, timeout=5)
    assert (e.value.deadline_reached, e.value.token_failure) == (False, True)


def test_a_token_for_a_short_call_still_gets_the_token_wait():
    # A release write waits 5 s, but its token gets TOKEN_TIMEOUT_SECONDS, so a token endpoint a
    # little slower than the write wait does not stop every run.
    o = FakeOpen((200, TOKEN), (200, "{}"))
    c = client(o)
    c.request("PATCH", "/api/v2/mobile-devices/5512", {"a": 1}, timeout=5)
    assert o.timeouts == [TOKEN_TIMEOUT_SECONDS, 5]
    assert TOKEN_TIMEOUT_SECONDS == 10


def test_a_token_connection_reset_with_time_left_is_a_token_failure_even_when_the_wait_was_cut():
    # The wait was cut to the 8 s left, but the endpoint reset the connection at once: that is
    # Jamf failing the token, not the run running out of time.
    tick = Ticker(100.0)
    o = FakeOpen((ConnectionResetError("reset"), ""))
    c = JamfClient(BASE, CREDS, open_url=o, deadline=108.0, monotonic=tick)
    with pytest.raises(HttpError) as e:
        c.request("PATCH", "/api/v2/mobile-devices/5512", {"a": 1}, timeout=5)
    assert (e.value.deadline_reached, e.value.token_failure) == (False, True)


def test_a_token_connect_timeout_cut_short_by_the_deadline_is_out_of_time():
    # A connect timeout comes back as URLError (no_reply False); once the cut wait has used up
    # the run deadline it is still the run out of time, not Jamf failing the token.
    tick = Ticker(100.0)

    class SlowConnect(FakeOpen):
        def __call__(self, req, timeout):
            tick.t += timeout
            return super().__call__(req, timeout)

    o = SlowConnect((urllib.error.URLError(TimeoutError("connect timed out")), ""))
    c = JamfClient(BASE, CREDS, open_url=o, deadline=103.0, monotonic=tick)
    with pytest.raises(HttpError) as e:
        c.request("PATCH", "/api/v2/mobile-devices/5512", {"a": 1}, timeout=5)
    assert (e.value.deadline_reached, e.value.token_failure) == (True, True)


# Every call is logged before it is sent and after it answers, so a stall shows its last call.


def logged_client(opener, tick=None, **kw):
    lines = []
    tick = tick or Ticker(0.0)
    c = JamfClient(
        BASE, CREDS, open_url=opener, clock=lambda: 1000.0, monotonic=tick, log=lines.append, **kw
    )
    return c, lines


def test_each_call_logs_a_start_and_an_end_with_status_and_milliseconds():
    class Stepping(FakeOpen):
        def __call__(self, req, timeout):
            tick.t += 1.5
            return super().__call__(req, timeout)

    tick = Ticker(10.0)
    c, lines = logged_client(Stepping((200, TOKEN), (200, '{"a": 1}')), tick)
    c.request("GET", "/api/v2/mobile-devices/detail?filter=mobileDeviceId=in=(5512)&page=0")
    assert [(x["event"], x["call"]) for x in lines] == [
        ("jamf_call_start", "POST /api/oauth/token"),
        ("jamf_call", "POST /api/oauth/token"),
        ("jamf_call_start", "GET /api/v2/mobile-devices/detail"),
        ("jamf_call", "GET /api/v2/mobile-devices/detail"),
    ]
    ends = [x for x in lines if x["event"] == "jamf_call"]
    assert [(x["status"], x["ms"]) for x in ends] == [(200, 1500), (200, 1500)]


def test_no_query_string_or_token_is_ever_logged():
    c, lines = logged_client(FakeOpen((200, TOKEN), (200, "{}")))
    c.request("GET", "/api/v2/mobile-devices/detail?filter=mobileDeviceId=in=(5512)&page=0")
    text = json.dumps(lines)
    for word in ("filter", "page=0", "t" * 20, CREDS["client_secret"], CREDS["client_id"]):
        assert word not in text


def test_an_http_error_status_is_logged_as_the_status():
    c, lines = logged_client(FakeOpen((200, TOKEN), (500, "boom")))
    with pytest.raises(HttpError):
        c.request("GET", "/api/v2/x")
    assert lines[-1] == {"event": "jamf_call", "call": "GET /api/v2/x", "status": 500, "ms": 0}


@pytest.mark.parametrize(
    ("raised", "name"),
    [
        (urllib.error.URLError("refused"), "URLError"),
        (ConnectionResetError("reset"), "ConnectionResetError"),
        (http.client.IncompleteRead(b""), "IncompleteRead"),
    ],
)
def test_a_call_that_raises_is_logged_with_the_error_type_only(raised, name):
    c, lines = logged_client(FakeOpen((200, TOKEN), (raised, "")))
    with pytest.raises(HttpError):
        c.request("GET", "/api/v2/x")
    assert lines[-1] == {"event": "jamf_call", "call": "GET /api/v2/x", "error": name, "ms": 0}


def test_a_call_that_never_answers_leaves_its_start_line_as_the_last_line():
    class Hangs(FakeOpen):
        def __call__(self, req, timeout):
            if len(self.requests) == 1:
                raise KeyboardInterrupt  # the run is killed with the call in flight
            return super().__call__(req, timeout)

    c, lines = logged_client(Hangs((200, TOKEN), (200, "{}")))
    with pytest.raises(KeyboardInterrupt):
        c.request("GET", "/api/v2/x")
    assert lines[-1] == {"event": "jamf_call_start", "call": "GET /api/v2/x"}


# A reply's whole time is bounded: by the run's deadline when the client has one (a reply that keeps
# flowing may use the time left, as before), else by the call's timeout.


class Dripping:
    """A reply that gives one byte at a time, each after `delay` seconds: urllib's timeout, which
    is per socket read, never fires on it."""

    def __init__(self, tick, delay, body):
        self.status, self._tick, self._delay, self._body = 200, tick, delay, body

    def read(self, size=-1):
        if not self._body:
            return b""
        self._tick.t += self._delay
        piece, self._body = self._body[:1], self._body[1:]
        return piece

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return None


def dripping_client(tick, body, delay, **kw):
    sent = []

    def opener(req, timeout):
        sent.append(req.full_url)
        return _Resp(200, TOKEN) if len(sent) == 1 else Dripping(tick, delay, body)

    return logged_client(opener, tick, **kw)


def test_a_reply_that_drips_past_the_runs_deadline_is_cut_off_as_no_reply():
    tick = Ticker(0.0)
    c, lines = dripping_client(tick, b"x" * 1000, 10.0, deadline=30.0)
    with pytest.raises(HttpError) as e:
        c.request("GET", "/api/v2/slow", timeout=30)
    assert e.value.no_reply is True
    assert tick.t == 40.0  # the fourth read passed the 30 s the run had left, and stopped it
    assert lines[-1] == {
        "event": "jamf_call",
        "call": "GET /api/v2/slow",
        "error": "TimeoutError",
        "ms": 40000,
    }


def test_a_reply_that_keeps_flowing_may_use_the_time_left_to_the_deadline():
    # 8 bytes, 5 s apart: 40 s, past the call's 30 s timeout but inside the run's deadline.
    tick = Ticker(0.0)
    c, _lines = dripping_client(tick, b'{"a": 1}', 5.0, deadline=100.0)
    assert c.request("GET", "/api/v2/slow", timeout=30) == {"a": 1}


def test_a_client_with_no_deadline_cuts_a_dripping_reply_at_the_calls_timeout():
    tick = Ticker(0.0)
    c, _lines = dripping_client(tick, b"x" * 1000, 10.0)
    with pytest.raises(HttpError) as e:
        c.request("GET", "/api/v2/slow", timeout=30)
    assert e.value.no_reply is True and tick.t == 40.0


class DrippingSocket:
    """A socket whose reply arrives 100 bytes per read, 0.3 s apart, as a slow Jamf would send a
    small body."""

    def __init__(self, tick, body):
        head = f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\n\r\n".encode()
        self._data, self._tick = head + body, tick

    def makefile(self, *a, **kw):
        sock = self

        class Raw(io.RawIOBase):
            def readable(self):
                return True

            def readinto(self, buf):
                piece = sock._data[: min(100, len(buf))]
                sock._data = sock._data[len(piece) :]
                if piece:
                    sock._tick.t += 0.3
                buf[: len(piece)] = piece
                return len(piece)

        return io.BufferedReader(Raw())

    def close(self):
        return None


def test_a_real_http_reply_that_drips_small_pieces_is_cut_at_its_timeout():
    # http.client's read(n) waits until n bytes or the end, so a check between reads only runs
    # after the whole small reply has dripped in; the client reads what has arrived instead.
    tick = Ticker(0.0)
    sent = []

    def opener(req, timeout):
        sent.append(1)
        if len(sent) == 1:
            return _Resp(200, TOKEN)
        reply = http.client.HTTPResponse(DrippingSocket(tick, b"x" * 2000))
        reply.begin()
        return reply

    c, lines = logged_client(opener, tick)
    with pytest.raises(HttpError):
        c.request("GET", "/api/v2/slow", timeout=2)
    assert 2.0 < tick.t < 3.0  # stopped at the first piece past 2 s, not after all 2,000 bytes
    assert lines[-1]["error"] == "TimeoutError"


def test_a_reply_that_arrives_in_pieces_inside_the_timeout_is_read_whole():
    body = '{"results": [' + ",".join(["1"] * 40000) + "]}"
    c, _lines = logged_client(FakeOpen((200, TOKEN), (200, body)))
    assert len(c.request("GET", "/api/v2/big")["results"]) == 40000
