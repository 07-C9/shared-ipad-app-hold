# ABOUTME: Tests for the boto3 client wrapper that logs each AWS call's start, end, operation and
# ABOUTME: milliseconds, and never its arguments or reply.
import copy
import json

import pytest

from jamf_automations.aws_calls import LoggedClient


class Ticker:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


class Table:
    def __init__(self, tick):
        self.tick = tick
        self.exceptions = "the client's exceptions"

    def put_item(self, TableName, Item):
        self.tick.t += 0.25
        return {"echo": Item}

    def get_item(self, **kw):
        raise KeyError("nope")

    def _private(self):
        return "private"


def wrapped(client=None, tick=None):
    tick = tick or Ticker()
    lines = []
    return LoggedClient(client or Table(tick), "dynamodb", lines.append, tick), lines, tick


def test_a_call_logs_its_start_then_its_end_with_milliseconds_and_returns_the_reply():
    tick = Ticker()
    c, lines, _ = wrapped(Table(tick), tick)
    out = c.put_item(TableName="t", Item={"k": "v"})
    assert out == {"echo": {"k": "v"}}
    assert lines == [
        {"event": "aws_call_start", "service": "dynamodb", "operation": "put_item"},
        {"event": "aws_call", "service": "dynamodb", "operation": "put_item", "ms": 250},
    ]


def test_a_call_that_raises_logs_the_error_type_and_raises_it_again():
    c, lines, _ = wrapped()
    with pytest.raises(KeyError):
        c.get_item(Key={"k": "v"})
    assert lines[-1] == {
        "event": "aws_call",
        "service": "dynamodb",
        "operation": "get_item",
        "error": "KeyError",
        "ms": 0,
    }


def test_the_arguments_and_the_reply_are_never_logged():
    c, lines, _ = wrapped()
    c.put_item(TableName="TABLE-NAME-SENTINEL", Item={"k": "ITEM-SENTINEL"})
    with pytest.raises(KeyError):
        c.get_item(Key={"k": "KEY-SENTINEL"})
    text = json.dumps(lines)
    for word in ("SENTINEL", "echo"):
        assert word not in text


def test_a_call_that_is_killed_in_flight_leaves_its_start_line_last():
    class Killed(Table):
        def put_item(self, **kw):
            raise KeyboardInterrupt

    c, lines, _ = wrapped(Killed(Ticker()))
    with pytest.raises(KeyboardInterrupt):
        c.put_item(TableName="t", Item={})
    assert [x["event"] for x in lines] == ["aws_call_start"]


def test_attributes_that_are_not_calls_and_private_names_pass_through_unlogged():
    c, lines, _ = wrapped()
    assert c.exceptions == "the client's exceptions"
    assert c._private() == "private"
    assert lines == []


def test_a_copy_of_the_wrapper_still_logs_and_looking_up_a_missing_part_does_not_recurse():
    c, lines, _ = wrapped()
    twin = copy.copy(c)
    twin.put_item(TableName="t", Item={})
    assert [x["event"] for x in lines] == ["aws_call_start", "aws_call"]
    with pytest.raises(AttributeError):
        _ = LoggedClient.__new__(LoggedClient).anything
