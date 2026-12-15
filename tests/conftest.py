# ABOUTME: Test guard for every test in this repo: real network opens and real boto3 clients
# ABOUTME: raise, so no test can reach Jamf or AWS. tests/test_jamf.py proves the guard holds.
import urllib.request

import boto3
import boto3.session
import pytest


def _no_network(*args, **kwargs):
    raise RuntimeError("real network call blocked in tests; pass a fake open_url")


def _no_aws(*args, **kwargs):
    raise RuntimeError("real AWS client blocked in tests; pass a fake client")


@pytest.fixture(autouse=True)
def block_real_calls(monkeypatch):
    """Make every path to the network or AWS raise for the length of each test."""
    monkeypatch.setattr(urllib.request, "urlopen", _no_network)
    monkeypatch.setattr(urllib.request.OpenerDirector, "open", _no_network)
    monkeypatch.setattr(boto3, "client", _no_aws)
    monkeypatch.setattr(boto3, "resource", _no_aws)
    monkeypatch.setattr(boto3.session.Session, "client", _no_aws)
    monkeypatch.setattr(boto3.session.Session, "resource", _no_aws)
    # The forwarder reads these at call time; a value from the shell must not change a test.
    for name in (
        "JAMF_URL",
        "REPO_URL",
        "ASSET_TAG_LABEL",
        "ALERT_TIME_ZONE",
        "EA_NAME",
        "AWS_REGION",
    ):
        monkeypatch.delenv(name, raising=False)
