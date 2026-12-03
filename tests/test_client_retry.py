"""Client.request retry policy: network errors vs. retryable HTTP statuses."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest
import requests
from urllib3.exceptions import MaxRetryError, NewConnectionError, ProtocolError

from tidalapi.client import Client


def _reset() -> requests.ConnectionError:
    """Connection reset after the request was sent."""
    reason = ProtocolError("Connection aborted.", ConnectionResetError(104, "Connection reset by peer"))
    return requests.ConnectionError(MaxRetryError(None, "https://x", reason))


def _refused() -> requests.ConnectionError:
    """Failure while connecting: the request never reached the server."""
    return requests.ConnectionError(MaxRetryError(None, "https://x", NewConnectionError(None, "refused")))


def _response(status: int = 200, headers: dict | None = None) -> MagicMock:
    resp = MagicMock(status_code=status, ok=status < 400, headers=headers or {}, text="")
    return resp


@pytest.fixture()
def clock():
    """Fake time: sleep advances monotonic, so retry schedules run instantly."""
    now = [0.0]
    starts = []

    def sleep(seconds):
        now[0] += seconds

    with patch("time.monotonic", side_effect=lambda: now[0]), patch("time.sleep", side_effect=sleep):
        yield now, starts


@pytest.fixture()
def client(clock):
    now, starts = clock
    c = Client(auth=MagicMock(header={}), http_timeout=(1.0, 1.0), min_request_gap=0)
    c.http = MagicMock()

    def record(*args, **kw):
        starts.append(now[0])
        return c._next(*args, **kw)

    c.http.request.side_effect = record
    return c


def _outcomes(client, *items):
    it = iter(items)

    def next_outcome(*_args, **_kw):
        item = next(it)
        if isinstance(item, BaseException):
            raise item
        return item

    client._next = next_outcome


class TestNetworkRetry:
    def test_get_retries_resets_for_about_10s(self, client, clock):
        _, starts = clock
        _outcomes(client, *[_reset() for _ in range(20)])
        with pytest.raises(requests.ConnectionError):
            client.request("GET", "https://x")
        assert starts == [0.0, 0.5, 1.5, 3.5, 7.5]

    def test_get_recovers_after_reset(self, client):
        _outcomes(client, _reset(), _reset(), _response())
        assert client.request("GET", "https://x").status_code == 200
        assert client.http.request.call_count == 3

    def test_post_not_retried_after_reset(self, client):
        _outcomes(client, _reset(), _response())
        with pytest.raises(requests.ConnectionError):
            client.request("POST", "https://x")
        assert client.http.request.call_count == 1

    def test_post_retried_when_not_sent(self, client):
        _outcomes(client, _refused(), _response())
        assert client.request("POST", "https://x").status_code == 200

    def test_post_retried_when_marked_safe(self, client):
        _outcomes(client, _reset(), _response())
        assert client.request("POST", "https://x", retry_unsafe=True).status_code == 200
        _, kw = client.http.request.call_args
        assert "retry_unsafe" not in kw  # not forwarded to requests

    def test_chunked_encoding_error_retried(self, client):
        _outcomes(client, requests.exceptions.ChunkedEncodingError(), _response())
        assert client.request("GET", "https://x").status_code == 200


class TestStatusRetry:
    def test_503_retried_three_times(self, client):
        _outcomes(client, *[_response(503) for _ in range(5)])
        with pytest.raises(Exception, match="HTTP 503"):
            client.request("GET", "https://x")
        assert client.http.request.call_count == 3

    def test_retry_after_is_honoured(self, client, clock):
        _, starts = clock
        _outcomes(client, _response(429, {"Retry-After": "7"}), _response())
        client.request("GET", "https://x")
        assert starts == [0.0, 7.0]

    def test_network_error_not_retried_by_status_policy(self, client):
        # a reset after a 503 is handled by the network policy, not counted as a status retry
        _outcomes(client, _response(503), _reset(), _response())
        assert client.request("GET", "https://x").status_code == 200


def test_session_has_no_urllib3_retries():
    c = Client(auth=MagicMock(header={}), http_timeout=(1.0, 1.0))
    retries = c.http.get_adapter("https://api.tidal.com").max_retries
    assert retries.total == 0
    assert not retries.status_forcelist
