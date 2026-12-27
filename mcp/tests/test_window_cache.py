"""One window's cached records must not answer for another window.

OTX, GreyNoise and Intel 471 put ``time_range`` into the request and left it out
of the cache key, so after a 7-day fetch a 30-day one was given the 7-day
records for the rest of the hour, with nothing to say so. This asks every feed
the server registers, so an adapter added later is covered without being named.
"""

from __future__ import annotations

import inspect
import re

import httpx
import pytest
from pytest_httpx import HTTPXMock

import threat_intel_mcp.server as server

_SOURCES = {s.adapter.name: s.adapter for s in server._FEED_SOURCES + server._VULN_SOURCES}

# The feeds that send the window upstream. The others publish one current list,
# record the window for the ledger only, and rightly keep one cached copy.
_SENDS_THE_WINDOW = {"AlienVault OTX", "GreyNoise", "Intel 471", "NVD", "ThreatFox"}

# Quiet but readable: every envelope an adapter looks for, holding nothing.
_QUIET = {
    "data": [],
    "results": [],
    "indicators": [],
    "vulnerabilities": [],
    "totalResults": 0,
    "resultsPerPage": 0,
    "query_status": "ok",
}


class _Credentials:
    def get(self, adapter_name: str, key: str) -> str:
        return "dummy-value-for-test"


def _fresh(name: str):
    """A new adapter of the kind registered under ``name``, with its cache empty."""
    kind = type(_SOURCES[name])
    return kind(_Credentials()) if inspect.signature(kind).parameters else kind()


def _windowless(request: httpx.Request) -> str:
    """A request as text, with the clock taken out of it.

    A start time a few milliseconds apart is the same window, so epoch and
    ISO times are cut to the day.
    """
    text = f"{request.method} {request.url} {request.content.decode()}"
    text = re.sub(r"\b(\d{13})\b", lambda m: str(int(m[1]) // 86_400_000), text)
    return re.sub(r"(\d{4}-\d\d-\d\d)T[\d:.%A-Z+-]*", r"\1", text)


async def _requests(adapter, httpx_mock: HTTPXMock, window: str) -> list[str]:
    before = len(httpx_mock.get_requests())
    try:
        await adapter.fetch(time_range=window)
    except Exception:  # noqa: BLE001 - a body this mock cannot imitate; the request is what is read
        pass
    return [_windowless(r) for r in httpx_mock.get_requests()[before:]]


@pytest.fixture()
def quiet_upstream(httpx_mock: HTTPXMock) -> HTTPXMock:
    httpx_mock.add_response(url=re.compile(r"https://.+"), json=_QUIET)
    return httpx_mock


_REUSE = pytest.mark.httpx_mock(
    assert_all_responses_were_requested=False, can_send_already_matched_responses=True
)


@_REUSE
@pytest.mark.asyncio
@pytest.mark.parametrize("name", sorted(_SOURCES))
async def test_the_list_of_feeds_that_send_the_window_is_right(name, quiet_upstream):
    """Two fresh adapters, two windows: do the requests differ?"""
    week = await _requests(_fresh(name), quiet_upstream, "7d")
    days = await _requests(_fresh(name), quiet_upstream, "2d")

    assert week and days, "the adapter made no request"
    assert (week != days) == (name in _SENDS_THE_WINDOW)


@_REUSE
@pytest.mark.asyncio
@pytest.mark.parametrize("name", sorted(_SENDS_THE_WINDOW))
async def test_a_second_window_is_asked_for_and_a_repeated_one_is_not(name, quiet_upstream):
    adapter = _fresh(name)

    week = await _requests(adapter, quiet_upstream, "7d")
    days = await _requests(adapter, quiet_upstream, "2d")

    assert week and days and week != days
    assert await _requests(adapter, quiet_upstream, "7d") == []
    assert await _requests(adapter, quiet_upstream, "2d") == []


@_REUSE
@pytest.mark.asyncio
@pytest.mark.parametrize("name", sorted(_SENDS_THE_WINDOW))
async def test_a_window_in_hours_is_sent_like_one_in_days(name, quiet_upstream):
    """GreyNoise and Intel 471 dropped a range in hours and sent no bound at
    all, so "24h" returned records of any age."""
    hours = await _requests(_fresh(name), quiet_upstream, "48h")

    assert hours and hours != await _requests(_fresh(name), quiet_upstream, "168h")
    days = await _requests(_fresh(name), quiet_upstream, "2d")
    assert [r.replace("48h", "2d") for r in hours] == days


@pytest.mark.asyncio
async def test_each_window_gets_its_own_records(httpx_mock: HTTPXMock):
    """The defect as a caller met it: 30 days asked for, 7 days' records given."""

    def answer(request: httpx.Request) -> httpx.Response:
        wide = "last_seen:30d" in request.url.params["query"]
        hosts = ["198.51.100.1", "198.51.100.2"] if wide else ["198.51.100.1"]
        return httpx.Response(
            200, json={"data": [{"ip": ip, "classification": "malicious"} for ip in hosts]}
        )

    httpx_mock.add_callback(answer, is_reusable=True)
    adapter = _fresh("GreyNoise")

    assert (await adapter.fetch(time_range="7d")).record_count == 1
    assert (await adapter.fetch(time_range="30d")).record_count == 2
    assert (await adapter.fetch(time_range="7d")).record_count == 1
    assert len(httpx_mock.get_requests()) == 2


@_REUSE
@pytest.mark.asyncio
@pytest.mark.parametrize("name", ["AlienVault OTX", "Intel 471"])
async def test_a_day_and_twenty_four_hours_are_one_window(name, quiet_upstream):
    adapter = _fresh(name)

    assert await _requests(adapter, quiet_upstream, "24h")
    assert await _requests(adapter, quiet_upstream, "1d") == []
