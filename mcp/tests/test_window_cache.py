"""Every feed must answer for the window it was asked for, or say it did not.

OTX, GreyNoise and Intel 471 put ``time_range`` into the request and left it out
of the cache key, so after a 7-day fetch a 30-day one was given the 7-day
records for the rest of the hour, with nothing to say so. This asks every feed
the server registers, so an adapter added later is covered without being named.

The units are the other half. Each adapter read ``time_range`` for itself, so
"3w" was seven days to NVD, no filter at all to GreyNoise and Intel 471, and an
error to OTX. They now share ``parse_time_range``.
"""

from __future__ import annotations

import inspect
import json
import re
from datetime import timedelta
from pathlib import Path

import httpx
import pytest
from pytest_httpx import HTTPXMock

import threat_intel_mcp.server as server
from threat_intel_mcp.adapters import (
    censys,
    greynoise,
    intel471,
    nvd,
    otx,
    shodan,
    urlhaus,
    vulncheck,
)
from threat_intel_mcp.adapters.base import parse_time_range

_SCHEMA = (
    Path(__file__).parents[2] / "skills/cyber-threat-intel/schemas/output.schema.json"
)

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


def test_every_unit_the_skill_offers_is_read():
    """The skill's schema decides which ranges a user may ask for."""
    pattern = json.loads(_SCHEMA.read_text(encoding="utf-8"))["definitions"]["time_range"]["pattern"]
    units = re.search(r"\(([a-z|]+)\)\$$", pattern)[1].split("|")

    assert set(units) >= {"h", "d", "w", "mo"}
    for unit in units:
        assert re.fullmatch(pattern, f"3{unit}")
        assert parse_time_range(f"3{unit}") == 3 * parse_time_range(f"1{unit}")


@pytest.mark.parametrize(
    ("time_range", "length"),
    [
        ("30m", timedelta(minutes=30)),
        ("24h", timedelta(days=1)),
        ("7d", timedelta(days=7)),
        ("3w", timedelta(days=21)),
        ("6mo", timedelta(days=180)),
        (" 6 MO ", timedelta(days=180)),
    ],
)
def test_lengths(time_range, length):
    assert parse_time_range(time_range) == length


@pytest.mark.parametrize("bad", ["", "all", "0d", "-7d", "7", "d", "1.5d", "7dd", "7y", "9" * 30 + "d", "9" * 5000 + "d"])
def test_anything_else_is_a_caller_error(bad):
    with pytest.raises(ValueError, match="Unrecognised time_range") as caught:
        parse_time_range(bad)
    assert len(str(caught.value)) < 250


@_REUSE
@pytest.mark.asyncio
@pytest.mark.parametrize(("longer", "in_days"), [("2w", "14d"), ("2mo", "60d")])
@pytest.mark.parametrize("name", sorted(_SENDS_THE_WINDOW))
async def test_weeks_and_months_are_sent_as_their_days(name, longer, in_days, quiet_upstream):
    sent = await _requests(_fresh(name), quiet_upstream, longer)

    assert sent and sent == await _requests(_fresh(name), quiet_upstream, in_days)


@pytest.mark.asyncio
@pytest.mark.parametrize("name", sorted(_SENDS_THE_WINDOW))
async def test_a_range_no_feed_can_read_is_refused_before_any_request(name, httpx_mock):
    with pytest.raises(ValueError, match="Unrecognised time_range"):
        await _fresh(name).fetch(time_range="last week")
    assert not httpx_mock.get_requests()


@pytest.mark.asyncio
async def test_nvd_says_when_it_cannot_look_back_that_far(httpx_mock: HTTPXMock):
    httpx_mock.add_response(json=_QUIET)
    adapter = _fresh("NVD")

    assert (await adapter.fetch(time_range="120d")).partial_failure == []
    # The same 120 days, from the cache, and still not the six months asked for.
    [note] = (await adapter.fetch(time_range="6mo")).partial_failure
    assert "120 days" in note and "180" in note


def _endless(request: httpx.Request) -> httpx.Response:
    """A full page, and always another one after it."""
    page = [{"ip": "198.51.100.1", "classification": "malicious"}] * greynoise.PAGE_SIZE
    return httpx.Response(
        200,
        json={
            "count": 212_702,
            # GreyNoise
            "data": page,
            "request_metadata": {"count": 212_702, "scroll": "more", "complete": False},
            # OTX
            "results": [{"name": "p", "indicators": []}] * otx.PAGE_SIZE,
            "next": "https://otx.alienvault.com/api/v1/pulses/subscribed?page=2",
            # Intel 471
            "indicators": [{"data": {}}] * intel471.PAGE_COUNT,
            "cursorNext": "more",
            # NVD
            "vulnerabilities": [{"cve": {}}] * 2,
            "resultsPerPage": nvd.PAGE_SIZE,
            "totalResults": 212_702,
        },
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("name", "read"),
    [
        ("AlienVault OTX", "200 of 212,702"),
        ("GreyNoise", "300 of 212,702"),
        ("Intel 471", "300 records"),
        ("NVD", "10,000 of 212,702"),
    ],
)
async def test_a_fetch_that_stopped_at_its_page_limit_says_so(name, read, httpx_mock: HTTPXMock):
    """GreyNoise's recorded query matched 212,702 hosts, of which 300 are read.
    Said again for a cached answer, which is no more complete than the first."""
    httpx_mock.add_callback(_endless, is_reusable=True)
    adapter = _fresh(name)

    for _ in range(2):
        [note] = (await adapter.fetch(time_range="30d")).partial_failure
        assert read in note and "page" in note


def _hit(n: int) -> dict:
    return {"ip_str": f"198.51.100.{n % 250 + 1}", "ip": f"198.51.100.{n % 250 + 1}"}


# These five stopped at a limit of their own and reported a complete fetch.
_FULL = {
    "Shodan": ({"matches": [_hit(0)] * shodan.PAGE_SIZE, "total": 4_000}, "300 of 4,000 records"),
    "Censys": (
        {"result": {"hits": [_hit(0)] * censys.PER_PAGE, "links": {"next": "more"}, "total": 5_000}},
        "300 of 5,000 records",
    ),
    "VulnCheck KEV": (
        {
            "_meta": {"total_pages": vulncheck.MAX_PAGES + 1, "total_documents": 10_500},
            "data": [{"cve": ["CVE-2024-0001"]}],
        },
        "10 of 10,500 records",
    ),
    "AbuseIPDB": (
        {"data": [{"ipAddress": "198.51.100.1", "abuseConfidenceScore": 100}] * 10_000},
        "10,000 records, the most",
    ),
    "URLhaus": (
        {"query_status": "ok", "urls": [{"url": "http://evil.test/a"}] * urlhaus.DEFAULT_LIMIT},
        "1,000 records, the most",
    ),
}


@pytest.mark.asyncio
@pytest.mark.parametrize("name", _FULL)
async def test_a_feed_that_came_back_full_says_so(name, httpx_mock: HTTPXMock):
    body, read = _FULL[name]
    httpx_mock.add_response(json=body, is_reusable=True)
    adapter = _fresh(name)

    for _ in range(2):  # and again from the cache
        [note] = (await adapter.fetch()).partial_failure
        assert name.split()[0] in note and read in note
