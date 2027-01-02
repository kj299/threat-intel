"""Tests for the ANY.RUN TAXII/STIX adapter."""

from __future__ import annotations

import httpx
import pytest
from pytest_httpx import HTTPXMock

from threat_intel_mcp.adapters.anyrun import (
    AnyRunAdapter,
    FEED_TYPES,
    MAX_PAGES,
    _normalize_stix_object,
)

_KEY = "API-Key test-anyrun"
_IP_COLL = FEED_TYPES["ip"]
_BASE = "https://api.any.run/v1/feeds/taxii2/api1/collections"


class FakeCredentials:
    def get(self, adapter_name: str, key: str) -> str:
        return _KEY


@pytest.fixture()
def adapter():
    return AnyRunAdapter(FakeCredentials())


def _ip_url() -> str:
    return f"{_BASE}/{_IP_COLL}/objects/"


_STIX_ENVELOPE = {
    "objects": [
        {
            "type": "indicator",
            "pattern": "[ipv4-addr:value = '203.0.113.9']",
            "confidence": 90,
            "name": "RedLine Stealer",
            "labels": ["malicious-activity"],
            "modified": "2026-06-30T12:00:00Z",
        },
        {"type": "indicator", "pattern": "[file:hashes.MD5 = 'abc']"},  # non-network
        {"type": "identity", "name": "ANY.RUN"},  # non-indicator
    ]
}


class TestNormalize:
    def test_ipv4_indicator(self):
        out = _normalize_stix_object(_STIX_ENVELOPE["objects"][0])
        assert len(out) == 1
        assert out[0]["type"] == "IPv4"
        assert out[0]["value"] == "203.0.113.9"
        assert out[0]["confidence"] == "High"
        assert out[0]["action"] == "block"
        assert out[0]["associated_threat"] == "RedLine Stealer"
        assert out[0]["last_seen"] == "2026-06-30T12:00:00+00:00"

    def test_non_network_pattern_skipped(self):
        assert _normalize_stix_object(_STIX_ENVELOPE["objects"][1]) == []

    def test_non_indicator_skipped(self):
        assert _normalize_stix_object(_STIX_ENVELOPE["objects"][2]) == []


class TestFetch:
    @pytest.mark.asyncio
    async def test_fetch_ip_collection(self, adapter, httpx_mock: HTTPXMock):
        httpx_mock.add_response(json=_STIX_ENVELOPE)
        result = await adapter.fetch(feed_types=["ip"])
        assert result.source == "ANY.RUN"
        assert result.tier == 9
        assert result.record_count == 1
        assert result.iocs[0]["value"] == "203.0.113.9"

    @pytest.mark.asyncio
    async def test_authorization_header_passthrough(self, adapter, httpx_mock: HTTPXMock):
        httpx_mock.add_response(json={"objects": []})
        await adapter.fetch(feed_types=["ip"])
        assert httpx_mock.get_requests()[0].headers["Authorization"] == _KEY

    @pytest.mark.asyncio
    async def test_unknown_feed_type_raises(self, adapter):
        with pytest.raises(ValueError, match="Unknown feed_type"):
            await adapter.fetch(feed_types=["bogus"])

    @pytest.mark.asyncio
    async def test_total_failure_raises(self, adapter, httpx_mock: HTTPXMock):
        httpx_mock.add_response(status_code=503)
        with pytest.raises(httpx.HTTPStatusError):
            await adapter.fetch(feed_types=["ip"])

    @pytest.mark.asyncio
    async def test_missing_credential_no_request(self, httpx_mock: HTTPXMock):
        class NoCreds:
            def get(self, a, k):
                raise KeyError("ANYRUN_API_KEY")

        with pytest.raises(KeyError):
            await AnyRunAdapter(NoCreds()).fetch(feed_types=["ip"])
        assert httpx_mock.get_requests() == []

    @pytest.mark.asyncio
    async def test_cache(self, adapter, httpx_mock: HTTPXMock):
        httpx_mock.add_response(json=_STIX_ENVELOPE)
        await adapter.fetch(feed_types=["ip"])
        result = await adapter.fetch(feed_types=["ip"])
        assert result.record_count == 1


def _page(n: int, **more) -> dict:
    return {"objects": [{"type": "indicator", "pattern": f"[ipv4-addr:value = '203.0.113.{n}']"}], **more}


class TestPaging:
    """The vendor's SDK sends an answer's ``next`` back until an answer has none.
    The adapter read the first answer and ignored it: whatever followed was
    missing and the source was reported as consulted. Written from the SDK's
    source; the service itself was not called."""

    @pytest.mark.asyncio
    async def test_next_is_followed_to_the_last_page(self, adapter, httpx_mock: HTTPXMock):
        def answer(request: httpx.Request) -> httpx.Response:
            at = request.url.params.get("next")
            more = {None: {"more": True, "next": "p/2=="}, "p/2==": {"next": "p3"}, "p3": {"more": False}}
            return httpx.Response(200, json=_page(len(httpx_mock.get_requests()), **more[at]))

        httpx_mock.add_callback(answer, is_reusable=True)
        for _ in range(2):  # the second from the cache
            result = await adapter.fetch(feed_types=["ip"])
            assert result.record_count == 3 and result.partial_failure == []

        sent = [dict(r.url.params) for r in httpx_mock.get_requests()]
        asked = {"match[type]": "indicator", "match[spec_version]": "2.1"}
        assert sent == [asked, {**asked, "next": "p/2=="}, {**asked, "next": "p3"}]

    @pytest.mark.asyncio
    async def test_a_walk_with_no_last_page_stops_and_says_so(self, adapter, httpx_mock: HTTPXMock):
        httpx_mock.add_response(json=_page(1, more=True, next="again"), is_reusable=True)

        for _ in range(2):  # and again from the cache
            [note] = (await adapter.fetch(feed_types=["ip"])).partial_failure
            assert "ANY.RUN ip" in note and f"limit of {MAX_PAGES} pages" in note
        assert len(httpx_mock.get_requests()) == MAX_PAGES

    @pytest.mark.asyncio
    async def test_a_later_page_that_fails_keeps_the_pages_before_it(self, adapter, httpx_mock: HTTPXMock):
        httpx_mock.add_response(json=_page(1, more=True, next="p2"))
        httpx_mock.add_response(status_code=503)

        result = await adapter.fetch(feed_types=["ip"])

        assert [i["value"] for i in result.iocs] == ["203.0.113.1"]
        assert result.feed_types_fetched == ["ip"]
        [note] = result.partial_failure
        assert "stopped at page 2 (HTTPStatusError: HTTP 503)" in note and "1 records" in note
        assert adapter._cache == {}, "a second call may well read them all"
