"""Censys malware-infrastructure adapter.

Fetches hosts Censys labels as malware/C2 infrastructure via the documented
Search v2 hosts endpoint (https://search.censys.io/api/v2/hosts/search) and
normalises them to ioc_network objects compatible with output.schema.json.

Authentication: HTTP Basic — username = API ID, password = API secret (Censys's
documented scheme). Sourced from the injected CredentialProvider as
``credentials.get("censys", "api_id")`` and ``("censys", "api_secret")`` → env
vars ``CENSYS_API_ID`` / ``CENSYS_API_SECRET``.

Censys is replacing this API. Its Python SDK's page says Search v1 and v2 "will
be deprecated soon", and its transition guide names the successor: the Platform
API at ``https://api.platform.censys.io/v3/``, with an access token in place of
the ID and secret, another query language, and the C2 data in a paid module.
Neither gives an end date (pypi.org/project/censys 2.3.0 and docs.censys.com,
read 2027-01-02). Read that guide before buying access for this adapter; moving
it needs a credential to test with, and there is none here.

API characteristics (verified against the official censys-python SDK, 2026):
  - Endpoint: ``GET /api/v2/hosts/search?q=<query>&per_page=100&cursor=<c>``
  - Response: ``{"result": {"hits": [ {"ip": ..., "labels": [...],
    "last_updated_at": "..."} ], "links": {"next": "<cursor>"}}}``
  - ``labels`` include ``malware`` / ``c2`` for flagged infrastructure.
  - Cursor pagination via ``result.links.next``.

Censys is an attack-surface search engine, not a curated blocklist: a
``labels:malware`` hit is *observed* malware/C2 infrastructure, so IOCs are
emitted with ``action: alert`` (investigate, don't auto-block) and Medium
confidence — the same honest treatment as the Shodan adapter.
"""

from __future__ import annotations

import ipaddress
import logging
import time
from datetime import datetime, timezone
from typing import Any

import httpx

from ..audit import log_tool_call
from ..netpolicy import egress_event_hooks
from ..vault.base import CredentialProvider
from .base import CappedAsyncClient, FetchResult, capped_note, guard_parsed, read_json

logger = logging.getLogger(__name__)

_API_BASE = "https://search.censys.io/api/v2"
_HOSTS_SEARCH_URL = f"{_API_BASE}/hosts/search"

# Feed types mapped to Censys Search queries over the `labels` field.
FEED_TYPES: dict[str, str] = {
    "malware_hosts": "labels: malware or labels: c2",
}

DEFAULT_FEED_TYPES = list(FEED_TYPES.keys())

CACHE_TTL_SECONDS = 3600
PER_PAGE = 100
MAX_PAGES = 3


def _rfc3339(raw: Any) -> str | None:
    if not isinstance(raw, str) or not raw:
        return None
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.isoformat()


def _normalize_hit(hit: dict[str, Any], feed_type: str) -> dict[str, Any] | None:
    """Map one Censys host-search hit to an ioc_network dict, or None to skip."""
    ip = hit.get("ip")
    if not ip:
        return None
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None

    labels = [str(x) for x in (hit.get("labels") or []) if x]
    ioc: dict[str, Any] = {
        "type": "IPv4" if addr.version == 4 else "IPv6",
        "value": ip,
        "confidence": "Medium",
        "source": "Censys",
        "action": "alert",
        "tlp": "WHITE",
        "tags": ["censys", feed_type, *labels],
    }
    last_seen = _rfc3339(hit.get("last_updated_at"))
    if last_seen:
        ioc["last_seen"] = last_seen
    return ioc


class CensysAdapter:
    """Adapter for Censys (censys.io) Search v2 malware-infrastructure hosts."""

    name = "Censys"
    tier = 3

    def __init__(self, credentials: CredentialProvider) -> None:
        self._credentials = credentials
        self._cache: dict[str, tuple[list[dict[str, Any]], list[str], float]] = {}

    def _make_client(self, api_id: str, api_secret: str) -> httpx.AsyncClient:
        return CappedAsyncClient(
            auth=(api_id, api_secret),  # HTTP Basic: API ID + secret
            headers={
                "Accept": "application/json",
                "User-Agent": "threat-intel-mcp (kj299/threat-intel)",
            },
            timeout=httpx.Timeout(connect=10.0, read=60.0, write=10.0, pool=5.0),
            event_hooks=egress_event_hooks("search.censys.io"),
        )

    async def fetch(
        self,
        *,
        time_range: str = "7d",
        feed_types: list[str] | None = None,
    ) -> FetchResult:
        """Fetch Censys malware/C2-labelled hosts across the requested feeds."""
        requested = feed_types or DEFAULT_FEED_TYPES
        unknown = [t for t in requested if t not in FEED_TYPES]
        if unknown:
            raise ValueError(
                f"Unknown feed_type(s): {unknown}. Valid: {list(FEED_TYPES.keys())}"
            )

        api_id = self._credentials.get("censys", "api_id")
        api_secret = self._credentials.get("censys", "api_secret")  # fail fast

        t_start = time.monotonic()
        all_iocs: list[dict[str, Any]] = []
        failed: list[str] = []
        notes: list[str] = []
        last_exc: Exception | None = None

        async with self._make_client(api_id, api_secret) as client:
            for feed_type in requested:
                try:
                    iocs, capped = await self._fetch_feed(client, feed_type)
                    all_iocs.extend(iocs)
                    notes.extend(capped)
                except Exception as exc:
                    logger.warning(
                        "Censys feed_type=%s fetch failed: %s",
                        feed_type,
                        type(exc).__name__,
                    )
                    failed.append(feed_type)
                    last_exc = exc

        if last_exc is not None and len(failed) == len(requested):
            log_tool_call(
                "censys_fetch_iocs",
                {"time_range": time_range, "feed_types": requested},
                record_count=0,
                latency_ms=(time.monotonic() - t_start) * 1000,
                status="error",
                error=type(last_exc).__name__,
            )
            raise last_exc

        latency_ms = (time.monotonic() - t_start) * 1000
        fetched = [t for t in requested if t not in failed]

        log_tool_call(
            "censys_fetch_iocs",
            {"time_range": time_range, "feed_types": requested},
            record_count=len(all_iocs),
            latency_ms=latency_ms,
            status="partial" if failed or notes else "ok",
            error="; ".join([f"failed feed_types: {failed}"] * bool(failed) + notes) or None,
        )

        return FetchResult(
            iocs=all_iocs,
            source="Censys",
            tier=self.tier,
            retrieved_at=datetime.now(timezone.utc).isoformat(),
            record_count=len(all_iocs),
            latency_ms=round(latency_ms, 1),
            feed_types_fetched=fetched,
            partial_failure=failed + notes,
        )

    async def _fetch_feed(
        self, client: httpx.AsyncClient, feed_type: str
    ) -> tuple[list[dict[str, Any]], list[str]]:
        """Fetch up to MAX_PAGES of one Censys query, using the in-process cache."""
        now = time.monotonic()
        cached = self._cache.get(feed_type)
        if cached is not None:
            cached_iocs, cached_notes, expiry = cached
            if now < expiry:
                logger.debug(
                    "Cache hit: feed_type=%s records=%d", feed_type, len(cached_iocs)
                )
                return cached_iocs, cached_notes

        query = FEED_TYPES[feed_type]
        iocs: list[dict[str, Any]] = []
        capped: list[str] = []
        cursor: str | None = None
        # Totals across the whole paginated fetch; an empty final page is
        # normal termination, not a format break.
        envelope_found = False
        seen = 0
        understood = 0

        for _page in range(MAX_PAGES):
            params: dict[str, Any] = {"q": query, "per_page": PER_PAGE}
            if cursor:
                params["cursor"] = cursor
            logger.info("Censys request: endpoint=/hosts/search q=%r", query)
            resp = await client.get(_HOSTS_SEARCH_URL, params=params)
            resp.raise_for_status()
            body = read_json(resp, "Censys")
            result = body.get("result") or {}
            envelope_found = envelope_found or (
                "result" in body and "hits" in result
            )

            hits = result.get("hits") or []
            # A hit carrying an ip is a row we read, parseable or not.
            understood += sum(
                1 for h in hits if isinstance(h, dict) and h.get("ip")
            )
            seen += len(hits)
            iocs.extend(
                n for hit in hits if (n := _normalize_hit(hit, feed_type)) is not None
            )

            cursor = (result.get("links") or {}).get("next")
            if not cursor or len(hits) < PER_PAGE:
                break
        else:
            capped.append(capped_note("Censys", seen, MAX_PAGES, result.get("total")))

        guard_parsed(
            "Censys",
            envelope_found=envelope_found,
            envelope_desc="a 'result.hits' field",
            items_seen=seen,
            items_understood=understood,
        )

        self._cache[feed_type] = (iocs, capped, now + CACHE_TTL_SECONDS)
        logger.info("Censys cached: feed_type=%s records=%d", feed_type, len(iocs))
        return iocs, capped
