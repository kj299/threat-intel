"""GreyNoise malicious-scanner adapter.

Fetches IPs GreyNoise has classified as **malicious** internet scanners/attackers
via the documented GNQL search endpoint (https://api.greynoise.io/v3/gnql) and
normalises them to ioc_network objects compatible with output.schema.json from
kj299/threat-intel.

Authentication: HTTP header ``key: <api_key>`` (GreyNoise's documented scheme).
Credential sourced from the injected CredentialProvider as
``credentials.get("greynoise", "api_key")`` → env var ``GREYNOISE_API_KEY``.

API characteristics (the response is the one recorded in
tests/cassettes/greynoise.yaml; docs.greynoise.io reads the same fields):
  - Endpoint: ``GET /v3/gnql?query=<GNQL>&quick=false&size=<n>&scroll=<token>``
  - Response: ``{"data": [ {record}, ... ], "request_metadata": {"count": N,
    "scroll": "...", "complete": bool, ...}}``. The paging fields stand inside
    ``request_metadata`` and not beside ``data``. They were read beside it until
    2027-01-02, where they never are: every fetch ended after one page of 100
    and was reported as complete.
  - A record carries ``ip`` (top level) and a ``classification`` — the current
    schema nests it under ``internet_scanner_intelligence.classification`` while
    older records expose it at the top level; both forms are read.
  - GNQL ``classification:malicious`` returns confirmed-malicious scanners.
  - ``last_seen`` is a bare date (``YYYY-MM-DD``) — promoted to an RFC 3339
    datetime so the runtime date-time validation passes.
  - Crawl classifications change slowly — cache TTL 3600 s.

GreyNoise "malicious" is its own high-confidence verdict on observed attack /
scan behaviour, so IOCs are emitted with ``confidence: High`` and
``action: block``.
"""

from __future__ import annotations

import ipaddress
import logging
import math
import time
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx

from ..audit import log_tool_call, safe_reason
from ..netpolicy import egress_event_hooks
from ..vault.base import CredentialProvider, header_credential
from .base import (
    CappedAsyncClient,
    FetchResult,
    broken_off_note,
    capped_note,
    guard_parsed,
    parse_time_range,
    read_json,
    remember,
)

logger = logging.getLogger(__name__)

_API_BASE = "https://api.greynoise.io"
_GNQL_URL = f"{_API_BASE}/v3/gnql"

# Feed types mapped to GNQL queries. Only confirmed-malicious scanners are
# emitted as IOCs; benign/unknown classifications are intentionally excluded.
FEED_TYPES: dict[str, str] = {
    "malicious_scanners": "classification:malicious",
}

DEFAULT_FEED_TYPES = list(FEED_TYPES.keys())

CACHE_TTL_SECONDS = 3600

# GreyNoise returns up to `size` results per page; each page costs API credits.
# The recorded query matched 212,702 hosts, so three pages are a sample of 300,
# and ``partial_failure`` says so.
PAGE_SIZE = 100
MAX_PAGES = 3

# The shortest hour window GNQL takes on a standard plan: `last_seen:23h` is
# refused with HTTP 400 (UNSUPPORTED_DATE_RESOLUTION).
MIN_HOURS = 24


def _time_range_to_gnql(time_range: str) -> str:
    """Convert a time_range into a GNQL ``last_seen`` filter.

    A range in hours or minutes is sent in hours, which GreyNoise counts back
    from the request; one in days, weeks or months is sent in days, which are
    whole UTC days. Fewer hours than ``MIN_HOURS`` are widened to it, so the
    feed answers with every host asked for and some older ones, not an error.
    """
    window = parse_time_range(time_range)
    if time_range.strip().lower().endswith(("h", "m")):
        return f"last_seen:{max(MIN_HOURS, math.ceil(window / timedelta(hours=1)))}h"
    return f"last_seen:{window.days}d"


def _classification(record: dict[str, Any]) -> str | None:
    """Read the classification from either the nested or the flat record form."""
    isi = record.get("internet_scanner_intelligence")
    if isinstance(isi, dict) and isi.get("classification"):
        return isi["classification"]
    return record.get("classification")


def _last_seen(record: dict[str, Any]) -> str | None:
    """Return last_seen from either record form."""
    isi = record.get("internet_scanner_intelligence")
    if isinstance(isi, dict) and isi.get("last_seen"):
        return isi["last_seen"]
    return record.get("last_seen")


def _actor(record: dict[str, Any]) -> str | None:
    isi = record.get("internet_scanner_intelligence")
    if isinstance(isi, dict) and isi.get("actor"):
        return isi["actor"]
    return record.get("actor")


def _paging(body: dict[str, Any]) -> dict[str, Any]:
    """The part of an answer that says how many hosts match and where to go on."""
    meta = body.get("request_metadata")
    return meta if isinstance(meta, dict) else {}


def _to_rfc3339(raw: str | None) -> str | None:
    """Promote a GreyNoise date/datetime to an RFC 3339 string, or None."""
    if not raw:
        return None
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError:
        try:
            dt = datetime.strptime(raw, "%Y-%m-%d")
        except ValueError:
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.isoformat()


def _normalize_record(record: dict[str, Any], feed_type: str) -> dict[str, Any] | None:
    """Map one GNQL data record to an ioc_network dict, or None to skip.

    Only records GreyNoise classifies as ``malicious`` are emitted.
    """
    ip = record.get("ip")
    if not ip:
        return None
    if _classification(record) != "malicious":
        return None
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        logger.debug("GreyNoise record has unparseable ip, skipping: %r", ip)
        return None

    ioc: dict[str, Any] = {
        "type": "IPv4" if addr.version == 4 else "IPv6",
        "value": ip,
        "confidence": "High",
        "source": "GreyNoise",
        "action": "block",
        "tlp": "WHITE",
        "tags": ["greynoise", feed_type, "malicious-scanner"],
    }

    actor = _actor(record)
    if isinstance(actor, str) and actor and actor.lower() != "unknown":
        ioc["associated_threat"] = actor

    last_seen = _to_rfc3339(_last_seen(record))
    if last_seen:
        ioc["last_seen"] = last_seen

    return ioc


class GreyNoiseAdapter:
    """Adapter for GreyNoise (greynoise.io) malicious-scanner intelligence."""

    name = "GreyNoise"
    tier = 3

    def __init__(self, credentials: CredentialProvider) -> None:
        self._credentials = credentials
        self._cache: dict[str, tuple[list[dict[str, Any]], list[str], float]] = {}

    def _make_client(self) -> httpx.AsyncClient:
        api_key = header_credential(self._credentials.get("greynoise", "api_key"), "greynoise", "api_key")
        return CappedAsyncClient(
            headers={
                "key": api_key,
                "Accept": "application/json",
                "User-Agent": "threat-intel-mcp (kj299/threat-intel)",
            },
            timeout=httpx.Timeout(connect=10.0, read=60.0, write=10.0, pool=5.0),
            event_hooks=egress_event_hooks("api.greynoise.io"),
        )

    async def fetch(
        self,
        *,
        time_range: str = "7d",
        feed_types: list[str] | None = None,
    ) -> FetchResult:
        """Fetch GreyNoise malicious-scanner IPs via GNQL.

        The ``time_range`` (e.g. "7d") is folded into the GNQL query as a
        ``last_seen`` filter; fewer than 24 hours are widened to 24, GreyNoise's
        minimum. The page limit keeps this to a sample of the matching hosts,
        which ``partial_failure`` says.
        """
        requested = feed_types or DEFAULT_FEED_TYPES
        unknown = [t for t in requested if t not in FEED_TYPES]
        if unknown:
            raise ValueError(
                f"Unknown feed_type(s): {unknown}. Valid: {list(FEED_TYPES.keys())}"
            )

        last_seen = _time_range_to_gnql(time_range)  # a caller error, before any request

        api_key = header_credential(self._credentials.get("greynoise", "api_key"), "greynoise", "api_key")  # fail fast

        t_start = time.monotonic()
        all_iocs: list[dict[str, Any]] = []
        failed: list[str] = []
        notes: list[str] = []
        last_exc: Exception | None = None

        async with self._make_client() as client:
            for feed_type in requested:
                try:
                    iocs, capped = await self._fetch_feed(
                        client, api_key, f"{FEED_TYPES[feed_type]} {last_seen}", feed_type
                    )
                    all_iocs.extend(iocs)
                    notes.extend(capped)
                except Exception as exc:
                    logger.warning(
                        "GreyNoise feed_type=%s fetch failed: %s",
                        feed_type,
                        type(exc).__name__,
                    )
                    failed.append(feed_type)
                    last_exc = exc

        if last_exc is not None and len(failed) == len(requested):
            log_tool_call(
                "greynoise_fetch_iocs",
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
            "greynoise_fetch_iocs",
            {"time_range": time_range, "feed_types": requested},
            record_count=len(all_iocs),
            latency_ms=latency_ms,
            status="partial" if failed or notes else "ok",
            error="; ".join([f"failed feed_types: {failed}"] * bool(failed) + notes) or None,
        )

        return FetchResult(
            iocs=all_iocs,
            source="GreyNoise",
            tier=self.tier,
            retrieved_at=datetime.now(timezone.utc).isoformat(),
            record_count=len(all_iocs),
            latency_ms=round(latency_ms, 1),
            feed_types_fetched=fetched,
            partial_failure=failed + notes,
        )

    async def _fetch_feed(
        self,
        client: httpx.AsyncClient,
        api_key: str,
        query: str,
        feed_type: str,
    ) -> tuple[list[dict[str, Any]], list[str]]:
        """Fetch up to MAX_PAGES of one GNQL feed, using the in-process cache.

        A page after the first that fails ends the walk instead of raising: the
        hosts already read were really read, and the note says what is missing.
        Such a walk is not cached, so the next call tries again. The first page
        still raises, because nothing was read.
        """
        # Keyed by the whole query, which carries the window: one window's hosts do
        # not answer for another's.
        now = time.monotonic()
        cached = self._cache.get(query)
        if cached is not None:
            cached_iocs, cached_notes, expiry = cached
            if now < expiry:
                logger.debug(
                    "Cache hit: feed_type=%s records=%d", feed_type, len(cached_iocs)
                )
                return cached_iocs, cached_notes

        iocs: list[dict[str, Any]] = []
        scroll: str | None = None
        # Totals across the whole paginated fetch; an empty final page is
        # normal termination, not a format break.
        envelope_found = False
        seen = 0
        understood = 0

        notes: list[str] = []
        whole_walk = True
        for page in range(1, MAX_PAGES + 1):
            params: dict[str, Any] = {
                "query": query,
                "quick": "false",
                "size": PAGE_SIZE,
            }
            if scroll:
                params["scroll"] = scroll
            logger.info(
                "GreyNoise request: endpoint=/v3/gnql query=%r size=%d",
                query,
                PAGE_SIZE,
            )
            try:
                resp = await client.get(_GNQL_URL, params=params)
                resp.raise_for_status()
                body = read_json(resp, "GreyNoise")
            except Exception as exc:
                if page == 1:
                    raise
                notes.append(broken_off_note("GreyNoise", page, safe_reason(exc), seen))
                logger.warning("GreyNoise cut short: %s", notes[-1])
                whole_walk = False
                break

            envelope_found = envelope_found or "data" in body
            data = body.get("data") or []
            # A record carrying an ip is one we read. Records GreyNoise does not
            # classify as malicious are understood and correctly filtered out.
            understood += sum(
                1 for r in data if isinstance(r, dict) and r.get("ip")
            )
            seen += len(data)
            iocs.extend(
                normalized
                for record in data
                if (normalized := _normalize_record(record, feed_type)) is not None
            )

            paging = _paging(body)
            scroll = paging.get("scroll")
            # A short page is the last one only when GreyNoise says so.
            if not scroll or paging.get("complete") is True:
                break
        else:
            notes.append(capped_note("GreyNoise", seen, MAX_PAGES, paging.get("count")))

        guard_parsed(
            "GreyNoise",
            envelope_found=envelope_found,
            envelope_desc="a 'data' field",
            items_seen=seen,
            items_understood=understood,
        )

        if whole_walk:
            remember(self._cache, query, (iocs, notes, now + CACHE_TTL_SECONDS))
            logger.info("GreyNoise cached: feed_type=%s records=%d", feed_type, len(iocs))
        return iocs, notes
