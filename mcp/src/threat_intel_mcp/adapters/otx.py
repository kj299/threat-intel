"""AlienVault OTX feed adapter.

Fetches threat indicators from subscribed OTX pulses via the OTX REST API
(https://otx.alienvault.com/api/v1) and normalises them to ioc_network objects
compatible with output.schema.json from kj299/threat-intel.

Authentication: HTTP header X-OTX-API-KEY.
Credentials are sourced exclusively from the injected CredentialProvider.
  credentials.get("otx", "api_key") -> env var OTX_API_KEY

API characteristics (as of 2026):
  - Endpoint: GET /pulses/subscribed?limit=20&page=1&modified_since=<ISO8601>
  - Response: JSON {"results": [...pulses...], "next": "url or null"}
  - Each pulse has an "indicators" list
  - Update frequency: hourly -> cache TTL 3600 seconds
  - Max pages per fetch: 10 (to bound latency)
"""

from __future__ import annotations

import logging
import re
import time
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx

from ..audit import log_tool_call, redact_url
from ..netpolicy import egress_event_hooks
from ..vault.base import CredentialProvider, header_credential
from .base import (
    CappedAsyncClient,
    FetchResult,
    capped_note,
    guard_parsed,
    parse_time_range,
    read_json,
    remember,
)

logger = logging.getLogger(__name__)

_API_BASE = "https://otx.alienvault.com/api/v1"

# OTX updates hourly; cache for one hour.
CACHE_TTL_SECONDS = 3600

# Hard limit on pagination to bound latency and memory.
MAX_PAGES = 10

# Default page size for subscribed pulses endpoint.
PAGE_SIZE = 20

# OTX indicator type -> ioc_network type mapping.
# Types not present here are skipped (e.g. file hashes are not in ioc_network schema).
_TYPE_MAP: dict[str, str] = {
    "IPv4": "IPv4",
    "IPv6": "IPv6",
    "domain": "Domain",
    "hostname": "Domain",
    "URL": "URL",
}

_SLUG_RE = re.compile(r"[^a-z0-9]+")


def _pulse_name_slug(name: str) -> str:
    """Convert a pulse name to a lowercase hyphen-separated slug for use in tags."""
    return _SLUG_RE.sub("-", name.lower()).strip("-")


def _to_rfc3339(raw: Any) -> str | None:
    """Coerce an OTX timestamp to RFC 3339, or None if unreadable.

    OTX sends naive timestamps -- ``2026-08-07T07:15:32``, no offset. The
    ``ioc_network`` schema validates ``first_seen`` as ``date-time`` and
    ``finalize_iocs`` enforces it at runtime, so passing one through verbatim
    dropped **the whole record**, not just the field. That is how this adapter
    fetched 960 live indicators and contributed none of them while still being
    counted ``consulted`` in the Coverage Ledger (#202) -- coverage inflation of
    exactly the kind R4 exists to prevent.

    A naive value is anchored to UTC. That is a real assumption, not a
    formatting tweak: OTX documents its timestamps as UTC, and the alternative
    -- dropping the field -- would discard the only first-seen evidence the
    feed provides. An unreadable value yields None and the field is omitted,
    which costs one field rather than the record.

    Most adapters carry their own copy of this three-line idea (``cisa_kev``,
    ``vulncheck``, ``feodo``, ``pulsedive``, ``urlhaus``, ...), which is cheaper
    than a shared helper that has to know each feed's quirks.
    """
    if not isinstance(raw, str) or not raw.strip():
        return None
    text = raw.strip()
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        try:
            dt = datetime.strptime(text, "%Y-%m-%d")
        except ValueError:
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.isoformat()


def _normalize_indicator(ind: dict[str, Any], *, pulse_name: str = "") -> dict[str, Any] | None:
    """Map a single OTX indicator dict to an ioc_network dict, or None if unsupported.

    Args:
        ind: A single indicator object from the OTX pulse indicators list.
        pulse_name: The name of the enclosing pulse, used to generate tags.

    Returns:
        An ioc_network-shaped dict, or None for unsupported indicator types.
    """
    otx_type = ind.get("type", "")
    ioc_type = _TYPE_MAP.get(otx_type)
    if ioc_type is None:
        logger.debug("Skipping unsupported OTX indicator type: %r", otx_type)
        return None

    value = ind.get("indicator", "")
    if not value:
        logger.debug("Skipping OTX indicator with empty value: %r", ind)
        return None

    tags = ["otx"]
    if pulse_name:
        slug = _pulse_name_slug(pulse_name)
        if slug:
            tags.append(slug)

    result: dict[str, Any] = {
        "type": ioc_type,
        "value": value,
        "confidence": "High",
        "source": "AlienVault OTX",
        "action": "alert",
        "tlp": "WHITE",
        "tags": tags,
    }

    # Include first_seen from "created", normalised. Emitting OTX's naive
    # timestamp verbatim fails schema validation and drops the entire record.
    created = _to_rfc3339(ind.get("created"))
    if created:
        result["first_seen"] = created

    return result


class OTXAdapter:
    """Adapter for AlienVault OTX subscribed-pulse feed."""

    name = "AlienVault OTX"
    tier = 3

    def __init__(self, credentials: CredentialProvider) -> None:
        self._credentials = credentials
        # In-process cache keyed by the window's length: `modified_since` bounds
        # what OTX returns, so one window's pulses do not answer for another's.
        self._cache: dict[timedelta, tuple[list[dict[str, Any]], list[str], float]] = {}

    def _make_client(self) -> httpx.AsyncClient:
        api_key = header_credential(self._credentials.get("otx", "api_key"), "otx", "api_key")
        return CappedAsyncClient(
            headers={
                "X-OTX-API-KEY": api_key,
                "User-Agent": "threat-intel-mcp (kj299/threat-intel)",
            },
            timeout=httpx.Timeout(connect=10.0, read=60.0, write=10.0, pool=5.0),
            event_hooks=egress_event_hooks("otx.alienvault.com"),
        )

    async def fetch(
        self,
        *,
        time_range: str = "7d",
        feed_types: list[str] | None = None,
    ) -> FetchResult:
        """Fetch indicators from OTX subscribed pulses modified within time_range.

        Args:
            time_range: Lookback window, e.g. "24h", "7d", "3w" or "6mo".
            feed_types: Accepted for interface compatibility; OTX does not use this.

        Returns:
            FetchResult with normalised ioc_network objects.
        """
        t_start = time.monotonic()

        window = parse_time_range(time_range)
        since_iso = (datetime.now(timezone.utc) - window).strftime("%Y-%m-%dT%H:%M:%S")

        # OTX has a single feed, so any upstream failure is a total failure.
        # Propagate it: the caller's retry/circuit-breaker layer owns failure
        # policy, and swallowing here would blind it (issue #56).
        try:
            async with self._make_client() as client:
                iocs, notes = await self._fetch_subscribed(client, since_iso, window)
        except Exception as exc:
            log_tool_call(
                "otx_fetch_iocs",
                {"time_range": time_range, "modified_since": since_iso},
                record_count=0,
                latency_ms=(time.monotonic() - t_start) * 1000,
                status="error",
                error=type(exc).__name__,
            )
            raise

        latency_ms = (time.monotonic() - t_start) * 1000

        log_tool_call(
            "otx_fetch_iocs",
            {"time_range": time_range, "modified_since": since_iso},
            record_count=len(iocs),
            latency_ms=latency_ms,
            status="partial" if notes else "ok",
            error="; ".join(notes) or None,
        )

        return FetchResult(
            iocs=iocs,
            source="AlienVault OTX",
            tier=self.tier,
            retrieved_at=datetime.now(timezone.utc).isoformat(),
            record_count=len(iocs),
            latency_ms=round(latency_ms, 1),
            feed_types_fetched=["subscribed"],
            partial_failure=notes,
        )

    async def _fetch_subscribed(
        self, client: httpx.AsyncClient, since_iso: str, window: timedelta
    ) -> tuple[list[dict[str, Any]], list[str]]:
        """Fetch all pages of subscribed pulses, using the in-process cache.

        Args:
            client: Authenticated httpx.AsyncClient.
            since_iso: ISO 8601 datetime string for modified_since filter.
            window: The window's length, which keys the cache. The start time
                itself moves with the clock and would never match twice.

        Returns:
            The normalised ioc_network dicts, and why they are not all of them.
        """
        now = time.monotonic()

        if window in self._cache:
            cached_iocs, cached_notes, expiry = self._cache[window]
            if now < expiry:
                logger.debug(
                    "OTX cache hit: records=%d", len(cached_iocs)
                )
                return cached_iocs, cached_notes

        iocs: list[dict[str, Any]] = []
        base_url = f"{_API_BASE}/pulses/subscribed"
        first_params = {"limit": PAGE_SIZE, "page": 1, "modified_since": since_iso}
        # next_url is None on the first iteration; we use first_params then.
        next_url: str | None = None
        pages_fetched = 0
        # Totals across the whole paginated fetch; an empty final page is
        # normal termination, not a format break.
        envelope_found = False
        seen = 0
        understood = 0

        while pages_fetched < MAX_PAGES:
            if next_url is not None:
                # The address of the next page is the feed's own text, and may
                # name any host (the egress guard refuses one that is not
                # OTX's). So this line says which page, and the address goes to
                # DEBUG, as a repr cut to a length.
                logger.info("OTX request: next page, number %d", pages_fetched + 1)
                logger.debug("OTX next page: url=%r", redact_url(next_url)[:512])
                resp = await client.get(next_url)
            else:
                logger.info("OTX request: url=%s", redact_url(base_url))
                resp = await client.get(base_url, params=first_params)
            resp.raise_for_status()
            pages_fetched += 1

            data = read_json(resp, "AlienVault OTX")
            envelope_found = envelope_found or "results" in data
            pulses = data.get("results", [])
            # A pulse carrying an 'indicators' list is one we read. Pulses whose
            # indicators are all file hashes are understood and yield no
            # network IOCs, which is correct.
            understood += sum(
                1 for p in pulses if isinstance(p, dict) and "indicators" in p
            )
            seen += len(pulses)

            for pulse in pulses:
                pulse_name = pulse.get("name", "")
                for ind in pulse.get("indicators", []):
                    normalised = _normalize_indicator(ind, pulse_name=pulse_name)
                    if normalised is not None:
                        iocs.append(normalised)

            next_url = data.get("next") or None
            if next_url is None:
                break

        notes: list[str] = []
        if pages_fetched >= MAX_PAGES and next_url:
            notes.append(
                capped_note("OTX pulses", seen, MAX_PAGES, data.get("count"))
            )
            logger.warning(
                "OTX pagination limit reached (%d pages); some pulses may be omitted.",
                MAX_PAGES,
            )

        guard_parsed(
            "AlienVault OTX",
            envelope_found=envelope_found,
            envelope_desc="a 'results' field",
            items_seen=seen,
            items_understood=understood,
        )

        remember(self._cache, window, (iocs, notes, now + CACHE_TTL_SECONDS))
        logger.info("OTX cached: records=%d pages=%d", len(iocs), pages_fetched)
        return iocs, notes
