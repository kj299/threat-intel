"""ANY.RUN Threat Intelligence TAXII/STIX feed adapter.

Fetches malicious network indicators from ANY.RUN's TAXII 2.1 STIX feed
(https://api.any.run/v1/feeds/taxii2/api1) and normalises them to ioc_network
objects compatible with output.schema.json from kj299/threat-intel.

Authentication: HTTP header ``Authorization: <api_key>`` — the credential is
passed through verbatim, so ``ANYRUN_API_KEY`` must be the full Authorization
value ANY.RUN issues (e.g. ``API-Key <token>``). Sourced from the injected
CredentialProvider as ``credentials.get("anyrun", "api_key")``.

API characteristics (read from the official anyrun-sdk, 2026; no answer of the
service has been seen, because there is no credential here and no recording):
  - Endpoint: ``GET /v1/feeds/taxii2/api1/collections/{collection_id}/objects/``
    ``?match[type]=indicator&match[spec_version]=2.1``
  - Typed collections (static IDs from the SDK config): ip, domain, url
  - Response: a STIX bundle/envelope ``{"objects": [ {stix indicator}, ... ]}``,
    with a ``next`` when there is another page. The SDK sends it back as the
    query parameter ``next`` until an answer has none (commit 0f49c99,
    ``iterators/threat_intelligence/feeds/taxii_stix_iterator.py``), and so
    does this adapter. ``limit`` is not sent: by the SDK's description every
    indicator is then included, and if so the first page is the only one.
  - Each indicator carries a STIX 2.1 ``pattern`` (e.g. ``[ipv4-addr:value =
    '1.2.3.4']``) which is parsed for the network IOC value.
  - Feed changes slowly relative to a report — cache TTL 3600 s.

These are ANY.RUN's sandbox-derived malicious indicators, emitted with
``action: block`` and confidence from the STIX ``confidence`` field.
"""

from __future__ import annotations

import ipaddress
import logging
import time
from datetime import datetime, timezone
from typing import Any

import httpx

from ..audit import log_tool_call, safe_reason
from ..netpolicy import egress_event_hooks
from ..stix_patterns import extract_network_iocs
from ..vault.base import CredentialProvider, header_credential
from .base import (
    CappedAsyncClient,
    FetchResult,
    broken_off_note,
    capped_note,
    guard_parsed,
    read_json,
)

logger = logging.getLogger(__name__)

_API_BASE = "https://api.any.run/v1"
_TAXII_BASE = f"{_API_BASE}/feeds/taxii2/api1/collections"

# Static TAXII collection IDs (from anyrun-sdk anyrun/utils/config.py).
FEED_TYPES: dict[str, str] = {
    "ip": "55cda200-e261-5908-b910-f0e18909ef3d",
    "domain": "2e0aa90a-5526-5a43-84ad-3db6f4549a09",
    "url": "05bfa343-e79f-57ec-8677-3122ca33d352",
}

DEFAULT_FEED_TYPES = list(FEED_TYPES.keys())

CACHE_TTL_SECONDS = 3600

# The most pages one collection is walked, so that a service that always names a
# next page is not asked forever. Chosen and not measured: how large a page is
# has not been seen. The SDK asks for 10,000 objects a page.
MAX_PAGES = 10


def _confidence(stix_confidence: Any) -> str:
    """Map a STIX 0-100 confidence to High/Medium/Low (default Medium)."""
    try:
        c = int(stix_confidence)
    except (TypeError, ValueError):
        return "Medium"
    if c >= 80:
        return "High"
    if c >= 40:
        return "Medium"
    return "Low"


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


def _normalize_stix_object(obj: dict[str, Any]) -> list[dict[str, Any]]:
    """Map one STIX indicator object to zero or more ioc_network dicts."""
    if obj.get("type") != "indicator":
        return []
    pairs = extract_network_iocs(obj.get("pattern", ""))
    if not pairs:
        return []

    confidence = _confidence(obj.get("confidence"))
    last_seen = _rfc3339(obj.get("modified") or obj.get("valid_from"))
    name = obj.get("name")
    labels = [str(x) for x in (obj.get("labels") or []) if x]

    out: list[dict[str, Any]] = []
    for ioc_type, value in pairs:
        # Validate IP literals; leave domain/url as-is (sanitizer + schema check later).
        if ioc_type in ("IPv4", "IPv6"):
            try:
                ipaddress.ip_address(value)
            except ValueError:
                continue
        ioc: dict[str, Any] = {
            "type": ioc_type,
            "value": value,
            "confidence": confidence,
            "source": "ANY.RUN",
            "action": "block",
            "tlp": "AMBER",
            "tags": ["anyrun", *labels],
        }
        if isinstance(name, str) and name:
            ioc["associated_threat"] = name
        if last_seen:
            ioc["last_seen"] = last_seen
        out.append(ioc)
    return out


class AnyRunAdapter:
    """Adapter for ANY.RUN (any.run) TAXII STIX threat-intelligence feeds."""

    name = "ANY.RUN"
    tier = 9

    def __init__(self, credentials: CredentialProvider) -> None:
        self._credentials = credentials
        self._cache: dict[str, tuple[list[dict[str, Any]], list[str], float]] = {}

    def _make_client(self, api_key: str) -> httpx.AsyncClient:
        return CappedAsyncClient(
            headers={
                "Authorization": api_key,
                "Accept": "application/taxii+json;version=2.1, application/json",
                "User-Agent": "threat-intel-mcp (kj299/threat-intel)",
            },
            timeout=httpx.Timeout(connect=10.0, read=60.0, write=10.0, pool=5.0),
            event_hooks=egress_event_hooks("api.any.run"),
        )

    async def fetch(
        self,
        *,
        time_range: str = "7d",
        feed_types: list[str] | None = None,
    ) -> FetchResult:
        """Fetch ANY.RUN TAXII STIX indicators across the requested collections."""
        requested = feed_types or DEFAULT_FEED_TYPES
        unknown = [t for t in requested if t not in FEED_TYPES]
        if unknown:
            raise ValueError(
                f"Unknown feed_type(s): {unknown}. Valid: {list(FEED_TYPES.keys())}"
            )

        api_key = header_credential(self._credentials.get("anyrun", "api_key"), "anyrun", "api_key")  # fail fast

        t_start = time.monotonic()
        all_iocs: list[dict[str, Any]] = []
        failed: list[str] = []
        notes: list[str] = []
        last_exc: Exception | None = None

        async with self._make_client(api_key) as client:
            for feed_type in requested:
                try:
                    iocs, cut = await self._fetch_collection(client, feed_type)
                    all_iocs.extend(iocs)
                    notes.extend(cut)
                except Exception as exc:
                    logger.warning(
                        "ANY.RUN feed_type=%s fetch failed: %s",
                        feed_type,
                        type(exc).__name__,
                    )
                    failed.append(feed_type)
                    last_exc = exc

        if last_exc is not None and len(failed) == len(requested):
            log_tool_call(
                "anyrun_fetch_iocs",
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
            "anyrun_fetch_iocs",
            {"time_range": time_range, "feed_types": requested},
            record_count=len(all_iocs),
            latency_ms=latency_ms,
            status="partial" if failed or notes else "ok",
            error="; ".join([f"failed feed_types: {failed}"] * bool(failed) + notes) or None,
        )

        return FetchResult(
            iocs=all_iocs,
            source="ANY.RUN",
            tier=self.tier,
            retrieved_at=datetime.now(timezone.utc).isoformat(),
            record_count=len(all_iocs),
            latency_ms=round(latency_ms, 1),
            feed_types_fetched=fetched,
            partial_failure=failed + notes,
        )

    async def _fetch_collection(
        self, client: httpx.AsyncClient, feed_type: str
    ) -> tuple[list[dict[str, Any]], list[str]]:
        """Fetch one TAXII collection's STIX objects, using the in-process cache.

        Returns the indicators and what ``partial_failure`` has to say of them.
        A page after the first that fails ends the walk and keeps the pages
        before it; such a walk is not cached. The first page still raises.
        """
        now = time.monotonic()
        cached = self._cache.get(feed_type)
        if cached is not None:
            cached_iocs, cached_notes, expiry = cached
            if now < expiry:
                logger.debug(
                    "Cache hit: feed_type=%s records=%d", feed_type, len(cached_iocs)
                )
                return cached_iocs, cached_notes

        collection_id = FEED_TYPES[feed_type]
        url = f"{_TAXII_BASE}/{collection_id}/objects/"
        params = {"match[type]": "indicator", "match[spec_version]": "2.1"}
        iocs: list[dict[str, Any]] = []
        notes: list[str] = []
        envelope_found = False
        seen = 0
        understood = 0
        whole_walk = True
        for page in range(1, MAX_PAGES + 1):
            logger.info(
                "ANY.RUN request: endpoint=/feeds/taxii2/api1/collections/%s/objects/ page=%d",
                feed_type,
                page,
            )
            try:
                resp = await client.get(url, params=params)
                resp.raise_for_status()
                body = read_json(resp, "ANY.RUN")
            except Exception as exc:
                if page == 1:
                    raise
                notes.append(broken_off_note(f"ANY.RUN {feed_type}", page, safe_reason(exc), seen))
                logger.warning("ANY.RUN cut short: %s", notes[-1])
                whole_walk = False
                break

            envelope_found = envelope_found or "objects" in body
            objects = body.get("objects") or []
            # A STIX object always carries a 'type'; one that does not is not STIX.
            # Non-indicator objects (identity, marking-definition) are understood
            # and correctly yield no IOCs.
            seen += len(objects)
            understood += sum(1 for o in objects if isinstance(o, dict) and o.get("type"))
            for obj in objects:
                iocs.extend(_normalize_stix_object(obj))

            next_page = body.get("next")
            if not next_page:
                break
            params = {**params, "next": next_page}
        else:
            notes.append(capped_note(f"ANY.RUN {feed_type}", seen, MAX_PAGES))

        guard_parsed(
            "ANY.RUN",
            envelope_found=envelope_found,
            envelope_desc="an 'objects' field (STIX bundle)",
            items_seen=seen,
            items_understood=understood,
        )

        if whole_walk:
            self._cache[feed_type] = (iocs, notes, now + CACHE_TTL_SECONDS)
            logger.info("ANY.RUN cached: feed_type=%s records=%d", feed_type, len(iocs))
        return iocs, notes
