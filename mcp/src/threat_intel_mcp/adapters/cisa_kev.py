"""CISA Known Exploited Vulnerabilities (KEV) catalog adapter.

Fetches the **public** CISA KEV catalog — the authoritative U.S. government list
of CVEs with confirmed in-the-wild exploitation — and normalises each entry to a
vulnerability record (see ``vulns.py``). Every CVE in this catalog is, by
definition, actively exploited, so records carry ``exploit_status:
known_exploited``.

No credential required — this is a free, public government feed. When cisa.gov
cannot be read, the adapter falls back to CISA's own mirror on GitHub
(``cisagov/kev-data``), validates it, and says so in ``partial_failure``.

Feed contract (verified against the OpenCTI CISA-KEV connector + its test
fixtures, 2026):
  - GET https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
  - Response JSON top level: ``{"catalogVersion", "dateReleased", "count",
    "vulnerabilities": [ {entry}, ... ]}``.
  - Each entry: ``cveID``, ``vendorProject``, ``product``, ``vulnerabilityName``,
    ``dateAdded`` (``YYYY-MM-DD``), ``shortDescription``, ``requiredAction``,
    ``dueDate`` (``YYYY-MM-DD``), ``knownRansomwareCampaignUse`` ("Known" /
    "Unknown"), ``notes``, ``cwes`` (e.g. ``["CWE-78"]``).

The catalog is republished a few times a day at most, so an in-process cache
with a multi-hour TTL keeps repeated report generations cheap.
"""

from __future__ import annotations

import logging
import re
import time
from datetime import datetime, timezone
from typing import Any

import httpx

from ..audit import log_tool_call
from ..netpolicy import egress_event_hooks
from ..vulns import VulnFetchResult
from .base import CappedAsyncClient, UpstreamFormatError, guard_parsed, read_json

logger = logging.getLogger(__name__)

_FEED_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)

_MIRROR_URL = (
    "https://raw.githubusercontent.com/cisagov/kev-data/refs/heads/develop/"
    "known_exploited_vulnerabilities.json"
)

FEED_TYPES: dict[str, str] = {"kev_catalog": _FEED_URL}
DEFAULT_FEED_TYPES = list(FEED_TYPES.keys())

# The catalog changes at most a few times a day; cache for 6 hours.
CACHE_TTL_SECONDS = 21600
_CACHE_KEY = "cisa_kev"

# A catalogue version as CISA writes one: 2026.07.01. The mirror's is quoted in
# the coverage note, so it is held to digits and dots.
_VERSION_RE = re.compile(r"[0-9][0-9.]{0,19}")


def _date_to_rfc3339(raw: Any) -> str | None:
    """Promote a bare ``YYYY-MM-DD`` KEV date to an RFC 3339 date-time, or None.

    KEV emits calendar dates; the vuln schema validates ``date-time``, so the
    date is anchored to 00:00:00 UTC. This never invents precision that changes
    meaning — a KEV due-date is a whole-day deadline.
    """
    if not isinstance(raw, str) or not raw.strip():
        return None
    try:
        dt = datetime.strptime(raw.strip(), "%Y-%m-%d")
    except ValueError:
        return None
    return dt.replace(tzinfo=timezone.utc).isoformat()


def _normalize_entry(entry: dict[str, Any]) -> dict[str, Any] | None:
    """Map one KEV catalog entry to a vuln record, or None to skip.

    Fields are copied verbatim from the feed — no CVE ID, CWE, or ransomware
    verdict is invented. An entry without a ``cveID`` cannot be keyed and is
    dropped (the schema validation would drop it anyway).
    """
    cve_id = entry.get("cveID")
    if not isinstance(cve_id, str) or not cve_id.strip():
        return None

    vuln: dict[str, Any] = {
        "cve_id": cve_id.strip(),
        "source": "CISA KEV",
        "exploit_status": "known_exploited",
        "tlp": "WHITE",
        "tags": ["cisa-kev", "known-exploited"],
    }

    for src_key, dst_key in (
        ("vendorProject", "vendor_project"),
        ("product", "product"),
        ("vulnerabilityName", "vulnerability_name"),
        ("shortDescription", "description"),
        ("requiredAction", "required_action"),
    ):
        value = entry.get(src_key)
        if isinstance(value, str) and value.strip():
            vuln[dst_key] = value.strip()

    ransomware = entry.get("knownRansomwareCampaignUse")
    if ransomware in ("Known", "Unknown"):
        vuln["known_ransomware_use"] = ransomware
        if ransomware == "Known":
            vuln["tags"].append("ransomware-linked")

    date_added = _date_to_rfc3339(entry.get("dateAdded"))
    if date_added:
        vuln["date_added"] = date_added
    due_date = _date_to_rfc3339(entry.get("dueDate"))
    if due_date:
        vuln["due_date"] = due_date

    cwes = entry.get("cwes")
    if isinstance(cwes, list):
        clean_cwes = [c.strip() for c in cwes if isinstance(c, str) and c.strip()]
        if clean_cwes:
            vuln["cwes"] = clean_cwes

    return vuln


class CISAKEVAdapter:
    """Adapter for the CISA Known Exploited Vulnerabilities catalog."""

    name = "CISA KEV"
    tier = 1
    # Public government feed; the server treats it as always-configured.
    requires_credential = False

    def __init__(self, credentials: Any = None) -> None:
        # credentials accepted for interface symmetry; unused (public feed).
        self._cache: dict[str, tuple[list[dict[str, Any]], float, list[str]]] = {}

    def _make_client(self) -> httpx.AsyncClient:
        return CappedAsyncClient(
            headers={
                "Accept": "application/json",
                "User-Agent": "threat-intel-mcp (kj299/threat-intel)",
            },
            timeout=httpx.Timeout(connect=10.0, read=60.0, write=10.0, pool=5.0),
            event_hooks=egress_event_hooks("www.cisa.gov", "raw.githubusercontent.com"),
        )

    async def fetch(
        self,
        *,
        time_range: str = "7d",
        feed_types: list[str] | None = None,
    ) -> VulnFetchResult:
        """Fetch the CISA KEV catalog as vulnerability records.

        The KEV catalog is a full, curated list (not a time-windowed feed);
        ``time_range`` is accepted for interface compatibility and recorded for
        the Coverage Ledger but not used to filter — the whole point of KEV is
        that every entry is a standing "patch this now" item.
        """
        requested = feed_types or DEFAULT_FEED_TYPES
        unknown = [t for t in requested if t not in FEED_TYPES]
        if unknown:
            raise ValueError(
                f"Unknown feed_type(s): {unknown}. Valid: {list(FEED_TYPES.keys())}"
            )

        t_start = time.monotonic()

        now = time.monotonic()
        cached = self._cache.get(_CACHE_KEY)
        if cached is not None and now < cached[1]:
            vulns = cached[0]
            notes = cached[2]
        else:
            notes: list[str] = []
            async with self._make_client() as client:
                try:
                    resp = await client.get(_FEED_URL)
                    resp.raise_for_status()
                except (httpx.HTTPStatusError, httpx.TransportError) as exc:
                    # Only availability failures trigger fallback. Never infer
                    # missing credentials or bypass an arbitrary auth challenge.
                    if isinstance(exc, httpx.HTTPStatusError):
                        status = exc.response.status_code
                        if status not in (403, 429) and status < 500:
                            raise
                        reason = f"HTTP {status}"
                    else:
                        reason = type(exc).__name__
                    resp = await client.get(_MIRROR_URL)
                    resp.raise_for_status()
                    body = read_json(resp, "CISA KEV")
                    version, released = self._validate_mirror(body)
                    # Written from what `_validate_mirror` checked and returned,
                    # never from the body: this note is printed in the ledger.
                    notes = [
                        f"Primary CISA KEV unavailable ({reason}); used official mirror "
                        f"{_MIRROR_URL}; catalogVersion={version}; "
                        f"dateReleased={released}; count={body['count']}; "
                        f"fetched_at={datetime.now(timezone.utc).isoformat()}. "
                        "Mirror lag unverified; release age is not proof of stale data "
                        "or no activity. Cached results retain this original fetch time."
                    ]
                else:
                    body = read_json(resp, "CISA KEV")
            vulns = self._parse_catalog(body)
            self._cache[_CACHE_KEY] = (vulns, now + CACHE_TTL_SECONDS, notes)

        latency_ms = (time.monotonic() - t_start) * 1000
        log_tool_call(
            "cisa_kev_fetch_cves",
            {"time_range": time_range, "feed_types": requested},
            record_count=len(vulns),
            latency_ms=latency_ms,
            status="ok",
        )
        return VulnFetchResult(
            vulns=vulns,
            source="CISA KEV",
            tier=self.tier,
            retrieved_at=datetime.now(timezone.utc).isoformat(),
            record_count=len(vulns),
            latency_ms=round(latency_ms, 1),
            feed_types_fetched=["kev_catalog"],
            partial_failure=notes,
        )

    @staticmethod
    def _validate_mirror(body: Any) -> tuple[str, str]:
        """Require provenance and a complete envelope before using a mirror.

        Returns the catalogue version and the release time as they may be
        quoted: the version held to the digits and dots CISA writes
        (``2026.07.01``), the time as parsed rather than as sent.
        """
        if not isinstance(body, dict):
            raise UpstreamFormatError("CISA KEV mirror is not an object")
        version = body.get("catalogVersion")
        released = body.get("dateReleased")
        if not isinstance(version, str) or not version.strip():
            raise UpstreamFormatError("CISA KEV mirror missing catalogVersion")
        if not _VERSION_RE.fullmatch(version):
            raise UpstreamFormatError("CISA KEV mirror catalogVersion is not a version")
        try:
            dt = datetime.fromisoformat(released.replace("Z", "+00:00"))
            if dt.tzinfo is None or dt > datetime.now(timezone.utc):
                raise ValueError("invalid release time")
        except (AttributeError, TypeError, ValueError) as exc:
            raise UpstreamFormatError("CISA KEV mirror invalid dateReleased") from exc
        entries = body.get("vulnerabilities")
        if (not isinstance(entries, list) or type(body.get("count")) is not int
                or body["count"] != len(entries)):
            raise UpstreamFormatError("CISA KEV mirror count/envelope mismatch")
        return version, dt.isoformat()

    def _parse_catalog(self, body: Any) -> list[dict[str, Any]]:
        """Parse the KEV JSON body into vuln records.

        A malformed body is an *upstream* problem, not a caller error, so it is
        raised as ``RuntimeError`` (not ``ValueError``): the server tool reserves
        ``ValueError`` for caller mistakes (bad ``feed_types``) that it shows to
        the client, and degrades everything else to an "unverified" ledger entry.
        """
        if not isinstance(body, dict):
            raise UpstreamFormatError("CISA KEV response was not a JSON object")
        entries = body.get("vulnerabilities")
        if not isinstance(entries, list):
            raise UpstreamFormatError("CISA KEV response missing 'vulnerabilities' list")
        vulns = [
            normalized
            for entry in entries
            if isinstance(entry, dict)
            and (normalized := _normalize_entry(entry)) is not None
        ]
        guard_parsed(
            "CISA KEV",
            envelope_found=True,  # checked above, with its own message
            envelope_desc="a 'vulnerabilities' list",
            items_seen=len(entries),
            # An entry keyed by cveID is one we read.
            items_understood=sum(
                1 for e in entries if isinstance(e, dict) and e.get("cveID")
            ),
        )
        return vulns
