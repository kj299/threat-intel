"""OSV.dev CVE enrichment adapter.

Given CVE identifiers this repository already holds, returns OSV.dev's record
for each: which open-source ecosystems and packages are affected, which
versions fix it, and what the upstream advisories are.

**No credential required.** OSV.dev is a free Google/OpenSSF service.

Why this is enrichment, not a feed
----------------------------------
OSV's REST API has no time-windowed "recent vulnerabilities" endpoint.
``POST /v1/query`` is keyed by *package* or *commit*, which this server has no
source of, and the bulk data is per-ecosystem archives rather than an API. So
OSV cannot discover a weekly CVE set, and nothing here pretends it can: it sits
in ``enrichment_sources``, not ``_VULN_SOURCES``.

What it adds that the CVE feeds do not: CISA KEV, NVD and VulnCheck all answer
"how bad and is it exploited". OSV answers "which of your dependencies, and
what version fixes it", aggregating GHSA, PyPA, Go, RustSec and the distro
trackers.

Feed contract
-------------
  - ``GET https://api.osv.dev/v1/vulns/{id}``
  - No auth, no parameters.
  - Response: an OSV-schema record -- ``id``, ``modified``, ``published``,
    ``aliases``, ``summary``, ``details``, ``severity``, ``affected``,
    ``references``.

**``/v1/vulns/`` accepts CVE identifiers, but the record it returns is not the
one with the packages in it.** Both halves were learned from a recording run on
2026-09-12, and the second half was a defect.

The FAQ said CVE ids work, a 2023 issue on the same repository said "Bug not
found", and ``api.osv.dev`` is unreachable from the development sandbox, so
reading could not settle it. The recording did: ``CVE-2021-44228`` and
``CVE-2022-22965`` both resolved. What they resolved *to* was the surprise --
the **CVE-derived** record (``database_specific.osv_generated_from`` names
CVEProject/cvelistV5), whose ``affected`` entries carry ``GIT`` commit ranges
and **no ``package`` object at all**. The ecosystem and package data lives in
the GHSA record named in ``aliases``.

So a single-hop adapter returned records that parsed cleanly, validated
cleanly, and carried nothing under ``affected_packages`` -- which is the only
reason to call OSV rather than NVD. It would have looked healthy forever. This
adapter therefore **follows the alias**: when the CVE record names no packages,
it fetches up to ``_MAX_ALIAS_HOPS`` of its aliases and takes the packages from
there, recording which alias supplied them in ``packages_from`` so the
provenance is never guessed at.

``_ALL_MISSING_IS_A_FORMAT_ERROR`` below stays anyway. It was written for the
case where the endpoint was wrong, but it guards the same failure if OSV ever
*stops* accepting CVE ids: a 404 for one CVE is an ordinary "OSV has no record"
-- it only covers open-source ecosystems -- while a 404 for **every** CVE in a
batch is indistinguishable from an endpoint that no longer takes these
identifiers, so it raises rather than reporting a confident zero. That is the
#203 failure mode, and the guard is what makes it loud on first contact instead
of silent forever.
"""

from __future__ import annotations

import asyncio
import logging
import re
import time
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote

import httpx

from ..audit import log_tool_call, redact_url, safe_reason
from ..netpolicy import egress_event_hooks
from ..sanitize import _clean_str, _strip_chars
from .base import (
    CappedAsyncClient,
    MAX_CACHED_LOOKUPS,
    UpstreamError,
    UpstreamFormatError,
    read_json,
    remember,
)

logger = logging.getLogger(__name__)

_API_BASE = "https://api.osv.dev/v1"

# OSV records change when an advisory is amended -- rarely within a run.
CACHE_TTL_SECONDS = 3600

MAX_CVES_PER_CALL = 200

# How many aliases to try when the CVE record names no packages. Log4Shell has
# one (its GHSA); the cap exists so a CVE with a long alias list cannot turn one
# lookup into a sweep.
_MAX_ALIAS_HOPS = 3

# See the module warning: every id missing is treated as a format error rather
# than an empty result. Named so the reason survives a refactor.
_ALL_MISSING_IS_A_FORMAT_ERROR = True

# Politeness gap between lookups against a free public service.
_DEFAULT_REQUEST_DELAY: float = 0.1


# An OSV identifier, as every database it mirrors writes one: CVE-2021-44228,
# GHSA-jfh8-c2jp-5v3q, PYSEC-2021-1, RHSA-2021:5132, openSUSE-SU-2021:1234-1.
# It becomes a path segment of the next request, so nothing that could leave
# the segment is in it: no slash, no dot-dot on its own, no ``?`` or ``#``.
_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")

# What one record may hold. An OSV record is an upstream answer like any feed
# row, and unlike a feed row it passes through no ``finalize_*`` afterwards, so
# the cleaning and the bounds are applied here. Free text is clipped; a name or
# an address that is too long is left out instead, because a clipped one names
# something else (R3). A list that is cut is named in ``capped_fields``.
_MAX_SUMMARY = 1024
_MAX_NAME = 256
_MAX_PURL = 1024
_MAX_VERSION = 128
_MAX_URL = 2048
_MAX_LIST = 64
_MAX_SEVERITY = 16
_MAX_PACKAGES = 256
_TIMESTAMP_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}(?:T[0-9:.]{5,18}(?:Z|[+-][0-9]{2}:[0-9]{2})?)?")


def _text(value: Any, limit: int = _MAX_NAME) -> str | None:
    """``value`` without hidden characters; None when empty, not text, or too long."""
    if not isinstance(value, str):
        return None
    cleaned = _strip_chars(value)
    return cleaned if cleaned and len(cleaned) <= limit else None


def _identifier(value: Any) -> str | None:
    """``value`` when it is written as an OSV identifier, as it stands; else None."""
    return value if isinstance(value, str) and _ID_RE.fullmatch(value) else None


def _web_address(value: Any) -> str | None:
    """An http(s) address that cleaning leaves unchanged; None for anything else."""
    if not isinstance(value, str) or len(value) > _MAX_URL:
        return None
    if _strip_chars(value) != value or any(ch.isspace() for ch in value):
        return None
    return value if value.startswith(("https://", "http://")) else None


def _normalize_record(cve: str, body: Any) -> dict[str, Any]:
    """Map one OSV record to an enrichment record.

    Raises ``UpstreamFormatError`` on a body with no usable ``id``: an upstream
    problem, so the tool degrades rather than surfacing a caller error
    (``adapters/base.py``).
    """
    if not isinstance(body, dict):
        raise UpstreamFormatError("OSV response was not a JSON object")
    if "id" not in body:
        raise UpstreamFormatError("OSV response missing 'id' -- not an OSV record")
    osv_id = _identifier(body["id"])
    if osv_id is None:
        raise UpstreamFormatError("OSV record 'id' is not written as an identifier")

    record: dict[str, Any] = {
        "cve": cve,
        "source": "OSV",
        "osv_id": osv_id,
    }
    capped: list[str] = []

    if isinstance(body.get("summary"), str):
        summary = _clean_str(body["summary"], _MAX_SUMMARY)
        if summary:
            record["summary"] = summary
    for key in ("published", "modified"):
        value = body.get(key)
        if isinstance(value, str) and _TIMESTAMP_RE.fullmatch(value.strip()):
            record[key] = value.strip()

    aliases = body.get("aliases")
    if isinstance(aliases, list):
        cleaned = [a for a in aliases if _identifier(a) is not None]
        if len(cleaned) > _MAX_LIST:
            capped.append("aliases")
        if cleaned:
            record["aliases"] = cleaned[:_MAX_LIST]

    packages, cut = _read_packages(body)
    capped += cut
    if packages:
        record["affected_packages"] = packages

    severity = body.get("severity")
    if isinstance(severity, list):
        scores = [
            {"type": _text(s.get("type"), 32), "score": score}
            for s in severity
            if isinstance(s, dict) and (score := _text(s.get("score")))
        ]
        if len(scores) > _MAX_SEVERITY:
            capped.append("severity")
        if scores:
            record["severity"] = scores[:_MAX_SEVERITY]

    references = body.get("references")
    if isinstance(references, list):
        # http(s) only: a reference is something a reader follows.
        urls = [
            url
            for r in references
            if isinstance(r, dict) and (url := _web_address(r.get("url")))
        ]
        if len(urls) > _MAX_LIST:
            capped.append("references")
        if urls:
            record["references"] = urls[:_MAX_LIST]

    if capped:
        record["capped_fields"] = capped
    return record


# The name under which ``capped_fields`` says that some package's ``fixed`` list
# stopped at ``_MAX_LIST`` versions. The list used to stop there without a word:
# 64 of 200 fixed versions, in a record that named no capped field, read as all
# of them, and "is my version fixed" is the question the list is there for.
_FIXED_CAPPED = "affected_packages.fixed"


def _read_packages(body: Any) -> tuple[list[dict[str, Any]], list[str]]:
    """The packages of a record, and the names to add to ``capped_fields`` for them.

    The packages are the ecosystem/package entries of the record's ``affected``
    list, ``_MAX_PACKAGES`` of them at most. There are none in a record whose
    ``affected`` entries carry only GIT commit ranges, which is what every
    CVE-keyed record does. That empty answer is the signal the adapter uses to
    go and ask an alias instead; it is not an error, and it must not be
    mistaken for "this CVE affects nothing".

    The names: ``affected_packages`` when there were more packages than are
    kept, and ``affected_packages.fixed`` when the ``fixed`` list of a package
    that is kept stopped at its limit.
    """
    affected = body.get("affected") if isinstance(body, dict) else None
    packages: list[dict[str, Any]] = []
    cut_short: list[bool] = []
    if not isinstance(affected, list):
        return packages, []
    for item in affected:
        if not isinstance(item, dict):
            continue
        pkg = item.get("package")
        if not isinstance(pkg, dict):
            continue
        entry: dict[str, Any] = {}
        for key, limit in (("ecosystem", _MAX_NAME), ("name", _MAX_NAME), ("purl", _MAX_PURL)):
            value = _text(pkg.get(key), limit)
            if value:
                entry[key] = value
        if not entry:
            continue
        fixed, more = _fixed_versions(item.get("ranges"))
        if fixed:
            entry["fixed"] = fixed
        packages.append(entry)
        cut_short.append(more)
    capped = ["affected_packages"] if len(packages) > _MAX_PACKAGES else []
    if any(cut_short[:_MAX_PACKAGES]):
        capped.append(_FIXED_CAPPED)
    return packages[:_MAX_PACKAGES], capped


def _fixed_versions(ranges: Any) -> tuple[list[str], bool]:
    """The ``fixed`` version of each OSV range event, and whether there were more.

    The list stops at ``_MAX_LIST`` versions. "More" means one further version
    that is usable and not already listed, which is what would have been the
    next entry: a repeat of a listed version is not something left out.
    """
    fixed: list[str] = []
    for rng in ranges if isinstance(ranges, list) else []:
        if not isinstance(rng, dict):
            continue
        events = rng.get("events")
        for event in events if isinstance(events, list) else []:
            if isinstance(event, dict):
                value = _text(event.get("fixed"), _MAX_VERSION)
                if value and value not in fixed:
                    if len(fixed) == _MAX_LIST:
                        return fixed, True
                    fixed.append(value)
    return fixed, False


class OSVAdapter:
    """Keyless CVE enrichment against OSV.dev."""

    name = "OSV"
    tier = 1
    requires_credential = False
    is_enrichment = True

    def __init__(self, *, _request_delay: float = _DEFAULT_REQUEST_DELAY) -> None:
        # No CredentialProvider: this adapter takes no credential.
        self._request_delay = _request_delay
        self._cache: dict[str, tuple[dict[str, Any], float]] = {}

    def _make_client(self) -> httpx.AsyncClient:
        return CappedAsyncClient(
            headers={
                "User-Agent": "threat-intel-mcp (kj299/threat-intel)",
                "Accept": "application/json",
            },
            timeout=httpx.Timeout(connect=10.0, read=60.0, write=10.0, pool=5.0),
            event_hooks=egress_event_hooks("api.osv.dev"),
        )

    async def enrich(self, cves: list[str]) -> dict[str, Any]:
        """Look up each CVE in OSV.dev.

        Returns:
            ``{"enrichments", "source", "tier", "retrieved_at", "record_count",
            "latency_ms", "found", "not_found", "failed"}``.

        Raises:
            ValueError: Empty input or an over-long list (caller errors).
            UpstreamFormatError: Every CVE came back 404 -- see the module
                warning; that is a broken endpoint, not an empty answer.
            Exception: Every lookup failed for a non-404 reason.
        """
        cleaned = [c.strip() for c in cves if isinstance(c, str) and c.strip()]
        if not cleaned:
            raise ValueError("No CVEs supplied to enrich")
        # Each id becomes a path segment. One that is not written as an id
        # (``../../v1/query``) would ask OSV for another address, so the whole
        # list is refused before anything is asked.
        wrong = [c for c in cleaned if _identifier(c) is None]
        if wrong:
            raise ValueError(
                f"{len(wrong)} of {len(cleaned)} values are not written as a CVE or OSV "
                f"identifier, the first: {wrong[0][:40]!r}. Expected, for example, CVE-2021-44228."
            )
        if len(cleaned) > MAX_CVES_PER_CALL:
            raise ValueError(
                f"{len(cleaned)} CVEs exceeds the per-call cap of "
                f"{MAX_CVES_PER_CALL}. Split the work rather than issuing one "
                "enormous sweep against a free public service."
            )

        t_start = time.monotonic()
        enrichments: list[dict[str, Any]] = []
        not_found: list[str] = []
        failed: list[str] = []
        last_error: Exception | None = None
        requested = 0

        async with self._make_client() as client:
            for cve in cleaned:
                cached = self._cache.get(cve)
                if cached is not None and time.monotonic() < cached[1]:
                    enrichments.append(cached[0])
                    continue

                if requested:
                    await asyncio.sleep(self._request_delay)
                requested += 1

                try:
                    record = await self._lookup(client, cve)
                except _NotFound:
                    not_found.append(cve)
                except Exception as exc:  # noqa: BLE001 - one bad lookup is not fatal
                    logger.warning(
                        "OSV lookup failed for %s: %s", cve, type(exc).__name__
                    )
                    failed.append(cve)
                    last_error = exc
                else:
                    enrichments.append(record)
                    remember(
                        self._cache, cve, (record, time.monotonic() + CACHE_TTL_SECONDS), MAX_CACHED_LOOKUPS
                    )

        if last_error is not None and len(failed) == len(cleaned):
            # The cause by `safe_reason`, never by its own text: an HTTP
            # library's message carries the address, and this message is kept.
            raise UpstreamError(
                f"every OSV lookup failed ({len(failed)} CVEs); last error: "
                f"{safe_reason(last_error)}"
            ) from last_error

        # The #203 guard. One 404 is "OSV has no record for this CVE"; all of
        # them is indistinguishable from an endpoint that does not take CVE ids.
        if _ALL_MISSING_IS_A_FORMAT_ERROR and not_found and len(not_found) == len(cleaned):
            raise UpstreamFormatError(
                f"OSV returned 404 for all {len(not_found)} CVEs. A single miss "
                "is ordinary, but a clean sweep is what a wrong endpoint looks "
                "like -- /v1/vulns/ may not accept CVE identifiers. Refusing to "
                "report this as 0 records."
            )

        latency_ms = (time.monotonic() - t_start) * 1000
        log_tool_call(
            "osv_enrich_cves",
            {"cve_count": len(cleaned)},
            record_count=len(enrichments),
            latency_ms=latency_ms,
            status="partial" if failed else "ok",
            error=f"failed lookups: {failed}" if failed else None,
        )

        return {
            "enrichments": enrichments,
            "source": "OSV",
            "tier": self.tier,
            "retrieved_at": datetime.now(timezone.utc).isoformat(),
            "record_count": len(enrichments),
            "latency_ms": round(latency_ms, 1),
            "found": [r["cve"] for r in enrichments],
            # OSV only covers open-source ecosystems, so a CVE in proprietary
            # software legitimately has no record. Not a failure.
            "not_found": not_found,
            "failed": failed,
        }

    async def _lookup(self, client: httpx.AsyncClient, cve: str) -> dict[str, Any]:
        body = await self._fetch(client, cve)
        record = _normalize_record(cve, body)
        if "affected_packages" not in record:
            await self._follow_aliases(client, body, record)
        return record

    async def _follow_aliases(
        self, client: httpx.AsyncClient, body: dict[str, Any], record: dict[str, Any]
    ) -> None:
        """Take packages from an alias when the CVE record has none.

        A CVE-keyed OSV record carries GIT commit ranges, not packages; the
        ecosystem advisory it aliases carries the packages. Without this the
        adapter returns a well-formed record with its most useful field simply
        absent -- see the module docstring.
        """
        # Only an alias written as an identifier: it is the upstream's text, and
        # it is about to be a path segment of a request.
        listed = body.get("aliases")
        aliases = [a for a in (listed if isinstance(listed, list) else []) if _identifier(a) is not None]
        for alias in aliases[:_MAX_ALIAS_HOPS]:
            await asyncio.sleep(self._request_delay)
            try:
                alias_body = await self._fetch(client, alias)
            except Exception as exc:  # noqa: BLE001 - an alias miss is not fatal
                logger.debug("OSV alias %s not usable: %s", alias, type(exc).__name__)
                continue
            packages, cut = _read_packages(alias_body)
            if packages:
                if cut:
                    record["capped_fields"] = record.get("capped_fields", []) + cut
                record["affected_packages"] = packages
                # Provenance, never inferred: the packages came from this
                # record, not from the CVE the caller asked about.
                record["packages_from"] = alias
                return

    async def _fetch(self, client: httpx.AsyncClient, identifier: str) -> dict[str, Any]:
        if _identifier(identifier) is None:  # both callers have checked; this is the last door
            raise UpstreamFormatError("OSV identifier is not written as an identifier")
        # The colon stays as written (RHSA-2021:5132); nothing else needs encoding.
        url = f"{_API_BASE}/vulns/{quote(identifier, safe=':')}"
        logger.info("OSV request: url=%s", redact_url(url))
        resp = await client.get(url)
        if resp.status_code == 404:
            raise _NotFound(identifier)
        resp.raise_for_status()
        body = read_json(resp, "OSV")
        if not isinstance(body, dict):
            raise UpstreamFormatError("OSV response was not a JSON object")
        return body


class _NotFound(Exception):
    """OSV has no record under this identifier (HTTP 404)."""
