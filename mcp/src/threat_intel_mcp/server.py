"""threat-intel-mcp: MCP server for live threat intelligence feed integration.

Exposes Q-Feeds, AbuseIPDB, AlienVault OTX, Shodan, GreyNoise, ANY.RUN,
Intel 471, Censys, URLhaus, Pulsedive, Feodo Tracker, ThreatFox and OpenPhish
as IOC tools (Feodo Tracker and OpenPhish answer without a key); the CVE feeds CISA KEV, NVD and VulnCheck KEV as vulnerability tools;
and three enrichment tools (VirusTotal for indicators, EPSS and OSV.dev for
CVEs -- the latter two keyless), that Claude can call to
retrieve live indicators/vulnerabilities and incorporate them into threat intelligence
reports using the threat-intel skill (kj299/threat-intel).

Transport: stdio (for use with Claude Code / Claude Desktop).
Run: threat-intel-mcp   (after `pip install -e . -c constraints-dev.txt`, in mcp/)
Credentials: set VAULT_ADDR + VAULT_ROLE_ID + VAULT_SECRET_ID for HashiCorp Vault,
or QFEEDS_API_KEY / ABUSEIPDB_API_KEY / VIRUSTOTAL_API_KEY / OTX_API_KEY / SHODAN_API_KEY /
GREYNOISE_API_KEY / ANYRUN_API_KEY / INTEL471_EMAIL + INTEL471_API_KEY /
CENSYS_API_ID + CENSYS_API_SECRET / VULNCHECK_API_KEY / NVD_API_KEY (optional) /
ABUSECH_AUTH_KEY / PULSEDIVE_API_KEY for env-var mode.
An operator's own APIs: a settings file named by THREAT_INTEL_CUSTOM_FEEDS (docs/add-your-own-api.md).
"""

from __future__ import annotations

import asyncio
import logging
import sys
from collections.abc import Awaitable
from typing import Any, TypeVar

# mcp 2.0.0 removed mcp.server.fastmcp; MCPServer is the successor and keeps
# a compatible .tool() decorator and .run() (stdio remains the default).
from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from . import __version__
from .adapters.base import AccountLimitError, UpstreamFormatError, parse_time_range
from .adapters.abuseipdb import AbuseIPDBAdapter
from .adapters.cisa_kev import CISAKEVAdapter, FEED_TYPES as CISA_KEV_FEED_TYPES
from .adapters.nvd import NVDAdapter, FEED_TYPES as NVD_FEED_TYPES
from .adapters.otx import OTXAdapter
from .adapters.qfeeds import QFeedsAdapter, FEED_TYPES as QFEEDS_FEED_TYPES
from .adapters.anyrun import AnyRunAdapter, FEED_TYPES as ANYRUN_FEED_TYPES
from .adapters.censys import CensysAdapter, FEED_TYPES as CENSYS_FEED_TYPES
from .adapters.greynoise import GreyNoiseAdapter, FEED_TYPES as GREYNOISE_FEED_TYPES
from .adapters.threatfox import (
    ThreatFoxAdapter, ThreatFoxAPIStatusError, FEED_TYPES as THREATFOX_FEED_TYPES,
)
from .adapters.openphish import OpenPhishAdapter, FEED_TYPES as OPENPHISH_FEED_TYPES
from .adapters.urlhaus import URLhausAdapter, FEED_TYPES as URLHAUS_FEED_TYPES
from .adapters.feodo import FeodoTrackerAdapter, FEED_TYPES as FEODO_FEED_TYPES
from .adapters.pulsedive import PulsediveAdapter, FEED_TYPES as PULSEDIVE_FEED_TYPES
from .adapters.epss import EPSSAdapter
from .adapters.osv import OSVAdapter
from .adapters.intel471 import Intel471Adapter, FEED_TYPES as INTEL471_FEED_TYPES
from .adapters.shodan import ShodanAdapter, FEED_TYPES as SHODAN_FEED_TYPES
from .adapters.virustotal import (
    VirusTotalAdapter,
    INDICATOR_TYPES as VT_INDICATOR_TYPES,
    _DEFAULT_RATE_LIMIT_DELAY as VT_SECONDS_PER_LOOKUP,
)
from .adapters.vulncheck import (
    VulnCheckAdapter,
    FEED_TYPES as VULNCHECK_FEED_TYPES,
)
from .audit import log_tool_call, redact_url, safe_reason
from .custom import load_custom_feeds
from .custom.adapter import DEFAULT_MAX_LOOKUPS, CustomFeedError
from .fanout import FeedSource, fan_out
from .normalize import finalize_iocs
from .resilience import CircuitBreaker
from .vault.base import CredentialError, CredentialUnusableError
from .vault.factory import credential_provider_from_env
from .vulns import VulnFeedSource, fan_out_vulns, finalize_vulns

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
    stream=sys.stderr,
)
logger = logging.getLogger(__name__)

_T = TypeVar("_T")

mcp = MCPServer(
    "threat-intel-mcp",
    # Without this the server advertises version "" in its initialize
    # response, so a client has no way to tell which build it is talking to.
    version=__version__,
    instructions=(
        "Live threat intelligence feed tools. Call these to retrieve current IOCs "
        "from subscribed commercial feeds (Q-Feeds Tier 2, AbuseIPDB Tier 3, "
        "AlienVault OTX Tier 3, Shodan Tier 3, GreyNoise Tier 3, "
        "ANY.RUN Tier 9, Intel 471 Tier 7, Censys Tier 3, URLhaus Tier 9, "
        "Pulsedive Tier 3, ThreatFox Tier 9; plus two supporting keyless access: "
        "Feodo Tracker, Tier 9, which uses the abuse.ch key when set, and "
        "the OpenPhish Community phishing feed, Tier 6). "
        "For vulnerabilities, call the Tier 1 CVE feeds: CISA KEV and NVD are "
        "government sources needing no credential (NVD accepts an optional key "
        "for a higher rate limit), and VulnCheck KEV is a vendor catalogue that "
        "requires one. Use cisa_kev_fetch_cves / nvd_fetch_cves / "
        "vulncheck_fetch_cves, or fetch_all_cves for all three at once — these "
        "return CVE-keyed vulnerability records, not IOCs. "
        "To triage those CVEs, call the two KEYLESS enrichment tools: "
        "epss_enrich_cves ranks them by exploitation probability, and "
        "osv_enrich_cves names the open-source packages affected and the "
        "versions that fix them. Neither discovers CVEs, so neither is part of "
        "fetch_all_cves. virustotal_enrich_iocs scores indicators you already "
        "hold, one lookup each against a 500/day quota. "
        "Use fetch_all_iocs to query every IOC feed at once (concurrent, "
        "with per-source circuit breakers and merged deduplication), or call an "
        "individual feed tool for a single source. "
        "An operator can add their own APIs: list_available_feeds shows them under "
        "custom_feeds, with any that are set up wrongly under custom_feed_errors. "
        "The fetch_all tools include their feeds, custom_fetch_feed calls one of "
        "them, and custom_enrich_indicators looks up indicators you already hold. "
        "After calling a feed tool, pass the returned iocs array as context and set "
        "skill_input.feed_integrations in the threat-intel skill output. Give the "
        "source, in the Coverage Ledger (Appendix A), the status the tool returned "
        "in coverage_ledger_entry: consulted, partial or unverified."
    ),
)

# Initialise the credential provider and adapters at startup.
# Selects VaultCredentialProvider when VAULT_ADDR is set, else EnvCredentialProvider.
_credentials = credential_provider_from_env()
_qfeeds = QFeedsAdapter(_credentials)
_abuseipdb = AbuseIPDBAdapter(_credentials)
_virustotal = VirusTotalAdapter(_credentials)
_otx = OTXAdapter(_credentials)
_shodan = ShodanAdapter(_credentials)
_greynoise = GreyNoiseAdapter(_credentials)
_threatfox = ThreatFoxAdapter(_credentials)  # authenticated JSON API; shared abuse.ch key required
_openphish = OpenPhishAdapter()  # public feed, no credential
# abuse.ch: one Auth-Key covers all of them. URLhaus and ThreatFox require it;
# Feodo Tracker supports keyless downloads and sends the key when configured.
_urlhaus = URLhausAdapter(_credentials)
_feodo = FeodoTrackerAdapter(_credentials)
# 50 requests/day on the free tier, for everything the key is used for, which is
# why the adapter makes exactly one request per fetch.
_pulsedive = PulsediveAdapter(_credentials)
_epss = EPSSAdapter()  # public API, no credential (enrichment, not a feed)
_osv = OSVAdapter()  # public API, no credential (enrichment, not a feed)
_anyrun = AnyRunAdapter(_credentials)
_intel471 = Intel471Adapter(_credentials)
_censys = CensysAdapter(_credentials)
_cisa_kev = CISAKEVAdapter()  # public feed, no credential
_nvd = NVDAdapter(_credentials)  # credential optional (higher rate limit if set)
_vulncheck = VulnCheckAdapter(_credentials)  # community KEV; credential required

# Fan-out registry: each source carries its own circuit breaker so one flaky
# feed cannot take down a fetch_all_iocs call. Credential/config errors are
# treated as non-retryable and surface as "unverified" in the Coverage Ledger.
# ValueError covers caller mistakes (bad time_range / feed_types) — not an
# upstream-health signal, so it must not trip a breaker or be retried.
# AccountLimitError (quota spent / plan excludes the endpoint) is the same kind
# of thing: retrying cannot help and says nothing about upstream health.
_CONFIG_ERRORS: tuple[type[BaseException], ...] = (
    CredentialError, KeyError, ValueError, AccountLimitError,
)


def _credential_reason(exc: BaseException, when_absent: str) -> str:
    """What a single-feed tool says when it could not get or use its credential.

    ``when_absent`` for a key that is not there, and as before for a provider
    that failed. A key that is there and cannot be sent is another thing: "not
    configured. Set X" sent the operator to set a key that was set. That one is
    described by its own message (``CredentialUnusableError``), which is worded
    in this package, names the setting and the kind of character, and never
    holds the value.
    """
    if isinstance(exc, CredentialUnusableError):
        return redact_url(str(exc))
    return when_absent


def _degraded_tool_result(
    source: str, tier: int, partial: list[str], error: str
) -> dict[str, Any]:
    """Uniform degraded response for a single-feed tool that could not fetch."""
    return {
        "iocs": [],
        "source": source,
        "tier": tier,
        "retrieved_at": "",
        "record_count": 0,
        "latency_ms": 0.0,
        "feed_types_fetched": [],
        "partial_failure": partial,
        "coverage_ledger_entry": {
            "tier": tier,
            "source": source,
            "status": "unverified",
        },
        "error": error,
    }


_FEED_SOURCES = [
    FeedSource(_qfeeds, _qfeeds.tier, "Q-Feeds", CircuitBreaker("Q-Feeds"), _CONFIG_ERRORS),
    FeedSource(_abuseipdb, _abuseipdb.tier, "AbuseIPDB", CircuitBreaker("AbuseIPDB"), _CONFIG_ERRORS),
    FeedSource(_otx, _otx.tier, "AlienVault OTX", CircuitBreaker("AlienVault OTX"), _CONFIG_ERRORS),
    FeedSource(_shodan, _shodan.tier, "Shodan", CircuitBreaker("Shodan"), _CONFIG_ERRORS),
    FeedSource(_greynoise, _greynoise.tier, "GreyNoise", CircuitBreaker("GreyNoise"), _CONFIG_ERRORS),
    FeedSource(_anyrun, _anyrun.tier, "ANY.RUN", CircuitBreaker("ANY.RUN"), _CONFIG_ERRORS),
    FeedSource(_intel471, _intel471.tier, "Intel 471", CircuitBreaker("Intel 471"), _CONFIG_ERRORS),
    FeedSource(_censys, _censys.tier, "Censys", CircuitBreaker("Censys"), _CONFIG_ERRORS),
    FeedSource(_threatfox, _threatfox.tier, "ThreatFox", CircuitBreaker("ThreatFox"), _CONFIG_ERRORS),
    FeedSource(_openphish, _openphish.tier, "OpenPhish", CircuitBreaker("OpenPhish"), _CONFIG_ERRORS),
    FeedSource(_urlhaus, _urlhaus.tier, "URLhaus", CircuitBreaker("URLhaus"), _CONFIG_ERRORS),
    FeedSource(_feodo, _feodo.tier, "Feodo Tracker", CircuitBreaker("Feodo Tracker"), _CONFIG_ERRORS),
    FeedSource(_pulsedive, _pulsedive.tier, "Pulsedive", CircuitBreaker("Pulsedive"), _CONFIG_ERRORS),
]

# Vulnerability feeds emit CVE-keyed vuln records (see vulns.py), not
# ioc_network indicators, so they run through their own fan-out/dedup path and
# a separate aggregate tool (fetch_all_cves).
#
# All three are Tier 1 -- the tier names a data category ("Vulnerability
# Databases & Exploit Repositories"), not an operator, so VulnCheck sits here
# beside the two government sources rather than in Tier 2. The two KEV catalogs
# are complements: finalize_vulns dedupes by CVE ID and preserves corroboration,
# so a CVE in both becomes one record naming both sources.
_VULN_SOURCES = [
    VulnFeedSource(_cisa_kev, _cisa_kev.tier, "CISA KEV", CircuitBreaker("CISA KEV"), _CONFIG_ERRORS),
    VulnFeedSource(_nvd, _nvd.tier, "NVD", CircuitBreaker("NVD"), _CONFIG_ERRORS),
    VulnFeedSource(
        _vulncheck, _vulncheck.tier, "VulnCheck KEV", CircuitBreaker("VulnCheck KEV"), _CONFIG_ERRORS
    ),
]


def builtin_names() -> list[str]:
    """The names no operator's feed may take: the ledger would not tell them apart."""
    return [s.name for s in [*_FEED_SOURCES, *_VULN_SOURCES, _virustotal, _epss, _osv]]


# The operator's own APIs. Kept apart from the two registries above, which are the
# feeds this project ships, tests and vets; the fetch_all tools query both.
_custom = load_custom_feeds(
    _credentials,
    reserved_names=builtin_names(),
    no_retry_on=_CONFIG_ERRORS,
)
for _problem in _custom.errors:
    logger.warning("Custom feed left out: %s", _problem)


# One overall limit on a tool that asks one source, the same one the fan-out
# gives each of its sources (``resilience.guarded_fetch``). Each request has its
# own timeouts, but a feed that answers every page promptly and never sends the
# last one, or sends its body a byte at a time, passes all of them; without
# this a single-feed tool had no end of its own. Past it the tool degrades
# like any other upstream failure (``TimeoutError``).
_TOOL_DEADLINE_SECONDS = 300.0


async def _within(call: Awaitable[_T], extra: float = 0.0) -> _T:
    """``call`` under the overall limit, plus ``extra`` seconds for paced work."""
    async with asyncio.timeout(_TOOL_DEADLINE_SECONDS + max(0.0, extra)):
        return await call


class CallerError(ToolError, ValueError):
    """The caller's own mistake, in words the caller gets to read.

    The MCP library passes on the message of a ``ToolError`` alone. For anything
    else a client is told only that the tool failed, with nothing to correct. Every
    tool turns an adapter's ``ValueError`` into this one.
    """


def _with_custom_errors(result: dict[str, Any]) -> dict[str, Any]:
    """Say in the result that a feed the operator set up is not in it."""
    if _custom.errors:
        result["custom_feed_errors"] = _custom.errors
    return result


def _degraded_vuln_result(
    source: str, tier: int, partial: list[str], error: str
) -> dict[str, Any]:
    """Uniform degraded response for a single vuln-feed tool that could not fetch."""
    return {
        "vulns": [],
        "source": source,
        "tier": tier,
        "retrieved_at": "",
        "record_count": 0,
        "latency_ms": 0.0,
        "feed_types_fetched": [],
        "partial_failure": partial,
        "coverage_ledger_entry": {
            "tier": tier,
            "source": source,
            "status": "unverified",
        },
        "error": error,
    }


@mcp.tool()
async def qfeeds_fetch_iocs(
    time_range: str = "7d",
    feed_types: list[str] | None = None,
) -> dict[str, Any]:
    """Fetch current malicious IP and domain indicators from Q-Feeds (Tier 2 CTI).

    Returns ioc_network objects in the threat-intel output.schema.json shape,
    ready to incorporate into a threat intelligence report. De-duplicated and
    schema-validated before return.

    Args:
        time_range: Lookback window from the calling threat-intel skill (e.g. "7d").
            Informational only — Q-Feeds always returns the current blocklist, not
            a historical window. Recorded in the result for the Coverage Ledger.
        feed_types: Feed types to fetch. Defaults to all available types.
            Available: malware_ip, malware_domains.

    Returns:
        dict with keys: iocs, source, tier, retrieved_at, record_count,
        latency_ms, feed_types_fetched, partial_failure, coverage_ledger_entry.

    Usage with the threat-intel skill:
        1. Call this tool; receive iocs.
        2. Pass iocs as context to the skill invocation.
        3. Set skill_input.feed_integrations = [{"name": "Q-Feeds", "tier": 2,
           "access_level": "premium"}], with the status this tool gives
           in coverage_ledger_entry: consulted, partial or unverified.
    """
    try:
        result = await _within(_qfeeds.fetch(time_range=time_range, feed_types=feed_types))
    except (CredentialError, KeyError) as exc:
        logger.warning("Q-Feeds credential error: %s", type(exc).__name__)
        return _degraded_tool_result(
            "Q-Feeds",
            _qfeeds.tier,
            feed_types or list(QFEEDS_FEED_TYPES.keys()),
            _credential_reason(exc, "Q-Feeds credential not configured. Set QFEEDS_API_KEY."),
        )
    except ValueError as exc:
        raise CallerError(str(exc)) from exc
    except Exception as exc:
        logger.warning("Q-Feeds upstream fetch failed: %s", type(exc).__name__)
        return _degraded_tool_result(
            "Q-Feeds",
            _qfeeds.tier,
            feed_types or list(QFEEDS_FEED_TYPES.keys()),
            f"upstream fetch failed: {safe_reason(exc)}",
        )

    deduped = finalize_iocs(result.iocs)

    status = "consulted"
    if result.partial_failure:
        status = "partial" if deduped else "unverified"

    return {
        "iocs": deduped,
        "source": result.source,
        "tier": result.tier,
        "retrieved_at": result.retrieved_at,
        "record_count": len(deduped),
        "latency_ms": result.latency_ms,
        "feed_types_fetched": result.feed_types_fetched,
        "partial_failure": result.partial_failure,
        "coverage_ledger_entry": {
            "tier": _qfeeds.tier,
            "source": "Q-Feeds",
            "status": status,
        },
    }


@mcp.tool()
async def abuseipdb_fetch_blocklist(
    time_range: str = "7d",
    feed_types: list[str] | None = None,
) -> dict[str, Any]:
    """Fetch the current AbuseIPDB IP blacklist (Tier 3 CTI).

    Returns ioc_network objects in the threat-intel output.schema.json shape,
    ready to incorporate into a threat intelligence report. De-duplicated and
    schema-validated before return.

    Args:
        time_range: Lookback window from the calling threat-intel skill (e.g. "7d").
            Informational only — AbuseIPDB always returns the current blacklist,
            not a historical window. Recorded in the result for the Coverage Ledger.
        feed_types: Accepted for interface compatibility; ignored (AbuseIPDB exposes
            a single blacklist endpoint).

    Returns:
        dict with keys: iocs, source, tier, retrieved_at, record_count,
        latency_ms, feed_types_fetched, partial_failure, coverage_ledger_entry.

    Usage with the threat-intel skill:
        1. Call this tool; receive iocs.
        2. Pass iocs as context to the skill invocation.
        3. Set skill_input.feed_integrations = [{"name": "AbuseIPDB", "tier": 3,
           "access_level": "free"}], with the status this tool gives
           in coverage_ledger_entry: consulted, partial or unverified.
    """
    try:
        result = await _within(_abuseipdb.fetch(time_range=time_range, feed_types=feed_types))
    except ValueError as exc:
        raise CallerError(str(exc)) from exc
    except (CredentialError, KeyError) as exc:
        logger.warning("AbuseIPDB credential error: %s", type(exc).__name__)
        return _degraded_tool_result(
            "AbuseIPDB",
            _abuseipdb.tier,
            ["blacklist"],
            _credential_reason(exc, "AbuseIPDB credential not configured. Set ABUSEIPDB_API_KEY."),
        )
    except Exception as exc:
        logger.warning("AbuseIPDB upstream fetch failed: %s", type(exc).__name__)
        return _degraded_tool_result(
            "AbuseIPDB", _abuseipdb.tier, ["blacklist"], f"upstream fetch failed: {safe_reason(exc)}"
        )

    deduped = finalize_iocs(result.iocs)

    status = "consulted"
    if result.partial_failure:
        status = "partial" if deduped else "unverified"
    return {
        "iocs": deduped,
        "source": result.source,
        "tier": result.tier,
        "retrieved_at": result.retrieved_at,
        "record_count": len(deduped),
        "latency_ms": result.latency_ms,
        "feed_types_fetched": result.feed_types_fetched,
        "partial_failure": result.partial_failure,
        "coverage_ledger_entry": {
            "tier": _abuseipdb.tier,
            "source": "AbuseIPDB",
            "status": status,
        },
    }


@mcp.tool()
async def virustotal_enrich_iocs(
    indicators: list[str],
    indicator_type: str = "ip",
) -> dict[str, Any]:
    """Look up indicators you already hold and return VirusTotal's verdict.

    **This is enrichment, not a feed.** It does not discover indicators, so it
    is absent from fetch_all_iocs by design. Give it indicators gathered from
    the feed tools and it returns each one's detection counts, community
    reputation and (for IPs) network ownership.

    It replaced a bulk-feed tool that called an endpoint which does not exist
    and had never returned a single indicator (#203). This account holds a
    public API key -- 4 lookups/min, 500/day -- and per-indicator lookup is
    what that key can actually do.

    **Credential required**: VIRUSTOTAL_API_KEY.

    Args:
        indicators: Values to look up. At most 50 per call; a longer list is
            REJECTED rather than truncated, so a caller is never handed a
            partial answer it believes is complete.
        indicator_type: "ip" or "domain".

    Returns:
        dict with keys: enrichments, source, tier, retrieved_at, record_count,
        latency_ms, looked_up, failed.

    Cost warning:
        Requests are serialised with a 15-second gap to respect 4 lookups/min,
        so 20 indicators takes about 5 minutes. Enrich the highest-priority
        indicators, not everything a feed returned.

    Usage with the threat-intel skill:
        1. Gather indicators via fetch_all_iocs.
        2. Enrich the top N by priority with this tool.
        3. Fold the verdicts into the report as corroboration. VirusTotal is
           consulted here as an ENRICHMENT source, not a feed, so record it in
           skill_input.feed_integrations only for the indicators actually
           looked up -- claiming feed-wide coverage from a sample of lookups
           would inflate the badge (R4).
    """
    try:
        return await _within(
            _virustotal.enrich(indicators, indicator_type=indicator_type),
            # Paced at one lookup every 15 seconds by design, so the limit grows
            # with the list: the pause and a few seconds for each answer.
            extra=len(indicators) * (VT_SECONDS_PER_LOOKUP + 5.0),
        )
    except ValueError as exc:
        raise CallerError(str(exc)) from exc
    except (CredentialError, KeyError) as exc:
        logger.warning("VirusTotal credential error: %s", type(exc).__name__)
        return {
            "enrichments": [],
            "source": "VirusTotal",
            "tier": _virustotal.tier,
            "retrieved_at": "",
            "record_count": 0,
            "latency_ms": 0.0,
            "looked_up": [],
            "failed": list(indicators),
            "error": _credential_reason(exc, "VirusTotal credential not configured. Set VIRUSTOTAL_API_KEY."),
        }
    except Exception as exc:
        logger.warning("VirusTotal enrichment failed: %s", type(exc).__name__)
        return {
            "enrichments": [],
            "source": "VirusTotal",
            "tier": _virustotal.tier,
            "retrieved_at": "",
            "record_count": 0,
            "latency_ms": 0.0,
            "looked_up": [],
            "failed": list(indicators),
            "error": f"upstream lookup failed: {safe_reason(exc)}",
        }


@mcp.tool()
async def epss_enrich_cves(
    cves: list[str],
    date: str | None = None,
) -> dict[str, Any]:
    """Rank CVEs you already hold by EPSS exploitation probability (Tier 1).

    **This is enrichment, not a feed.** It discovers nothing, so it is absent
    from fetch_all_cves by design. Give it CVE ids gathered from the CVE feed
    tools and it returns FIRST.org's published probability that each will be
    exploited in the wild within 30 days. **No credential required.**

    Use it to triage what the feeds return. CISA KEV says "already exploited"
    and NVD says "severe"; neither ranks the rest, and a weekly NVD window is
    routinely hundreds of CVSS-9+ CVEs with no known exploitation.

    Args:
        cves: CVE ids, e.g. ["CVE-2021-44228"]. One request per 100.
        date: Optional YYYY-MM-DD for a historical score (data from 2021-04-14).

    Returns:
        dict with keys: enrichments, source, tier, retrieved_at, record_count,
        latency_ms, scored, not_scored. Each enrichment carries cve, epss
        (0-1), percentile, priority (high/medium/low) and scored_on.

        `not_scored` is NOT a failure list: EPSS only scores CVEs published in
        NVD, so a reserved or brand-new id legitimately has no score.
    """
    try:
        result = await _within(_epss.enrich(cves, date=date))
    except ValueError as exc:
        raise CallerError(str(exc)) from exc
    except Exception as exc:
        logger.warning("EPSS upstream lookup failed: %s", type(exc).__name__)
        return {
            "enrichments": [],
            "source": "EPSS",
            "tier": _epss.tier,
            "retrieved_at": "",
            "record_count": 0,
            "latency_ms": 0.0,
            "scored": [],
            "not_scored": [],
            "error": f"upstream lookup failed: {safe_reason(exc)}",
        }
    return result


@mcp.tool()
async def osv_enrich_cves(cves: list[str]) -> dict[str, Any]:
    """Find which open-source packages a CVE affects, and what fixes it (Tier 1).

    **This is enrichment, not a feed.** OSV's API is keyed by package or
    vulnerability id and has no time-windowed endpoint, so it cannot discover a
    weekly CVE set and is absent from fetch_all_cves. **No credential required.**

    Give it CVE ids from the CVE feed tools and it returns OSV.dev's record for
    each: affected ecosystems and package names, the versions that fix them,
    severity, aliases and upstream advisories — aggregated from GHSA, PyPA, Go,
    RustSec and the distro trackers.

    Args:
        cves: CVE ids, e.g. ["CVE-2021-44228"]. Capped at 200 per call.

    Returns:
        dict with keys: enrichments, source, tier, retrieved_at, record_count,
        latency_ms, found, not_found, failed.

        `not_found` is NOT a failure list: OSV covers open-source ecosystems, so
        a CVE in proprietary software legitimately has no record.
    """
    try:
        # One request after another, up to four for each CVE (its record, then
        # up to three aliases), so the limit grows with the list.
        result = await _within(_osv.enrich(cves), extra=len(cves) * 3.0)
    except ValueError as exc:
        raise CallerError(str(exc)) from exc
    except Exception as exc:
        logger.warning("OSV upstream lookup failed: %s", type(exc).__name__)
        return {
            "enrichments": [],
            "source": "OSV",
            "tier": _osv.tier,
            "retrieved_at": "",
            "record_count": 0,
            "latency_ms": 0.0,
            "found": [],
            "not_found": [],
            "failed": list(cves),
            "error": f"upstream lookup failed: {safe_reason(exc)}",
        }
    return result


@mcp.tool()
async def otx_fetch_iocs(
    time_range: str = "7d",
    feed_types: list[str] | None = None,
) -> dict[str, Any]:
    """Fetch threat indicators from AlienVault OTX subscribed pulses (Tier 3 aggregator).

    Retrieves indicators from pulses modified within the given time_range,
    returning ioc_network objects in the threat-intel output.schema.json shape.
    De-duplicated and schema-validated before return.

    Args:
        time_range: Lookback window, e.g. "24h", "7d", "3w" or "6mo". OTX is
            queried with modified_since = now - time_range; more pulses than
            the page limit reads are reported in partial_failure.
        feed_types: Accepted for interface compatibility; OTX does not segment
            by feed type. Pass None or omit.

    Returns:
        dict with keys: iocs, source, tier, retrieved_at, record_count,
        latency_ms, feed_types_fetched, partial_failure, coverage_ledger_entry.

    Usage with the threat-intel skill:
        1. Call this tool; receive iocs.
        2. Pass iocs as context to the skill invocation.
        3. Set skill_input.feed_integrations = [{"name": "AlienVault OTX", "tier": 3,
           "access_level": "free"}], with the status this tool gives
           in coverage_ledger_entry: consulted, partial or unverified.
    """
    try:
        result = await _within(_otx.fetch(time_range=time_range, feed_types=feed_types))
    except (CredentialError, KeyError) as exc:
        logger.warning("OTX credential error: %s", type(exc).__name__)
        return _degraded_tool_result(
            "AlienVault OTX",
            _otx.tier,
            ["subscribed"],
            _credential_reason(exc, "OTX credentials not configured. Set OTX_API_KEY environment variable."),
        )
    except ValueError as exc:
        raise CallerError(str(exc)) from exc
    except Exception as exc:
        logger.warning("OTX upstream fetch failed: %s", type(exc).__name__)
        return _degraded_tool_result(
            "AlienVault OTX",
            _otx.tier,
            ["subscribed"],
            f"upstream fetch failed: {safe_reason(exc)}",
        )

    deduped = finalize_iocs(result.iocs)

    status = "consulted"
    if result.partial_failure:
        status = "partial" if deduped else "unverified"

    return {
        "iocs": deduped,
        "source": result.source,
        "tier": result.tier,
        "retrieved_at": result.retrieved_at,
        "record_count": len(deduped),
        "latency_ms": result.latency_ms,
        "feed_types_fetched": result.feed_types_fetched,
        "partial_failure": result.partial_failure,
        "coverage_ledger_entry": {
            "tier": _otx.tier,
            "source": "AlienVault OTX",
            "status": status,
        },
    }


@mcp.tool()
async def shodan_fetch_iocs(
    time_range: str = "7d",
    feed_types: list[str] | None = None,
) -> dict[str, Any]:
    """Fetch malware C2 / infrastructure detections from Shodan (Tier 3 CTI).

    Queries Shodan's documented search API for hosts flagged by its Malware
    Hunter crawlers (category:malware) and returns ioc_network objects in the
    threat-intel output.schema.json shape. De-duplicated and schema-validated
    before return. Detections are crawler heuristics, so IOCs carry
    action=alert (investigate, don't auto-block).

    Requires a Shodan membership/API plan with query credits. Set
    SHODAN_API_KEY (env-var mode) or Vault path ``shodan/api_key``.

    Args:
        time_range: Lookback window from the calling threat-intel skill (e.g.
            "7d"). Informational only — Shodan search reflects the crawlers'
            current view; each IOC's last_seen carries the crawl timestamp.
        feed_types: Feed types to fetch. Defaults to all available types.
            Available: malware_c2.

    Returns:
        dict with keys: iocs, source, tier, retrieved_at, record_count,
        latency_ms, feed_types_fetched, partial_failure, coverage_ledger_entry.

    Usage with the threat-intel skill:
        1. Call this tool; receive iocs.
        2. Pass iocs as context to the skill invocation.
        3. Set skill_input.feed_integrations = [{"name": "Shodan", "tier": 3,
           "access_level": "premium"}], with the status this tool gives
           in coverage_ledger_entry: consulted, partial or unverified.
    """
    try:
        result = await _within(_shodan.fetch(time_range=time_range, feed_types=feed_types))
    except (CredentialError, KeyError) as exc:
        logger.warning("Shodan credential error: %s", type(exc).__name__)
        return _degraded_tool_result(
            "Shodan",
            _shodan.tier,
            feed_types or list(SHODAN_FEED_TYPES.keys()),
            _credential_reason(exc, "Shodan credential not configured. Set SHODAN_API_KEY."),
        )
    except ValueError as exc:
        raise CallerError(str(exc)) from exc
    except Exception as exc:
        logger.warning("Shodan upstream fetch failed: %s", type(exc).__name__)
        return _degraded_tool_result(
            "Shodan",
            _shodan.tier,
            feed_types or list(SHODAN_FEED_TYPES.keys()),
            f"upstream fetch failed: {safe_reason(exc)}",
        )

    deduped = finalize_iocs(result.iocs)

    status = "consulted"
    if result.partial_failure:
        status = "partial" if deduped else "unverified"

    return {
        "iocs": deduped,
        "source": result.source,
        "tier": result.tier,
        "retrieved_at": result.retrieved_at,
        "record_count": len(deduped),
        "latency_ms": result.latency_ms,
        "feed_types_fetched": result.feed_types_fetched,
        "partial_failure": result.partial_failure,
        "coverage_ledger_entry": {
            "tier": _shodan.tier,
            "source": "Shodan",
            "status": status,
        },
    }


@mcp.tool()
async def greynoise_fetch_iocs(
    time_range: str = "7d",
    feed_types: list[str] | None = None,
) -> dict[str, Any]:
    """Fetch GreyNoise malicious-scanner IPs (Tier 3 CTI).

    Runs a GNQL ``classification:malicious`` search and returns the confirmed-
    malicious internet scanners/attackers as ioc_network objects in the
    threat-intel output.schema.json shape. De-duplicated and schema-validated
    before return. GreyNoise's "malicious" is its own high-confidence verdict,
    so IOCs carry confidence=High and action=block.

    Requires a GreyNoise Enterprise/GNQL subscription. Set GREYNOISE_API_KEY
    (env-var mode) or the Vault path ``greynoise/api_key``.

    Args:
        time_range: Lookback window (e.g. "24h", "7d", "3w", "6mo"); folded into
            the GNQL query as a last_seen filter. Fewer than 24 hours are widened
            to 24, GreyNoise's minimum on a standard plan. The page limit makes
            the result a sample, which partial_failure says.
        feed_types: Feed types to fetch. Defaults to all available types.
            Available: malicious_scanners.

    Returns:
        dict with keys: iocs, source, tier, retrieved_at, record_count,
        latency_ms, feed_types_fetched, partial_failure, coverage_ledger_entry.

    Usage with the threat-intel skill:
        1. Call this tool; receive iocs.
        2. Pass iocs as context to the skill invocation.
        3. Set skill_input.feed_integrations = [{"name": "GreyNoise", "tier": 3,
           "access_level": "enterprise"}], with the status this tool gives
           in coverage_ledger_entry: consulted, partial or unverified.
    """
    try:
        result = await _within(_greynoise.fetch(time_range=time_range, feed_types=feed_types))
    except (CredentialError, KeyError) as exc:
        logger.warning("GreyNoise credential error: %s", type(exc).__name__)
        return _degraded_tool_result(
            "GreyNoise",
            _greynoise.tier,
            feed_types or list(GREYNOISE_FEED_TYPES.keys()),
            _credential_reason(exc, "GreyNoise credential not configured. Set GREYNOISE_API_KEY."),
        )
    except ValueError as exc:
        raise CallerError(str(exc)) from exc
    except Exception as exc:
        logger.warning("GreyNoise upstream fetch failed: %s", type(exc).__name__)
        return _degraded_tool_result(
            "GreyNoise",
            _greynoise.tier,
            feed_types or list(GREYNOISE_FEED_TYPES.keys()),
            f"upstream fetch failed: {safe_reason(exc)}",
        )

    deduped = finalize_iocs(result.iocs)

    status = "consulted"
    if result.partial_failure:
        status = "partial" if deduped else "unverified"

    return {
        "iocs": deduped,
        "source": result.source,
        "tier": result.tier,
        "retrieved_at": result.retrieved_at,
        "record_count": len(deduped),
        "latency_ms": result.latency_ms,
        "feed_types_fetched": result.feed_types_fetched,
        "partial_failure": result.partial_failure,
        "coverage_ledger_entry": {
            "tier": _greynoise.tier,
            "source": "GreyNoise",
            "status": status,
        },
    }


@mcp.tool()
async def anyrun_fetch_iocs(
    time_range: str = "7d",
    feed_types: list[str] | None = None,
) -> dict[str, Any]:
    """Fetch ANY.RUN TAXII/STIX malicious network indicators (Tier 9 CTI).

    Returns ioc_network objects in the threat-intel output.schema.json shape,
    de-duplicated and schema-validated before return.
    Requires an ANY.RUN TI subscription. Set ANYRUN_API_KEY (the full
    Authorization value). Feed types: ip, domain, url.

    Returns:
        dict with keys: iocs, source, tier, retrieved_at, record_count,
        latency_ms, feed_types_fetched, partial_failure, coverage_ledger_entry.
    """
    try:
        result = await _within(_anyrun.fetch(time_range=time_range, feed_types=feed_types))
    except (CredentialError, KeyError) as exc:
        logger.warning("ANY.RUN credential error: %s", type(exc).__name__)
        return _degraded_tool_result(
            "ANY.RUN", _anyrun.tier, feed_types or list(ANYRUN_FEED_TYPES.keys()),
            _credential_reason(exc, "ANY.RUN credential not configured. Set ANYRUN_API_KEY."),
        )
    except ValueError as exc:
        raise CallerError(str(exc)) from exc
    except Exception as exc:
        logger.warning("ANY.RUN upstream fetch failed: %s", type(exc).__name__)
        return _degraded_tool_result(
            "ANY.RUN", _anyrun.tier, feed_types or list(ANYRUN_FEED_TYPES.keys()),
            f"upstream fetch failed: {safe_reason(exc)}",
        )

    deduped = finalize_iocs(result.iocs)
    status = "consulted"
    if result.partial_failure:
        status = "partial" if deduped else "unverified"
    return {
        "iocs": deduped,
        "source": result.source,
        "tier": result.tier,
        "retrieved_at": result.retrieved_at,
        "record_count": len(deduped),
        "latency_ms": result.latency_ms,
        "feed_types_fetched": result.feed_types_fetched,
        "partial_failure": result.partial_failure,
        "coverage_ledger_entry": {"tier": _anyrun.tier, "source": "ANY.RUN", "status": status},
    }


@mcp.tool()
async def intel471_fetch_iocs(
    time_range: str = "7d",
    feed_types: list[str] | None = None,
) -> dict[str, Any]:
    """Fetch Intel 471 malware network indicators (Tier 7 dark-web intelligence).

    Returns ioc_network objects in the threat-intel output.schema.json shape,
    de-duplicated and schema-validated before return.
    Requires an Intel 471 subscription. Set INTEL471_EMAIL + INTEL471_API_KEY
    (HTTP Basic). Maps IP and URL indicators; file hashes are skipped.

    Args:
        time_range: Lookback window (e.g. "24h", "7d", "3w", "6mo"), sent as the
            start time of the indicators' last update. More indicators than the
            page limit reads are reported in partial_failure.
        feed_types: Feed types to fetch. Defaults to all available types.
            Available: malware_indicators.

    Returns:
        dict with keys: iocs, source, tier, retrieved_at, record_count,
        latency_ms, feed_types_fetched, partial_failure, coverage_ledger_entry.
    """
    try:
        result = await _within(_intel471.fetch(time_range=time_range, feed_types=feed_types))
    except (CredentialError, KeyError) as exc:
        logger.warning("Intel 471 credential error: %s", type(exc).__name__)
        return _degraded_tool_result(
            "Intel 471", _intel471.tier, feed_types or list(INTEL471_FEED_TYPES.keys()),
            _credential_reason(exc, "Intel 471 credentials not configured. Set INTEL471_EMAIL and INTEL471_API_KEY."),
        )
    except ValueError as exc:
        raise CallerError(str(exc)) from exc
    except Exception as exc:
        logger.warning("Intel 471 upstream fetch failed: %s", type(exc).__name__)
        return _degraded_tool_result(
            "Intel 471", _intel471.tier, feed_types or list(INTEL471_FEED_TYPES.keys()),
            f"upstream fetch failed: {safe_reason(exc)}",
        )

    deduped = finalize_iocs(result.iocs)
    status = "consulted"
    if result.partial_failure:
        status = "partial" if deduped else "unverified"
    return {
        "iocs": deduped,
        "source": result.source,
        "tier": result.tier,
        "retrieved_at": result.retrieved_at,
        "record_count": len(deduped),
        "latency_ms": result.latency_ms,
        "feed_types_fetched": result.feed_types_fetched,
        "partial_failure": result.partial_failure,
        "coverage_ledger_entry": {"tier": _intel471.tier, "source": "Intel 471", "status": status},
    }


@mcp.tool()
async def censys_fetch_iocs(
    time_range: str = "7d",
    feed_types: list[str] | None = None,
) -> dict[str, Any]:
    """Fetch Censys malware/C2-labelled infrastructure hosts (Tier 3 CTI).

    Returns ioc_network objects in the threat-intel output.schema.json shape,
    de-duplicated and schema-validated before return.
    Requires a Censys subscription. Set CENSYS_API_ID + CENSYS_API_SECRET.
    Detections are attack-surface observations, so IOCs carry action=alert.

    Returns:
        dict with keys: iocs, source, tier, retrieved_at, record_count,
        latency_ms, feed_types_fetched, partial_failure, coverage_ledger_entry.
    """
    try:
        result = await _within(_censys.fetch(time_range=time_range, feed_types=feed_types))
    except (CredentialError, KeyError) as exc:
        logger.warning("Censys credential error: %s", type(exc).__name__)
        return _degraded_tool_result(
            "Censys", _censys.tier, feed_types or list(CENSYS_FEED_TYPES.keys()),
            _credential_reason(exc, "Censys credentials not configured. Set CENSYS_API_ID and CENSYS_API_SECRET."),
        )
    except ValueError as exc:
        raise CallerError(str(exc)) from exc
    except Exception as exc:
        logger.warning("Censys upstream fetch failed: %s", type(exc).__name__)
        return _degraded_tool_result(
            "Censys", _censys.tier, feed_types or list(CENSYS_FEED_TYPES.keys()),
            f"upstream fetch failed: {safe_reason(exc)}",
        )

    deduped = finalize_iocs(result.iocs)
    status = "consulted"
    if result.partial_failure:
        status = "partial" if deduped else "unverified"
    return {
        "iocs": deduped,
        "source": result.source,
        "tier": result.tier,
        "retrieved_at": result.retrieved_at,
        "record_count": len(deduped),
        "latency_ms": result.latency_ms,
        "feed_types_fetched": result.feed_types_fetched,
        "partial_failure": result.partial_failure,
        "coverage_ledger_entry": {"tier": _censys.tier, "source": "Censys", "status": status},
    }


@mcp.tool()
async def threatfox_fetch_iocs(
    time_range: str = "7d",
    feed_types: list[str] | None = None,
) -> dict[str, Any]:
    """Fetch ThreatFox network IOCs via its authenticated JSON API (Tier 9).

    Requires configured ABUSECH_AUTH_KEY and applicable abuse.ch access rights.
    Configuration is optional: unavailable credentials produce unverified coverage.
    Network indicators only; hashes excluded. Schema validation and deduplication
    follow normalization. The action field is advisory, not automatic enforcement.

    Args:
        time_range: Positive integer with m/h/d/w/mo units. Filter on UTC first_seen;
            API lookback capped at 7 days, with longer requests marked partial.
        feed_types: Available: recent_iocs.

    Returns:
        Normalized indicators and honest Coverage Ledger status. Cached responses
        preserve their original retrieval time. No authenticated live verification
        is implied merely by credential configuration.
    """
    try:
        result = await _within(_threatfox.fetch(time_range=time_range, feed_types=feed_types))
    except ValueError as exc:
        raise CallerError(str(exc)) from exc
    except ThreatFoxAPIStatusError as exc:
        return _degraded_tool_result(
            "ThreatFox", _threatfox.tier,
            feed_types or list(THREATFOX_FEED_TYPES.keys()), str(exc),
        )
    except CredentialError as exc:
        return _degraded_tool_result(
            "ThreatFox", _threatfox.tier,
            feed_types or list(THREATFOX_FEED_TYPES.keys()),
            _credential_reason(exc, "ABUSECH_AUTH_KEY missing or credential provider unavailable"),
        )
    except Exception as exc:
        logger.warning("ThreatFox upstream fetch failed: %s", type(exc).__name__)
        return _degraded_tool_result(
            "ThreatFox",
            _threatfox.tier,
            feed_types or list(THREATFOX_FEED_TYPES.keys()),
            f"upstream fetch failed: {safe_reason(exc)}",
        )

    deduped = finalize_iocs(result.iocs)
    status = "consulted"
    if result.partial_failure:
        status = "partial" if deduped else "unverified"
    return {
        "iocs": deduped,
        "source": result.source,
        "tier": result.tier,
        "retrieved_at": result.retrieved_at,
        "record_count": len(deduped),
        "latency_ms": result.latency_ms,
        "feed_types_fetched": result.feed_types_fetched,
        "partial_failure": result.partial_failure,
        "coverage_ledger_entry": {
            "tier": _threatfox.tier,
            "source": "ThreatFox",
            "status": status,
        },
    }


@mcp.tool()
async def openphish_fetch_iocs(
    time_range: str = "7d",
    feed_types: list[str] | None = None,
) -> dict[str, Any]:
    """Fetch phishing URLs from the free OpenPhish Community feed (Tier 6 CTI).

    The 300 most recent confirmed phishing URLs, refreshed by OpenPhish every 12
    hours. Returns ioc_network objects (type URL, action=block) in the
    threat-intel output.schema.json shape, de-duplicated and schema-validated
    before return. **No credential required** — this is a public feed.

    Licence note: the Community feed is **non-commercial use only**
    (https://openphish.com/terms.html). Indicators are emitted TLP:GREEN rather
    than WHITE for that reason — do not redistribute them as unrestricted.

    Args:
        time_range: Lookback window; informational only (the feed is a fixed
            "most recent 300" window). Recorded for the Coverage Ledger.
        feed_types: Defaults to all available. Available: phishing_urls.

    Returns:
        dict with keys: iocs, source, tier, retrieved_at, record_count,
        latency_ms, feed_types_fetched, partial_failure, coverage_ledger_entry.

    Usage with the threat-intel skill:
        1. Call this tool; receive iocs.
        2. Pass iocs as context to the skill invocation.
        3. Set skill_input.feed_integrations = [{"name": "OpenPhish", "tier": 6,
           "access_level": "free"}], with the status this tool gives
           in coverage_ledger_entry: consulted, partial or unverified.
    """
    try:
        result = await _within(_openphish.fetch(time_range=time_range, feed_types=feed_types))
    except ValueError as exc:
        raise CallerError(str(exc)) from exc
    except Exception as exc:
        logger.warning("OpenPhish upstream fetch failed: %s", type(exc).__name__)
        return _degraded_tool_result(
            "OpenPhish",
            _openphish.tier,
            feed_types or list(OPENPHISH_FEED_TYPES),
            f"upstream fetch failed: {safe_reason(exc)}",
        )

    deduped = finalize_iocs(result.iocs)
    status = "consulted"
    if result.partial_failure:
        status = "partial" if deduped else "unverified"
    return {
        "iocs": deduped,
        "source": result.source,
        "tier": result.tier,
        "retrieved_at": result.retrieved_at,
        "record_count": len(deduped),
        "latency_ms": result.latency_ms,
        "feed_types_fetched": result.feed_types_fetched,
        "partial_failure": result.partial_failure,
        "coverage_ledger_entry": {
            "tier": _openphish.tier,
            "source": "OpenPhish",
            "status": status,
        },
    }


@mcp.tool()
async def urlhaus_fetch_iocs(
    time_range: str = "7d",
    feed_types: list[str] | None = None,
) -> dict[str, Any]:
    """Fetch recently submitted malware-distribution URLs from URLhaus (Tier 9, abuse.ch).

    Returns ioc_network objects (type URL) in the threat-intel
    output.schema.json shape, de-duplicated and schema-validated. **Requires
    the shared `ABUSECH_AUTH_KEY`** — abuse.ch made authentication mandatory
    on its APIs in June 2025. Live URLs come back `action: block`; offline
    ones are real history and come back `action: alert` at lower confidence.

    Args:
        time_range: Lookback window; informational only (the feed is a fixed
            current window). Recorded for the Coverage Ledger.
        feed_types: Defaults to all available.

    Returns:
        dict with keys: iocs, source, tier, retrieved_at, record_count,
        latency_ms, feed_types_fetched, partial_failure, coverage_ledger_entry.
    """
    try:
        result = await _within(_urlhaus.fetch(time_range=time_range, feed_types=feed_types))
    except (CredentialError, KeyError) as exc:
        logger.warning("URLhaus credential error: %s", type(exc).__name__)
        return _degraded_tool_result(
            "URLhaus",
            _urlhaus.tier,
            feed_types or list(URLHAUS_FEED_TYPES),
            _credential_reason(exc, "URLhaus credential not configured. Set ABUSECH_AUTH_KEY."),
        )
    except ValueError as exc:
        raise CallerError(str(exc)) from exc
    except Exception as exc:
        logger.warning("URLhaus upstream fetch failed: %s", type(exc).__name__)
        return _degraded_tool_result(
            "URLhaus",
            _urlhaus.tier,
            feed_types or list(URLHAUS_FEED_TYPES),
            f"upstream fetch failed: {safe_reason(exc)}",
        )

    deduped = finalize_iocs(result.iocs)
    status = "consulted"
    if result.partial_failure:
        status = "partial" if deduped else "unverified"
    return {
        "iocs": deduped,
        "source": result.source,
        "tier": result.tier,
        "retrieved_at": result.retrieved_at,
        "record_count": len(deduped),
        "latency_ms": result.latency_ms,
        "feed_types_fetched": result.feed_types_fetched,
        "partial_failure": result.partial_failure,
        "coverage_ledger_entry": {
            "tier": _urlhaus.tier,
            "source": "URLhaus",
            "status": status,
        },
    }


@mcp.tool()
async def feodo_fetch_iocs(
    time_range: str = "7d",
    feed_types: list[str] | None = None,
) -> dict[str, Any]:
    """Fetch confirmed botnet C2 IPs from Feodo Tracker (Tier 9, abuse.ch).

    Every entry is a *confirmed* command-and-control server for a named
    malware family (Emotet, QakBot, Dridex, TrickBot), not a heuristic
    detection — the highest-confidence IOC class abuse.ch publishes.
    Returns ioc_network objects (IPv4/IPv6, `action: block`) with the C2
    port and malware family attached. The shared `ABUSECH_AUTH_KEY` is sent
    when configured but is **not required** for this download path.

    Args:
        time_range: Lookback window; informational only (the feed is a fixed
            current window). Recorded for the Coverage Ledger.
        feed_types: Defaults to all available.

    Returns:
        dict with keys: iocs, source, tier, retrieved_at, record_count,
        latency_ms, feed_types_fetched, partial_failure, coverage_ledger_entry.
    """
    try:
        result = await _within(_feodo.fetch(time_range=time_range, feed_types=feed_types))
    except (CredentialError, KeyError) as exc:
        # Only a provider *failure* or a key that cannot be sent reaches here: a
        # missing key falls back to none inside the adapter.
        logger.warning("Feodo Tracker credential error: %s", type(exc).__name__)
        return _degraded_tool_result(
            "Feodo Tracker",
            _feodo.tier,
            feed_types or list(FEODO_FEED_TYPES),
            _credential_reason(exc, "Feodo Tracker credential provider unavailable"),
        )
    except ValueError as exc:
        raise CallerError(str(exc)) from exc
    except Exception as exc:
        logger.warning("Feodo Tracker upstream fetch failed: %s", type(exc).__name__)
        return _degraded_tool_result(
            "Feodo Tracker",
            _feodo.tier,
            feed_types or list(FEODO_FEED_TYPES),
            f"upstream fetch failed: {safe_reason(exc)}",
        )

    deduped = finalize_iocs(result.iocs)
    status = "consulted"
    if result.partial_failure:
        status = "partial" if deduped else "unverified"
    return {
        "iocs": deduped,
        "source": result.source,
        "tier": result.tier,
        "retrieved_at": result.retrieved_at,
        "record_count": len(deduped),
        "latency_ms": result.latency_ms,
        "feed_types_fetched": result.feed_types_fetched,
        "partial_failure": result.partial_failure,
        "coverage_ledger_entry": {
            "tier": _feodo.tier,
            "source": "Feodo Tracker",
            "status": status,
        },
    }


@mcp.tool()
async def pulsedive_fetch_iocs(
    time_range: str = "7d",
    feed_types: list[str] | None = None,
) -> dict[str, Any]:
    """Fetch high-risk community indicators from Pulsedive (Tier 3 CTI).

    Returns ioc_network objects (IPs, domains, URLs) in the threat-intel
    output.schema.json shape, de-duplicated and schema-validated. Requires
    `PULSEDIVE_API_KEY`.

    **One page per call, by design.** A free Pulsedive account allows 50
    requests/day, one of the smallest budgets here, so this makes
    exactly one request and says so in `partial_failure`. Never read the result
    as the whole of Pulsedive's high-risk set.

    Confidence follows Pulsedive's own risk scale; only live `high`/`critical`
    indicators come back `action: block`. A `retired` indicator is kept as
    history at `alert`, never as something to block.

    Args:
        time_range: Recorded for the Coverage Ledger; Explore returns current
            state and narrowing by date would cost extra requests.
        feed_types: Defaults to all available. Available: high_risk.

    Returns:
        dict with keys: iocs, source, tier, retrieved_at, record_count,
        latency_ms, feed_types_fetched, partial_failure, coverage_ledger_entry.
    """
    try:
        result = await _within(_pulsedive.fetch(time_range=time_range, feed_types=feed_types))
    except (CredentialError, KeyError) as exc:
        logger.warning("Pulsedive credential error: %s", type(exc).__name__)
        return _degraded_tool_result(
            "Pulsedive",
            _pulsedive.tier,
            feed_types or list(PULSEDIVE_FEED_TYPES),
            _credential_reason(exc, "Pulsedive credential not configured. Set PULSEDIVE_API_KEY."),
        )
    except ValueError as exc:
        raise CallerError(str(exc)) from exc
    except Exception as exc:
        logger.warning("Pulsedive upstream fetch failed: %s", type(exc).__name__)
        return _degraded_tool_result(
            "Pulsedive",
            _pulsedive.tier,
            feed_types or list(PULSEDIVE_FEED_TYPES),
            f"upstream fetch failed: {safe_reason(exc)}",
        )

    deduped = finalize_iocs(result.iocs)
    # Always `partial` at best, because the one-page cap is always reported:
    # a page of 100 is a sample, and fetch_all_iocs calls it one. Until
    # 2027-01-02 this tool said `consulted` of the same fetch.
    status = "consulted"
    if result.partial_failure:
        status = "partial" if deduped else "unverified"
    return {
        "iocs": deduped,
        "source": result.source,
        "tier": result.tier,
        "retrieved_at": result.retrieved_at,
        "record_count": len(deduped),
        "latency_ms": result.latency_ms,
        "feed_types_fetched": result.feed_types_fetched,
        "partial_failure": result.partial_failure,
        "coverage_ledger_entry": {
            "tier": _pulsedive.tier,
            "source": "Pulsedive",
            "status": status,
        },
    }


@mcp.tool()
async def fetch_all_iocs(time_range: str = "7d") -> dict[str, Any]:
    """Fetch and merge IOCs from ALL IOC feeds concurrently.

    Queries every IOC feed (Q-Feeds, AbuseIPDB, AlienVault OTX, Shodan,
    GreyNoise, ANY.RUN, Intel 471, Censys, ThreatFox, OpenPhish, URLhaus,
    Feodo Tracker, Pulsedive) and every indicator feed the operator added, at the
    same time; a feed without its credential degrades rather than being skipped. It
    schema-validates and deduplicates each source, then merges everything into a
    single deduplicated ioc_network array (cross-source duplicates collapse to the
    highest-confidence copy). Each source is guarded by its own circuit breaker and
    bounded backoff retry, so one slow or failing feed degrades to an "unverified"
    Coverage-Ledger entry instead of failing the whole call.

    Prefer this over calling each feed tool serially: a typical report touches
    many feeds, and concurrent fan-out keeps total latency near the slowest single
    feed rather than the sum.

    Args:
        time_range: Lookback window from the calling threat-intel skill (e.g. "7d").
            Forwarded to each adapter; feeds that only expose a current blocklist
            record it for the Coverage Ledger but return their live set.

    Returns:
        dict with keys: iocs (merged + deduplicated), record_count, retrieved_at,
        latency_ms, sources_consulted, sources_degraded, per_source (compact
        per-feed breakdown), and coverage_ledger (ready for Appendix A).

    Usage with the threat-intel skill:
        1. Call this tool once; receive the merged iocs and coverage_ledger.
        2. Pass iocs as context to the skill invocation.
        3. Set skill_input.feed_integrations from sources_consulted so the
           Coverage Ledger marks each consulted source correctly; a degraded
           source keeps the status given, "partial" or "unverified".
    """
    result = await fan_out([*_FEED_SOURCES, *_custom.ioc_sources], time_range=time_range)

    degraded = result["sources_degraded"]
    log_tool_call(
        "fetch_all_iocs",
        {"time_range": time_range},
        record_count=result["record_count"],
        latency_ms=result["latency_ms"],
        status="partial" if degraded else "ok",
        error=(
            f"degraded sources: {[d['source'] for d in degraded]}" if degraded else None
        ),
    )
    return _with_custom_errors(result)


@mcp.tool()
async def cisa_kev_fetch_cves(
    time_range: str = "7d",
    feed_types: list[str] | None = None,
) -> dict[str, Any]:
    """Fetch the CISA Known Exploited Vulnerabilities (KEV) catalog (Tier 1 gov).

    Returns vulnerability records (NOT ioc_network objects) keyed by CVE ID:
    every entry is a CVE with confirmed in-the-wild exploitation, carrying
    exploit_status=known_exploited plus the KEV due-date, required action, and
    ransomware-campaign flag. Sanitised, schema-validated, and de-duplicated by
    CVE ID before return. **No credential required** — public government feed.

    Args:
        time_range: Accepted for interface compatibility; the KEV catalog is a
            full standing list, not a time-windowed feed, so it is recorded for
            the Coverage Ledger but does not filter results.
        feed_types: Defaults to all available. Available: kev_catalog.

    Returns:
        dict with keys: vulns, source, tier, retrieved_at, record_count,
        latency_ms, feed_types_fetched, partial_failure, coverage_ledger_entry.

    Usage with the threat-intel skill:
        1. Call this tool; receive vulns.
        2. Pass vulns as context to the skill invocation (vulnerability section).
        3. Set skill_input.feed_integrations = [{"name": "CISA KEV", "tier": 1,
           "access_level": "free"}], with the status this tool gives
           in coverage_ledger_entry: consulted, partial or unverified.
    """
    try:
        result = await _within(_cisa_kev.fetch(time_range=time_range, feed_types=feed_types))
    except ValueError as exc:
        raise CallerError(str(exc)) from exc
    except Exception as exc:
        logger.warning("CISA KEV upstream fetch failed: %s", type(exc).__name__)
        return _degraded_vuln_result(
            "CISA KEV",
            1,
            feed_types or list(CISA_KEV_FEED_TYPES.keys()),
            f"upstream fetch failed: {safe_reason(exc)}",
        )

    finalized = finalize_vulns(result.vulns)
    status = "consulted"
    if result.partial_failure:
        status = "partial" if finalized else "unverified"
    return {
        "vulns": finalized,
        "source": result.source,
        "tier": result.tier,
        "retrieved_at": result.retrieved_at,
        "record_count": len(finalized),
        "latency_ms": result.latency_ms,
        "feed_types_fetched": result.feed_types_fetched,
        "partial_failure": result.partial_failure,
        "coverage_ledger_entry": {
            "tier": _cisa_kev.tier,
            "source": "CISA KEV",
            "status": status,
        },
    }


@mcp.tool()
async def vulncheck_fetch_cves(
    time_range: str = "7d",
    feed_types: list[str] | None = None,
) -> dict[str, Any]:
    """Fetch the VulnCheck KEV catalog (Tier 1 vulnerability database).

    Returns vulnerability records (NOT ioc_network objects) keyed by CVE ID.
    Every entry is reported as exploited in the wild, carrying
    exploit_status=known_exploited plus the URLs that reported the exploitation.
    Sanitised, schema-validated, and de-duplicated by CVE ID before return.

    Complements cisa_kev_fetch_cves rather than replacing it: VulnCheck's
    catalog is broader than the U.S. binding-directive list, and a CVE in both
    de-duplicates into one record naming both sources.

    **Credential required**: VULNCHECK_API_KEY (free community tier).

    Args:
        time_range: Accepted for interface compatibility; a KEV catalog is a
            full standing list, not a time-windowed feed, so it is recorded for
            the Coverage Ledger but does not filter results.
        feed_types: Defaults to all available. Available: kev_catalog.

    Returns:
        dict with keys: vulns, source, tier, retrieved_at, record_count,
        latency_ms, feed_types_fetched, partial_failure, coverage_ledger_entry.

    Usage with the threat-intel skill:
        1. Call this tool; receive vulns.
        2. Pass vulns as context to the skill invocation (vulnerability section).
        3. Set skill_input.feed_integrations = [{"name": "VulnCheck KEV",
           "tier": 1, "access_level": "free"}], with the status this tool gives
           in coverage_ledger_entry: consulted, partial or unverified.
    """
    try:
        result = await _within(_vulncheck.fetch(time_range=time_range, feed_types=feed_types))
    except ValueError as exc:
        raise CallerError(str(exc)) from exc
    except (CredentialError, KeyError) as exc:
        logger.warning("VulnCheck credential error: %s", type(exc).__name__)
        return _degraded_vuln_result(
            "VulnCheck KEV",
            1,
            feed_types or list(VULNCHECK_FEED_TYPES.keys()),
            _credential_reason(exc, "VulnCheck credential not configured. Set VULNCHECK_API_KEY."),
        )
    except Exception as exc:
        logger.warning("VulnCheck upstream fetch failed: %s", type(exc).__name__)
        return _degraded_vuln_result(
            "VulnCheck KEV",
            1,
            feed_types or list(VULNCHECK_FEED_TYPES.keys()),
            f"upstream fetch failed: {safe_reason(exc)}",
        )

    finalized = finalize_vulns(result.vulns)
    status = "consulted"
    if result.partial_failure:
        status = "partial" if finalized else "unverified"
    return {
        "vulns": finalized,
        "source": result.source,
        "tier": result.tier,
        "retrieved_at": result.retrieved_at,
        "record_count": len(finalized),
        "latency_ms": result.latency_ms,
        "feed_types_fetched": result.feed_types_fetched,
        "partial_failure": result.partial_failure,
        "coverage_ledger_entry": {
            "tier": _vulncheck.tier,
            "source": "VulnCheck KEV",
            "status": status,
        },
    }


@mcp.tool()
async def nvd_fetch_cves(
    time_range: str = "7d",
    feed_types: list[str] | None = None,
) -> dict[str, Any]:
    """Fetch recently-modified CVEs from the NIST NVD 2.0 API (Tier 1 gov).

    Returns vulnerability records (NOT ioc_network objects) keyed by CVE ID,
    enriched with CVSS base score/severity, CWEs, and references. Sanitised,
    schema-validated, and de-duplicated by CVE ID before return. **Credential is
    optional** — NVD serves the API unauthenticated at a lower rate limit; set
    NVD_API_KEY (or Vault path ``nvd/api_key``) for the higher limit.

    Args:
        time_range: Lookback window (e.g. "24h", "7d", "3w", "6mo") mapped to
            NVD's lastModStartDate/lastModEndDate, in whole days, rounded up. A
            window over NVD's 120-day maximum is cut to it, and one with more
            CVEs than the page limit reads is cut short; partial_failure says
            which.
        feed_types: Defaults to all available. Available: recent_cves.

    Returns:
        dict with keys: vulns, source, tier, retrieved_at, record_count,
        latency_ms, feed_types_fetched, partial_failure, coverage_ledger_entry.

    Usage with the threat-intel skill:
        1. Call this tool; receive vulns.
        2. Pass vulns as context to the skill invocation (vulnerability section).
        3. Set skill_input.feed_integrations = [{"name": "NVD", "tier": 1,
           "access_level": "free"}], with the status this tool gives
           in coverage_ledger_entry: consulted, partial or unverified.
    """
    try:
        result = await _within(_nvd.fetch(time_range=time_range, feed_types=feed_types))
    except (CredentialError, KeyError) as exc:
        # Only a provider *failure* (e.g. Vault outage) reaches here — a missing
        # key falls back to unauthenticated inside the adapter.
        logger.warning("NVD credential provider error: %s", type(exc).__name__)
        return _degraded_vuln_result(
            "NVD",
            1,
            feed_types or list(NVD_FEED_TYPES.keys()),
            _credential_reason(exc, "NVD credential provider unavailable"),
        )
    except ValueError as exc:
        raise CallerError(str(exc)) from exc
    except Exception as exc:
        logger.warning("NVD upstream fetch failed: %s", type(exc).__name__)
        return _degraded_vuln_result(
            "NVD",
            1,
            feed_types or list(NVD_FEED_TYPES.keys()),
            f"upstream fetch failed: {safe_reason(exc)}",
        )

    finalized = finalize_vulns(result.vulns)
    status = "consulted"
    if result.partial_failure:
        status = "partial" if finalized else "unverified"
    return {
        "vulns": finalized,
        "source": result.source,
        "tier": result.tier,
        "retrieved_at": result.retrieved_at,
        "record_count": len(finalized),
        "latency_ms": result.latency_ms,
        "feed_types_fetched": result.feed_types_fetched,
        "partial_failure": result.partial_failure,
        "coverage_ledger_entry": {
            "tier": _nvd.tier,
            "source": "NVD",
            "status": status,
        },
    }


@mcp.tool()
async def fetch_all_cves(time_range: str = "7d") -> dict[str, Any]:
    """Fetch and merge CVE records from ALL vulnerability feeds concurrently (Tier 1).

    Queries the CVE feeds (CISA KEV, NVD, VulnCheck KEV), and any the operator
    added, at the same time,
    sanitises/validates/deduplicates each source, then merges everything into a
    single set de-duplicated by CVE ID (a CVE present in more than one keeps the
    highest-CVSS copy and gains a corroborated-by tag plus KEV's
    exploit_status/due-date enrichment). Each source is guarded by its own
    circuit breaker and bounded backoff retry, so one slow or failing feed
    degrades to an "unverified" Coverage-Ledger entry instead of failing the
    whole call.

    This is the vulnerability counterpart to fetch_all_iocs — use it to populate
    the vulnerability/exposure section of a threat-intel report, then use
    fetch_all_iocs for network indicators.

    Args:
        time_range: Lookback window (e.g. "7d") forwarded to each feed; KEV
            returns its full standing catalog, NVD filters by last-modified.

    Returns:
        dict with keys: vulns (merged + deduplicated), record_count,
        retrieved_at, latency_ms, sources_consulted, sources_degraded,
        per_source, and coverage_ledger (ready for Appendix A).

    Usage with the threat-intel skill:
        1. Call this tool once; receive the merged vulns and coverage_ledger.
        2. Pass vulns as context to the skill invocation.
        3. Set skill_input.feed_integrations from sources_consulted so the
           Coverage Ledger marks each consulted source correctly; a degraded
           source keeps the status given, "partial" or "unverified".
    """
    result = await fan_out_vulns([*_VULN_SOURCES, *_custom.vuln_sources], time_range=time_range)

    degraded = result["sources_degraded"]
    log_tool_call(
        "fetch_all_cves",
        {"time_range": time_range},
        record_count=result["record_count"],
        latency_ms=result["latency_ms"],
        status="partial" if degraded else "ok",
        error=(
            f"degraded sources: {[d['source'] for d in degraded]}" if degraded else None
        ),
    )
    return _with_custom_errors(result)


@mcp.tool()
async def custom_fetch_feed(feed: str, time_range: str = "7d") -> dict[str, Any]:
    """Fetch one feed the operator added from their own API or subscription.

    fetch_all_iocs and fetch_all_cves already include these feeds; use this for
    one on its own. list_available_feeds shows what is set up, under custom_feeds.
    The operator chose the source and its tier: this project has not vetted either.

    Args:
        feed: The feed's id or name, from list_available_feeds.
        time_range: Lookback window (e.g. "24h", "7d", "3w", "6mo"). A feed whose
            sends_time_range is false returns its current list whatever is asked.

    Returns:
        dict with keys: iocs or vulns (by the feed's kind), record_count,
        retrieved_at, latency_ms, sources_consulted, sources_degraded,
        per_source, and coverage_ledger (ready for Appendix A).
    """
    try:
        source = _custom.source(feed)
        if "time" in source.adapter.cfg:
            parse_time_range(time_range)
    except ValueError as exc:
        raise CallerError(str(exc)) from exc
    if isinstance(source, VulnFeedSource):
        return await fan_out_vulns([source], time_range=time_range)
    return await fan_out([source], time_range=time_range)


@mcp.tool()
async def custom_enrich_indicators(feed: str, indicators: list[str]) -> dict[str, Any]:
    """Look up indicators you already hold in an API the operator added.

    Like virustotal_enrich_iocs, this discovers nothing, and each indicator is one
    request against the operator's quota: ask about the ones that matter most.
    Every indicator is sent to the vendor, so do not send internal names or
    addresses. IPs, domains, URLs, file hashes and CVE IDs are recognised; a
    lookup may take only some of them (indicator_types).

    Args:
        feed: The lookup's id or name, from list_available_feeds.
        indicators: Values to look up. The lookup's own limit applies, and
            not_looked_up names every indicator it did not reach.

    Returns:
        dict with keys: results (indicator, type, source, found, details),
        source, tier, retrieved_at, record_count, latency_ms, selected_from,
        not_looked_up, unsupported, partial_failure, coverage_ledger_entry.
        Record the source only for the indicators looked up (R4).
    """
    try:
        lookup = _custom.lookup(feed)
    except ValueError as exc:
        raise CallerError(str(exc)) from exc
    if not indicators:
        raise CallerError("indicators is empty")
    try:
        # The operator's own pace (delay_seconds) for each lookup it may make.
        asked = min(len(indicators), lookup.cfg.get("max_lookups", DEFAULT_MAX_LOOKUPS))
        result = await _within(
            lookup.lookup(indicators), extra=asked * (lookup.cfg.get("delay_seconds", 0) + 5.0)
        )
    except Exception as exc:
        # Every message these raise is written here, without vendor text or keys.
        known = isinstance(exc, (CredentialError, AccountLimitError, CustomFeedError, UpstreamFormatError))
        logger.warning("Custom lookup %s failed: %s", lookup.name, type(exc).__name__)
        result = {
            "results": [], "source": lookup.name, "tier": lookup.tier, "retrieved_at": "",
            "record_count": 0, "latency_ms": 0.0, "selected_from": len(indicators),
            "not_looked_up": list(indicators), "unsupported": [], "partial_failure": ["*"],
            "error": redact_url(str(exc)) if known else f"lookup failed: {safe_reason(exc)}",
        }
    status = "unverified" if not result["results"] else "partial" if result["partial_failure"] else "consulted"
    result["coverage_ledger_entry"] = {"tier": lookup.tier, "source": lookup.name, "status": status}
    return result


@mcp.tool()
async def list_available_feeds() -> dict[str, Any]:
    """List the threat intelligence feeds available in this MCP server instance.

    Returns each feed's name, tier, supported feed_types, whether credentials are
    currently configured, and an ``integration_status`` block (how and when the
    feed was last verified, and its known limitation). APIs the operator added are
    under ``custom_feeds``; ones left out for a mistake in their settings are named
    in ``custom_feed_errors``.
    """
    qfeeds_cred_ok = True
    try:
        _credentials.get("qfeeds", "api_key")
    except (KeyError, CredentialError):
        qfeeds_cred_ok = False

    # One key, three feeds: URLhaus and ThreatFox require it; Feodo Tracker
    # sends it when present and supports keyless downloads.
    abusech_cred_ok = True
    try:
        _credentials.get("abusech", "auth_key")
    except (KeyError, CredentialError):
        abusech_cred_ok = False

    pulsedive_cred_ok = True
    try:
        _credentials.get("pulsedive", "api_key")
    except (KeyError, CredentialError):
        pulsedive_cred_ok = False

    abuseipdb_cred_ok = True
    try:
        _credentials.get("abuseipdb", "api_key")
    except (KeyError, CredentialError):
        abuseipdb_cred_ok = False

    vt_cred_ok = True
    try:
        _credentials.get("virustotal", "api_key")
    except (KeyError, CredentialError):
        vt_cred_ok = False

    otx_cred_ok = True
    try:
        _credentials.get("otx", "api_key")
    except (KeyError, CredentialError):
        otx_cred_ok = False

    shodan_cred_ok = True
    try:
        _credentials.get("shodan", "api_key")
    except (KeyError, CredentialError):
        shodan_cred_ok = False

    greynoise_cred_ok = True
    try:
        _credentials.get("greynoise", "api_key")
    except (KeyError, CredentialError):
        greynoise_cred_ok = False

    anyrun_cred_ok = True
    try:
        _credentials.get("anyrun", "api_key")
    except (KeyError, CredentialError):
        anyrun_cred_ok = False

    intel471_cred_ok = True
    try:
        _credentials.get("intel471", "email")
        _credentials.get("intel471", "api_key")
    except (KeyError, CredentialError):
        intel471_cred_ok = False

    censys_cred_ok = True
    try:
        _credentials.get("censys", "api_id")
        _credentials.get("censys", "api_secret")
    except (KeyError, CredentialError):
        censys_cred_ok = False

    # NVD's API key is optional (unauthenticated access works at a lower rate
    # limit); report whether the higher-limit key is configured.
    nvd_cred_ok = True
    try:
        _credentials.get("nvd", "api_key")
    except (KeyError, CredentialError):
        nvd_cred_ok = False

    # VulnCheck's key is required, not optional: reported here so a caller can
    # see the feed exists but is unconfigured, rather than inferring it from a
    # degraded ledger entry after the fact.
    vulncheck_cred_ok = True
    try:
        _credentials.get("vulncheck", "api_key")
    except (KeyError, CredentialError):
        vulncheck_cred_ok = False

    result = {
        "feeds": [
            {
                "name": "Q-Feeds",
                "tier": _qfeeds.tier,
                "domain": "qfeeds.com",
                "description": "Real-time IP/domain CTI feeds, MITRE ATT&CK mapped, 2500+ sources",
                "feed_types": list(QFEEDS_FEED_TYPES.keys()),
                "credential_configured": qfeeds_cred_ok,
                "tool": "qfeeds_fetch_iocs",
            },
            {
                "name": "AbuseIPDB",
                "tier": _abuseipdb.tier,
                "domain": "abuseipdb.com",
                "description": "IP blacklist with crowd-sourced abuse reports; up to 10,000 IPs per request",
                "feed_types": ["blacklist"],
                "credential_configured": abuseipdb_cred_ok,
                "tool": "abuseipdb_fetch_blocklist",
            },
            {
                "name": "AlienVault OTX",
                "tier": _otx.tier,
                "domain": "otx.alienvault.com",
                "description": "Community and commercial threat pulses with IP, domain, and URL indicators",
                "feed_types": ["subscribed"],
                "credential_configured": otx_cred_ok,
                "tool": "otx_fetch_iocs",
            },
            {
                "name": "Shodan",
                "tier": _shodan.tier,
                "domain": "shodan.io",
                "description": "Malware Hunter C2/infrastructure detections via documented search API (category:malware)",
                "feed_types": list(SHODAN_FEED_TYPES.keys()),
                "credential_configured": shodan_cred_ok,
                "tool": "shodan_fetch_iocs",
            },
            {
                "name": "GreyNoise",
                "tier": _greynoise.tier,
                "domain": "greynoise.io",
                "description": "GNQL classification:malicious — confirmed-malicious internet scanners/attackers",
                "feed_types": list(GREYNOISE_FEED_TYPES.keys()),
                "credential_configured": greynoise_cred_ok,
                "tool": "greynoise_fetch_iocs",
            },
            {
                "name": "ANY.RUN",
                "tier": _anyrun.tier,
                "domain": "any.run",
                "description": "TAXII 2.1 STIX feed of sandbox-derived malicious IPs, domains, and URLs",
                "feed_types": list(ANYRUN_FEED_TYPES.keys()),
                "credential_configured": anyrun_cred_ok,
                "tool": "anyrun_fetch_iocs",
            },
            {
                "name": "Intel 471",
                "tier": _intel471.tier,
                "domain": "intel471.com",
                "description": "Titan malware indicators stream (IP + URL network indicators)",
                "feed_types": list(INTEL471_FEED_TYPES.keys()),
                "credential_configured": intel471_cred_ok,
                "tool": "intel471_fetch_iocs",
            },
            {
                "name": "Censys",
                "tier": _censys.tier,
                "domain": "censys.io",
                "description": "Search v2 hosts labelled malware/C2 (attack-surface observations, action=alert)",
                "feed_types": list(CENSYS_FEED_TYPES.keys()),
                "credential_configured": censys_cred_ok,
                "tool": "censys_fetch_iocs",
            },
            {
                "name": "ThreatFox",
                "tier": _threatfox.tier,
                "domain": "threatfox.abuse.ch",
                "description": "ThreatFox authenticated JSON get_iocs API; Auth-Key required; up to 7 days by first_seen",
                "feed_types": list(THREATFOX_FEED_TYPES.keys()),
                "credential_configured": abusech_cred_ok,
                "tool": "threatfox_fetch_iocs",
            },
            {
                "name": "OpenPhish",
                "tier": _openphish.tier,
                "domain": "openphish.com",
                "description": "Free Community feed of the 300 most recent confirmed phishing URLs, refreshed every 12h (no credential required; non-commercial use only)",
                "feed_types": list(OPENPHISH_FEED_TYPES),
                "credential_configured": True,
                "tool": "openphish_fetch_iocs",
            },
            {
                "name": "URLhaus",
                "tier": _urlhaus.tier,
                "domain": "urlhaus.abuse.ch",
                "description": "Recently submitted malware-distribution URLs (abuse.ch; requires the shared ABUSECH_AUTH_KEY)",
                "feed_types": list(URLHAUS_FEED_TYPES),
                "credential_configured": abusech_cred_ok,
                "tool": "urlhaus_fetch_iocs",
            },
            {
                "name": "Feodo Tracker",
                "tier": _feodo.tier,
                "domain": "feodotracker.abuse.ch",
                "description": "Confirmed botnet C2 IPs for named malware families — Emotet, QakBot, Dridex (abuse.ch; key optional)",
                "feed_types": list(FEODO_FEED_TYPES),
                "credential_configured": True,
                "tool": "feodo_fetch_iocs",
            },
            {
                "name": "Pulsedive",
                "tier": _pulsedive.tier,
                "domain": "pulsedive.com",
                "description": "High-risk community indicators via Explore — one page per fetch, because the free tier allows only 50 requests/day",
                "feed_types": list(PULSEDIVE_FEED_TYPES),
                "credential_configured": pulsedive_cred_ok,
                "tool": "pulsedive_fetch_iocs",
            },
        ],
        # Enrichment sources score indicators the caller already holds. They are
        # listed apart from `feeds` because they discover nothing and cannot
        # participate in fetch_all_iocs -- conflating the two is what let a
        # non-existent VirusTotal feed sit in the registry unnoticed (#203).
        "enrichment_sources": [
            {
                "name": "VirusTotal",
                "tier": _virustotal.tier,
                "domain": "virustotal.com",
                "description": "Per-indicator lookup: detection counts, community reputation, network ownership (4 lookups/min, 500/day on the public API)",
                "indicator_types": list(VT_INDICATOR_TYPES.keys()),
                "credential_configured": vt_cred_ok,
                "tool": "virustotal_enrich_iocs",
            },
            {
                "name": "EPSS",
                "tier": _epss.tier,
                "domain": "first.org",
                "description": "Per-CVE exploitation probability (0-1) and percentile from FIRST.org, batched 100 per request (no credential required)",
                "indicator_types": ["cve"],
                "credential_configured": True,
                "tool": "epss_enrich_cves",
            },
            {
                "name": "OSV",
                "tier": _osv.tier,
                "domain": "osv.dev",
                "description": "Per-CVE affected open-source packages, fixed versions and upstream advisories from Google/OpenSSF (no credential required)",
                "indicator_types": ["cve"],
                "credential_configured": True,
                "tool": "osv_enrich_cves",
            },
        ],
        "cve_sources": [
            {
                "name": "CISA KEV",
                "tier": _cisa_kev.tier,
                "domain": "cisa.gov",
                "description": "Known Exploited Vulnerabilities catalog — CVEs with confirmed in-the-wild exploitation (no credential required)",
                "feed_types": list(CISA_KEV_FEED_TYPES.keys()),
                "credential_configured": True,
                "tool": "cisa_kev_fetch_cves",
            },
            {
                "name": "NVD",
                "tier": _nvd.tier,
                "domain": "nvd.nist.gov",
                "description": "NIST National Vulnerability Database CVE 2.0 API — recently-modified CVEs with CVSS, CWEs, references (credential optional)",
                "feed_types": list(NVD_FEED_TYPES.keys()),
                "credential_configured": nvd_cred_ok,
                "tool": "nvd_fetch_cves",
            },
            {
                "name": "VulnCheck KEV",
                "tier": _vulncheck.tier,
                "domain": "vulncheck.com",
                "description": "VulnCheck Known Exploited Vulnerabilities catalog — broader than CISA KEV, carries the URLs reporting exploitation (credential required)",
                "feed_types": list(VULNCHECK_FEED_TYPES.keys()),
                "credential_configured": vulncheck_cred_ok,
                "tool": "vulncheck_fetch_cves",
            },
        ],
        "aggregate_tool": "fetch_all_iocs",
        "aggregate_description": (
            "Queries every IOC feed concurrently, with per-source "
            "circuit breakers and merged deduplication; a feed cut short is 'partial' "
            "and one that gave nothing is 'unverified' in the returned coverage_ledger."
        ),
        "cve_aggregate_tool": "fetch_all_cves",
        "cve_aggregate_description": (
            "Queries every CVE feed (CISA KEV, NVD, VulnCheck KEV) concurrently and "
            "merges into one set de-duplicated by CVE ID; a feed cut short is "
            "'partial' and one that gave nothing is 'unverified' in the returned "
            "coverage_ledger. Emits vulnerability "
            "records (CVE-keyed), not ioc_network indicators."
        ),
        "phase": (
            f"5 ({len(_FEED_SOURCES)} IOC feeds + {len(_VULN_SOURCES)} CVE feeds via a "
            "CVE-keyed vulnerability-output path; concurrent fan-out + hardening + "
            "HashiCorp Vault or env-var credentials)"
        ),
        "planned": ["Recorded Future (API docs are subscription-gated; adapter deferred until access is available)"],
    }

    from .feed_status import annotate_discovery
    result = annotate_discovery(result)
    result["custom_feeds"] = _custom.describe()
    return _with_custom_errors(result)


def main() -> None:
    from .audit import configure_logging
    configure_logging()
    mcp.run()


if __name__ == "__main__":
    main()
