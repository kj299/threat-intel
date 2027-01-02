"""An operator's own APIs, added with a settings file and no code.

See ``docs/add-your-own-api.md``. ``config`` reads and checks the file, ``adapter``
talks to the APIs, and ``python -P -E -m threat_intel_mcp.custom`` checks and tries them.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from ..adapters.base import UpstreamFormatError
from ..fanout import FeedSource
from ..resilience import CircuitBreaker
from ..vault.base import CredentialError, CredentialProvider
from ..vulns import VulnFeedSource
from . import config
from .adapter import CustomFeedAdapter, CustomLookup

__all__ = ["CustomFeeds", "load_custom_feeds"]


@dataclass
class CustomFeeds:
    """The operator's feeds, ready for the server; empty when none are set up."""

    credentials: CredentialProvider
    ioc_sources: list[FeedSource] = field(default_factory=list)
    vuln_sources: list[VulnFeedSource] = field(default_factory=list)
    lookups: list[CustomLookup] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def _all(self) -> list[CustomFeedAdapter | CustomLookup]:
        return [s.adapter for s in [*self.ioc_sources, *self.vuln_sources]] + self.lookups  # type: ignore[misc]

    def source(self, feed: str) -> FeedSource | VulnFeedSource:
        """The feed with this id or name; ``ValueError`` names the ones there are."""
        for source in [*self.ioc_sources, *self.vuln_sources]:
            if feed.strip().casefold() in (source.adapter.cfg["id"], source.name.casefold()):  # type: ignore[attr-defined]
                return source
        raise ValueError(self._unknown("feed", ("iocs", "cves")))

    def lookup(self, feed: str) -> CustomLookup:
        """The lookup with this id or name; ``ValueError`` names the ones there are."""
        for found in self.lookups:
            if feed.strip().casefold() in (found.cfg["id"], found.name.casefold()):
                return found
        raise ValueError(self._unknown("lookup", ("lookup",)))

    def _unknown(self, what: str, kinds: tuple[str, ...]) -> str:
        ids = [a.cfg["id"] for a in self._all() if a.cfg["kind"] in kinds]
        if ids:
            return f"No custom {what} by that name. There are: {', '.join(ids)}."
        broken = f" {len(self.errors)} problem(s) in the file: see list_available_feeds." if self.errors else ""
        return f"No custom {what} is set up. See docs/add-your-own-api.md.{broken}"

    def describe(self) -> list[dict[str, Any]]:
        """One entry per feed for ``list_available_feeds``."""
        out = []
        for adapter in self._all():
            cfg = adapter.cfg
            entry = {
                "id": cfg["id"],
                "name": cfg["name"],
                "kind": cfg["kind"],
                "tier": adapter.tier,
                "domain": config.origin(cfg["url"])[1],
                "credential_configured": True,
                "sends_time_range": "time" in cfg,
                "tool": "custom_enrich_indicators" if cfg["kind"] == "lookup" else "custom_fetch_feed",
                "integration_status": {
                    "verification_status": "operator_supplied",
                    "known_limitation": "Added by the operator; not reviewed or tested by this project.",
                },
            }
            if "indicator_types" in cfg:
                entry["indicator_types"] = cfg["indicator_types"]
            try:
                adapter.api.secrets()
            except (CredentialError, KeyError):
                entry["credential_configured"] = False
                entry["credentials_expected"] = config.env_names(cfg)
            out.append(entry)
        return out


def load_custom_feeds(
    credentials: CredentialProvider,
    *,
    reserved_names: Iterable[str],
    no_retry_on: tuple[type[BaseException], ...],
    path: str | None = None,
) -> CustomFeeds:
    """Build the operator's feeds from the file at ``path`` or in the environment."""
    refused: list[str] = []
    if not path:
        path, refused = config.from_environment()
    feeds, errors = config.load(path, reserved_names)
    out = CustomFeeds(credentials, errors=refused + errors)
    # A mapping that does not fit will not fit a second time, and each try may
    # come off a paid quota.
    no_retry = (*no_retry_on, UpstreamFormatError)
    for cfg in feeds:
        if cfg["kind"] == "lookup":
            out.lookups.append(CustomLookup(cfg, credentials))
            continue
        adapter = CustomFeedAdapter(cfg, credentials)
        breaker = CircuitBreaker(cfg["name"])
        if cfg["kind"] == "cves":
            out.vuln_sources.append(VulnFeedSource(adapter, adapter.tier, adapter.name, breaker, no_retry))
        else:
            out.ioc_sources.append(FeedSource(adapter, adapter.tier, adapter.name, breaker, no_retry))
    return out
