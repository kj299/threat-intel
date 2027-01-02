"""Set up and try your own APIs from a terminal.

    python -P -E -m threat_intel_mcp.custom example            print a file to start from
    python -P -E -m threat_intel_mcp.custom check [FILE]       check a file; calls nothing
    python -P -E -m threat_intel_mcp.custom try ID [--file F]  call one API and show the result

``check`` and ``try`` read ``THREAT_INTEL_CUSTOM_FEEDS`` when no file is given. No
command prints a key.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import sys
from importlib.resources import files

from ..audit import configure_logging, redact_url
from ..normalize import finalize_iocs
from ..vault.base import CredentialError
from ..vault.factory import credential_provider_from_env
from ..vulns import finalize_vulns
from . import CustomFeeds, config, load_custom_feeds


def _load(path: str | None) -> CustomFeeds:
    # The server's own names, so that a clash shows here and not after a restart.
    from .. import server

    return load_custom_feeds(
        credential_provider_from_env(),
        reserved_names=server.builtin_names(),
        no_retry_on=(),
        path=path,
    )


def _check(feeds: CustomFeeds) -> int:
    for entry in feeds.describe():
        print(f"ok       {entry['id']} ({entry['kind']}, tier {entry['tier']}) calls {entry['domain']}")
        if not entry["credential_configured"]:
            print(f"         no usable key yet: set {' and '.join(entry['credentials_expected'])}, or store it in Vault")
    for problem in feeds.errors:
        print(f"problem  {problem}")
    if not feeds.describe() and not feeds.errors:
        print(f"No feeds: give a file, or set {config.ENV_VAR} to one.")
        return 1
    return 1 if feeds.errors else 0


async def _try(feeds: CustomFeeds, feed: str, time_range: str, indicators: list[str]) -> int:
    lookups = {a.cfg["id"] for a in feeds.lookups} | {a.name for a in feeds.lookups}
    if feed in lookups:
        if not indicators:
            print("This is a lookup: add --indicator with something to look up.")
            return 2
        result = await feeds.lookup(feed).lookup(indicators)
        shown, notes = result["results"], result["partial_failure"]
        print(f"{len(shown)} answered, {len(result['not_looked_up'])} not looked up, {len(result['unsupported'])} not supported")
    else:
        adapter = feeds.source(feed).adapter
        result = await adapter.fetch(time_range=time_range)
        # What the server would hand on, not what the vendor sent.
        shown = finalize_vulns(result.vulns) if hasattr(result, "vulns") else finalize_iocs(result.iocs)
        notes = result.partial_failure
        print(f"{len(shown):,} usable records")
    for note in notes:
        print(f"note: {redact_url(note)}")
    if shown:
        print("first records:")
        print(json.dumps(shown[:3], indent=2))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -P -E -m threat_intel_mcp.custom", description="Set up and try your own APIs."
    )
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("example", help="print a settings file to start from")
    check = commands.add_parser("check", help="check a settings file without calling anything")
    check.add_argument("file", nargs="?")
    attempt = commands.add_parser("try", help="call one API and show what the server would return")
    attempt.add_argument("feed", help="the feed's id")
    attempt.add_argument("--file")
    attempt.add_argument("--time-range", default="7d")
    attempt.add_argument("--indicator", action="append", default=[], help="for a lookup; repeat for more")
    args = parser.parse_args(argv)

    if args.command == "example":
        print(files(__package__).joinpath("custom_feeds.example.json").read_text(encoding="utf-8"), end="")
        return 0
    logging.getLogger().setLevel(logging.ERROR)
    configure_logging()
    feeds = _load(args.file)
    if args.command == "check":
        return _check(feeds)
    try:
        return asyncio.run(_try(feeds, args.feed, args.time_range, args.indicator))
    except (ValueError, CredentialError, RuntimeError) as exc:
        print(f"failed: {redact_url(str(exc))}", file=sys.stderr)
        for problem in feeds.errors:
            print(f"problem  {problem}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
