#!/usr/bin/env python3
"""Record real feed responses as vcrpy cassettes (#105).

Run this from an environment with network egress to the feed hosts. A cloud
dev sandbox may have none: every feed host returned ``CONNECT tunnel failed,
response 403`` in the one this was written in — which is exactly why adapter fixtures
were authored from belief rather than captured, and why ThreatFox parsed a 1 MB
response to zero records before anyone noticed (#100).

Usage::

    python mcp/scripts/record_cassettes.py                 # keyless feeds only
    python mcp/scripts/record_cassettes.py --all           # include keyed feeds
    python mcp/scripts/record_cassettes.py --only threatfox

Keyed feeds are opt-in because recording one requires a live credential in the
environment. The scrubbing in ``tests/vcr_config.py`` removes credentials from
what is written, and the scrub check (on unless ``--skip-verify``) scans the output for
anything that looks like a leaked secret before you can commit it.

Cassettes land in ``mcp/tests/cassettes/`` and are meant to be committed.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import pathlib
import sys

import yaml

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from tests.vcr_config import (  # noqa: E402
    _SECRET_HEADERS,
    CASSETTE_DIR,
    build_vcr,
    fresh_recording,
)

from threat_intel_mcp.adapters.abuseipdb import AbuseIPDBAdapter  # noqa: E402
from threat_intel_mcp.adapters.anyrun import AnyRunAdapter  # noqa: E402
from threat_intel_mcp.adapters.censys import CensysAdapter  # noqa: E402
from threat_intel_mcp.adapters.cisa_kev import CISAKEVAdapter  # noqa: E402
from threat_intel_mcp.adapters.greynoise import GreyNoiseAdapter  # noqa: E402
from threat_intel_mcp.adapters.intel471 import Intel471Adapter  # noqa: E402
from threat_intel_mcp.adapters.nvd import NVDAdapter  # noqa: E402
from threat_intel_mcp.adapters.otx import OTXAdapter  # noqa: E402
from threat_intel_mcp.adapters.qfeeds import QFeedsAdapter  # noqa: E402
from threat_intel_mcp.adapters.shodan import ShodanAdapter  # noqa: E402
from threat_intel_mcp.adapters.threatfox import ThreatFoxAdapter
from threat_intel_mcp.adapters.openphish import OpenPhishAdapter
from threat_intel_mcp.adapters.urlhaus import URLhausAdapter
from threat_intel_mcp.adapters.feodo import FeodoTrackerAdapter
from threat_intel_mcp.adapters.pulsedive import PulsediveAdapter
from threat_intel_mcp.adapters.epss import EPSSAdapter
from threat_intel_mcp.adapters.osv import OSVAdapter  # noqa: E402
from threat_intel_mcp.adapters.virustotal import VirusTotalAdapter  # noqa: E402
from threat_intel_mcp.adapters.vulncheck import VulnCheckAdapter  # noqa: E402
from threat_intel_mcp.vault.factory import credential_provider_from_env  # noqa: E402

# name -> (adapter factory, needs a credential)
FEEDS = {
    # Keyless — recordable by anyone, no secrets involved.
    "cisa_kev": (lambda c: CISAKEVAdapter(), False),
    "nvd": (lambda c: NVDAdapter(c), False),  # key optional; works unauthenticated
    "openphish": (lambda c: OpenPhishAdapter(), False),
    # EPSS and OSV are enrichment, not feeds -- see _RECORD_ACTIONS below for
    # the CVEs they are recorded against.
    "epss": (lambda c: EPSSAdapter(), False),
    "osv": (lambda c: OSVAdapter(_request_delay=0), False),
    # Keyed — opt in with --all, and only with credentials in the environment.
    "threatfox": (lambda c: ThreatFoxAdapter(c), True),
    "qfeeds": (lambda c: QFeedsAdapter(c), True),
    "abuseipdb": (lambda c: AbuseIPDBAdapter(c), True),
    "virustotal": (lambda c: VirusTotalAdapter(c, _rate_limit_delay=0), True),
    "otx": (lambda c: OTXAdapter(c), True),
    "shodan": (lambda c: ShodanAdapter(c), True),
    "greynoise": (lambda c: GreyNoiseAdapter(c), True),
    "anyrun": (lambda c: AnyRunAdapter(c), True),
    "intel471": (lambda c: Intel471Adapter(c), True),
    "censys": (lambda c: CensysAdapter(c), True),
    # Keyed. The VulnCheck field mapping was written from SDK signatures and
    # verified against the 2026-09-07 recording (adapters/vulncheck.py); a
    # re-record is what re-verifies it after an upstream change.
    "vulncheck": (lambda c: VulnCheckAdapter(c), True),
    # abuse.ch: one Auth-Key. URLhaus requires it, so it is keyed; Feodo
    # answers without one, so it records like any keyless feed.
    "urlhaus": (lambda c: URLhausAdapter(c), True),
    "feodo": (lambda c: FeodoTrackerAdapter(c), False),
    # One recording costs 1 of the 50 daily requests.
    "pulsedive": (lambda c: PulsediveAdapter(c), True),
}

# Credential-bearing header names and query parameters. These are checked
# STRUCTURALLY -- against request headers, the request URI, and response headers
# -- never against a response body.
#
# The first version of this check grepped whole cassettes for words like
# "password" and "secret". That failed on the very first real recording: NVD CVE
# descriptions say "password" thousands of times ("allows an attacker to reset
# the password"), because it is a vulnerability feed. A check that fires on every
# NVD recording is not a cautious check, it is a broken one -- it blocks the
# feature and teaches people to pass --skip-verify.
#
# Response bodies are public threat data and are the entire point of a cassette.
# Credentials live in headers and query strings, so that is where we look.
# The header names come from tests/vcr_config.py, so the recorder's structural
# scan and vcrpy's redaction cannot disagree: a second hand-kept copy of this
# list is how abuse.ch's ``Auth-Key`` went unscrubbed into two committed
# cassettes (2026-09-12 to 2026-10-17).
_SECRET_HEADER_NAMES = tuple(_SECRET_HEADERS)
_SECRET_QUERY_PARAMS = ("key", "apikey", "api_key", "token", "auth", "password", "secret")

# Every credential env var the adapters read. Any value actually configured is
# checked as a literal against the whole cassette -- the strongest form of this
# check, with no false positives: if the real key is in the file, it leaked,
# wherever it ended up.
_CREDENTIAL_ENV_VARS = (
    "QFEEDS_API_KEY", "ABUSEIPDB_API_KEY", "VIRUSTOTAL_API_KEY", "OTX_API_KEY",
    "SHODAN_API_KEY", "GREYNOISE_API_KEY", "ANYRUN_API_KEY", "INTEL471_EMAIL",
    "INTEL471_API_KEY", "CENSYS_API_ID", "CENSYS_API_SECRET", "NVD_API_KEY",
    "VULNCHECK_API_KEY", "ABUSECH_AUTH_KEY", "PULSEDIVE_API_KEY",
)

_REDACTED = "[REDACTED]"


# ─── Size ────────────────────────────────────────────────────────────────────
#
# A 7-day NVD window is ~40 MB across four pages, and every re-recording adds
# that again to git history forever. Issue #105 anticipated this: "Truncate to a
# representative slice rather than committing megabytes per adapter, but keep
# enough rows to exercise every branch."
#
# Only the `vulnerabilities` array is trimmed. `resultsPerPage` and
# `totalResults` are left exactly as NVD sent them, and that is load-bearing
# rather than tidiness: the adapter advances with `start_index += resultsPerPage`
# and stops at `start_index >= totalResults`, so those two fields alone decide
# the request sequence. Leaving them untouched means the recorded four-page walk
# replays identically. No other test walks the real pages to their end:
# test_window_cache.py covers only the page limit, with a mock.
_MAX_ENTRIES_PER_PAGE = 25

# One entry carrying each CVSS block is kept even if it falls outside the first
# N, so trimming cannot quietly drop the branch that parses v2 or v4.0 scores.
_CVSS_BLOCKS = ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2")


def _representative(entries: list) -> list:
    """The first N entries, plus one exercising each CVSS block and one with none."""
    kept = list(entries[:_MAX_ENTRIES_PER_PAGE])
    kept_ids = {id(e) for e in kept}

    def _metrics(entry):
        cve = entry.get("cve") if isinstance(entry, dict) else None
        return (cve or {}).get("metrics") or {} if isinstance(cve, dict) else {}

    for block in _CVSS_BLOCKS:
        if any(_metrics(e).get(block) for e in kept):
            continue
        for entry in entries:
            if _metrics(entry).get(block) and id(entry) not in kept_ids:
                kept.append(entry)
                kept_ids.add(id(entry))
                break
    if not any(not _metrics(e) for e in kept):
        for entry in entries:
            if not _metrics(entry) and id(entry) not in kept_ids:
                kept.append(entry)
                break
    return kept


def shrink_nvd_cassette(path: pathlib.Path) -> tuple[int, int]:
    """Trim NVD response bodies in place. Returns (bytes_before, bytes_after)."""
    before = path.stat().st_size
    data = yaml.safe_load(path.read_text())
    for interaction in data.get("interactions", []):
        body = interaction.get("response", {}).get("body", {})
        raw = body.get("string")
        if not raw:
            continue
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            continue  # not JSON; leave it exactly as recorded
        entries = parsed.get("vulnerabilities")
        if not isinstance(entries, list):
            continue
        parsed["vulnerabilities"] = _representative(entries)
        # resultsPerPage / totalResults deliberately untouched -- see above.
        body["string"] = json.dumps(parsed)
    path.write_text(yaml.safe_dump(data, default_flow_style=False, allow_unicode=True))
    return before, path.stat().st_size


# Feeds whose recordings are trimmed. CISA KEV (~1.9 MB) is committed whole: a
# single response of a size git handles fine, and an untrimmed cassette is the
# stronger artefact where it is affordable.
# A few VulnCheck entries carry enormous evidence lists -- the largest observed
# is 215 KB against a 1-6 KB median, and six of those alone took a trimmed
# recording to 3.35 MB against the 4 MB ceiling. Capping the lists keeps every
# parser branch exercised (the field is still present and non-empty) while
# removing bulk that tests nothing: the hundredth XDB URL exercises the same
# code as the first.
_MAX_EVIDENCE_ITEMS = 3
_EVIDENCE_LIST_KEYS = ("vulncheck_xdb", "vulncheck_reported_exploitation")


def _cap_evidence_lists(entry: dict) -> dict:
    """Return the entry with its evidence lists capped, others untouched."""
    if not isinstance(entry, dict):
        return entry
    trimmed = dict(entry)
    for key in _EVIDENCE_LIST_KEYS:
        value = trimmed.get(key)
        if isinstance(value, list) and len(value) > _MAX_EVIDENCE_ITEMS:
            trimmed[key] = value[:_MAX_EVIDENCE_ITEMS]
    return trimmed


def shrink_vulncheck_cassette(path: pathlib.Path) -> tuple[int, int]:
    """Trim VulnCheck response bodies in place. Returns (bytes_before, after).

    One page of vulncheck-kev is ~7.8 MB, over the 4 MB ceiling
    tests/test_vcr_harness.py enforces, so the `data` array is trimmed to a
    representative slice.

    `_meta` is left EXACTLY as sent, and that is load-bearing rather than
    tidiness -- the adapter paginates on `_meta.page` / `_meta.total_pages`, so
    those two fields alone decide the request sequence. It is the same reasoning
    that keeps NVD's resultsPerPage / totalResults untouched above.

    The kept slice is the first N entries plus one exercising each optional
    branch the parser has (a populated vulncheck_xdb, a cwes list, a canary
    report), so trimming cannot silently drop the branch that parses one of
    them and leave a green test asserting nothing about it.
    """
    before = path.stat().st_size
    data = yaml.safe_load(path.read_text())
    for interaction in data.get("interactions", []):
        body = interaction.get("response", {}).get("body", {})
        raw = body.get("string")
        if not raw:
            continue
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            continue  # not JSON; leave it exactly as recorded
        entries = parsed.get("data")
        if not isinstance(entries, list):
            continue

        kept = list(entries[:_MAX_ENTRIES_PER_PAGE])
        kept_ids = {id(e) for e in kept}

        def _has(entry, key):
            return isinstance(entry, dict) and bool(entry.get(key))

        for key in ("vulncheck_xdb", "cwes", "vulncheck_reported_exploitation"):
            if not any(_has(e, key) for e in kept):
                extra = next((e for e in entries if _has(e, key)), None)
                if extra is not None and id(extra) not in kept_ids:
                    kept.append(extra)
                    kept_ids.add(id(extra))
        # The canary flag is a bool, so truthiness is the right test here.
        if not any(
            isinstance(e, dict) and e.get("reported_exploited_by_vulncheck_canaries")
            for e in kept
        ):
            extra = next(
                (
                    e
                    for e in entries
                    if isinstance(e, dict)
                    and e.get("reported_exploited_by_vulncheck_canaries")
                ),
                None,
            )
            if extra is not None and id(extra) not in kept_ids:
                kept.append(extra)

        parsed["data"] = [_cap_evidence_lists(e) for e in kept]
        # _meta deliberately untouched -- see above.
        body["string"] = json.dumps(parsed)
    path.write_text(yaml.safe_dump(data, default_flow_style=False, allow_unicode=True))
    return before, path.stat().st_size


def shrink_threatfox_cassette(path: pathlib.Path) -> tuple[int, int]:
    """Trim JSON API recordings; retain legacy CSV shrinking for regression.

    Operates on **raw text lines**, never through ``csv.writer``. That is not a
    style preference: the whole reason this cassette is valuable is the feed's
    ``"a", "b"`` dialect -- comma-then-space -- which needs
    ``skipinitialspace=True`` to parse and which silently yielded 0 IOCs from a
    1 MB HTTP 200 when it did not (#100). Re-serialising would normalise that
    spacing away and the recording would stop testing the one thing it is here
    for.

    Every comment line is kept, and at least one data row per ``ioc_type``, so
    the trimmed cassette still exercises each branch of the type mapping.
    """
    import yaml as _yaml

    before = path.stat().st_size
    doc = _yaml.safe_load(path.read_text(encoding="utf-8"))
    for interaction in doc.get("interactions", []):
        body = interaction["response"]["body"].get("string")
        if not isinstance(body, str):
            continue
        # New recordings use threatfox_api.yaml; preserve the historical CSV.
        if body.lstrip().startswith("{"):
            parsed = json.loads(body)
            records = parsed.get("data")
            if isinstance(records, list):
                kept_json = []
                seen = set()
                for row in records:
                    kind = row.get("ioc_type") if isinstance(row, dict) else None
                    if kind not in seen:
                        seen.add(kind)
                        kept_json.append(row)
                for row in records:
                    if len(kept_json) >= _THREATFOX_MAX_ROWS:
                        break
                    if row not in kept_json:
                        kept_json.append(row)
                parsed["data"] = kept_json
                interaction["response"]["body"]["string"] = json.dumps(parsed)
            continue
        lines = body.splitlines(keepends=True)
        comments = [ln for ln in lines if ln.lstrip().startswith("#")]
        rows = [ln for ln in lines if not ln.lstrip().startswith("#") and ln.strip()]

        kept: list[str] = []
        seen_types: set[str] = set()
        # First pass: one row per distinct ioc_type (column 3), so no branch of
        # the type mapping loses its only example.
        for row in rows:
            parts = [f.strip().strip('"') for f in row.split('", "')]
            ioc_type = parts[3] if len(parts) > 3 else ""
            if ioc_type and ioc_type not in seen_types:
                seen_types.add(ioc_type)
                kept.append(row)
        # Then fill up to the row budget in feed order.
        for row in rows:
            if len(kept) >= _THREATFOX_MAX_ROWS:
                break
            if row not in kept:
                kept.append(row)

        interaction["response"]["body"]["string"] = "".join(comments + kept)

    path.write_text(_yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    return before, path.stat().st_size


# ~2,000 rows keeps the recording comfortably inside the 4 MB ceiling while
# leaving thousands of real indicators to parse. The two-thousandth row
# exercises the same code as the first.
_THREATFOX_MAX_ROWS = 2000

_SHRINK = {
    "nvd": shrink_nvd_cassette,
    "vulncheck": shrink_vulncheck_cassette,
    "threatfox": shrink_threatfox_cassette,
}


# Adapters whose recording entry point is not `fetch(time_range=...)`.
# VirusTotal is enrichment: it scores indicators the caller supplies, so a
# recording has to supply some. 8.8.8.8 and 1.1.1.1 (Google and Cloudflare public DNS) are
# permanently allocated, certain to have VirusTotal objects, and carry no
# verdict that is likely to churn -- a fabricated value would record the 404
# path instead of the parser.
#
# EPSS and OSV are recorded against Log4Shell and Spring4Shell: both are years
# old, universally catalogued, and certain to stay in every dataset, so the
# recording exercises the parser rather than a 404 path. A recent CVE would
# make the cassette expire.
_RECORD_ACTIONS = {
    "vulncheck": None,  # explicit: fetch-shaped, listed for readability
    "openphish": None,  # fetch-shaped
    "virustotal": lambda adapter: adapter.enrich(
        ["8.8.8.8", "1.1.1.1"], indicator_type="ip"
    ),
    "epss": lambda adapter: adapter.enrich(
        ["CVE-2021-44228", "CVE-2022-22965"]
    ),
    # Settled 2026-09-12 (adapters/osv.py): /v1/vulns/ accepts a CVE id and
    # returns the CVE-derived record, whose GHSA alias carries the packages.
    # If a re-record returns two 404s, the endpoint has moved.
    "osv": lambda adapter: adapter.enrich(
        ["CVE-2021-44228", "CVE-2022-22965"]
    ),
}


async def record_one(name: str, creds, time_range: str) -> tuple[str, int | None, str]:
    factory, _ = FEEDS[name]
    cassette = CASSETTE_DIR / ("threatfox_api.yaml" if name == "threatfox" else f"{name}.yaml")
    recorder = build_vcr(record_mode="all")
    try:
        # Replace, don't append: record_mode="all" stacks new interactions
        # behind any that already exist, and playback then never reaches them.
        fresh_recording(cassette)
        with recorder.use_cassette(str(cassette)):
            adapter = factory(creds)
            action = _RECORD_ACTIONS.get(name)
            if action is not None:
                result = await action(adapter)
                # Enrichment returns a dict, not a FetchResult.
                count = result["record_count"]
            else:
                result = await adapter.fetch(time_range=time_range)
                count = result.record_count
        if shrink := _SHRINK.get(name):
            before, after = shrink(cassette)
            logger_note = f" (trimmed {before / 1e6:.1f} MB -> {after / 1e6:.1f} MB)"
            print(f"  {name}:{logger_note}")
        # A cassette of an empty response teaches nothing and would make the
        # cassette test assert against a quiet day forever.
        note = "" if count else "  (WARNING: recorded an empty response)"
        return name, count, f"recorded {cassette.name}{note}"
    except Exception as exc:  # noqa: BLE001 - report, do not abort the batch
        if cassette.exists() and cassette.stat().st_size == 0:
            cassette.unlink()
        return name, None, f"FAILED {type(exc).__name__}"


def _header_problems(headers, where: str, path_name: str) -> list[str]:
    problems = []
    for name, values in (headers or {}).items():
        if name.lower() not in _SECRET_HEADER_NAMES:
            continue
        for value in values if isinstance(values, list) else [values]:
            if _REDACTED not in str(value):
                problems.append(
                    f"{path_name}: {where} header {name!r} is not redacted"
                )
    return problems


def verify_scrubbed(names: list[str]) -> list[str]:
    """Check recorded cassettes for credentials, structurally and literally.

    Two independent checks:

    1. **Structural** -- request headers, the request URI's query string, and
       response headers must carry no unredacted credential. Response *bodies*
       are deliberately not scanned: they are public threat data, and scanning
       them for words like "password" fails on every NVD recording.
    2. **Literal** -- for each credential that is actually configured in the
       environment, assert its value does not appear anywhere in the file, as
       stored or as the adapters send it. This has no false positives and
       catches a leak wherever it landed.
    """
    import urllib.parse

    problems: list[str] = []
    live_secrets = {
        var: os.environ[var]
        for var in _CREDENTIAL_ENV_VARS
        if os.environ.get(var, "").strip()
    }

    # Scan both generations; recording the new API must not hide old secrets.
    scan_names = set(names)
    if "threatfox" in scan_names:
        scan_names.add("threatfox_api")
    for name in sorted(scan_names):
        path = CASSETTE_DIR / f"{name}.yaml"
        if not path.is_file():
            continue
        raw = path.read_text(encoding="utf-8", errors="replace")

        # 2. Literal check first -- the one that matters most.
        # A key saved with a line break after it is sent, and so echoed, without
        # it; and a body that is JSON holds the key as JSON writes it.
        for var, value in live_secrets.items():
            forms = {value, value.strip()}
            forms |= {json.dumps(form, ensure_ascii=False)[1:-1] for form in forms}
            if any(form in raw for form in forms):
                problems.append(
                    f"{path.name}: contains the literal value of ${var}"
                )

        # 1. Structural check.
        try:
            doc = yaml.safe_load(raw) or {}
        except yaml.YAMLError as exc:
            problems.append(f"{path.name}: not parseable as YAML ({exc})")
            continue
        for interaction in doc.get("interactions") or []:
            request = interaction.get("request") or {}
            response = interaction.get("response") or {}
            problems += _header_problems(
                request.get("headers"), "request", path.name
            )
            problems += _header_problems(
                response.get("headers"), "response", path.name
            )
            query = urllib.parse.parse_qs(
                urllib.parse.urlparse(request.get("uri") or "").query
            )
            for param, values in query.items():
                if param.lower() in _SECRET_QUERY_PARAMS and not any(
                    _REDACTED in v for v in values
                ):
                    problems.append(
                        f"{path.name}: query parameter {param!r} is not redacted"
                    )
    return problems


async def main() -> int:
    from threat_intel_mcp.audit import configure_logging
    configure_logging()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--all", action="store_true", help="include keyed feeds")
    parser.add_argument("--only", nargs="*", help="record only these feeds")
    parser.add_argument("--time-range", default="7d")
    parser.add_argument(
        "--skip-verify", action="store_true", help="skip the leaked-secret scan"
    )
    parser.add_argument(
        "--verify-only",
        action="store_true",
        help="scan existing cassettes for leaked credentials and exit",
    )
    args = parser.parse_args()

    if args.only:
        unknown = [n for n in args.only if n not in FEEDS]
        if unknown:
            print(f"Unknown feed(s): {unknown}. Known: {sorted(FEEDS)}")
            return 2
        selected = args.only
    else:
        selected = [n for n, (_, keyed) in FEEDS.items() if args.all or not keyed]

    CASSETTE_DIR.mkdir(parents=True, exist_ok=True)

    if args.verify_only:
        present = [n for n in selected if (CASSETTE_DIR / f"{n}.yaml").is_file()
                   or (n == "threatfox" and (CASSETTE_DIR / "threatfox_api.yaml").is_file())]
        if not present:
            print("No cassettes present to verify.")
            return 0
        problems = verify_scrubbed(present)
        if problems:
            print("SCRUBBING CHECK FAILED — do not commit these cassettes:")
            for problem in problems:
                print(f"  {problem}")
            return 1
        print(f"Scrubbing check passed over {len(present)} cassette(s): {present}")
        return 0

    creds = credential_provider_from_env()

    print(f"Recording {len(selected)} feed(s) into {CASSETTE_DIR}\n")
    results = [await record_one(n, creds, args.time_range) for n in selected]

    failures = []
    for name, count, message in results:
        marker = "  ok  " if count is not None else " FAIL "
        shown = f"{count} records" if count is not None else ""
        print(f"[{marker}] {name:<12} {shown:<14} {message}")
        if count is None:
            failures.append(name)

    recorded = [n for n, c, _ in results if c is not None]
    if not args.skip_verify:
        print()
        if not recorded:
            # Saying "scrubbing passed" after recording nothing would be a
            # reassuring message with nothing behind it.
            print("Nothing was recorded, so there was nothing to scrub-check.")
        else:
            problems = verify_scrubbed(recorded)
            if problems:
                print("SCRUBBING CHECK FAILED — do not commit these cassettes:")
                for p in problems:
                    print(f"  {p}")
                return 1
            print(
                f"Scrubbing check passed over {len(recorded)} cassette(s): "
                "no credential-shaped strings in the output."
            )

    if failures:
        print(f"\n{len(failures)} feed(s) failed to record: {failures}")
        if os.environ.get("CI"):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
