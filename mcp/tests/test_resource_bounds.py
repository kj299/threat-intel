"""What one feed, one caller or one log line can cost this process is bounded.

Security review, 2027-01-01. None of these is a way in; each is a way for one
upstream or one caller to take the server, or the weekly prefetch, down:

* a log line that took 78 seconds to redact, on the event loop;
* a feed repeating one indicator, which made the duplicate merge cubic;
* 398 kB of gzip that became 800 MB in memory;
* a paging walk with no last page;
* single-feed tools with no overall deadline;
* caches that gained an entry per question and never lost one;
* a ``time_range`` long enough to open a feed's circuit for everyone.

The timing assertions are loose on purpose. Each bound turned something
quadratic or worse into something linear, so the fixed code runs in
milliseconds where the old code took seconds; the limits sit far from both.
"""

from __future__ import annotations

import asyncio
import gzip
import re
import time
import zlib
from datetime import timedelta

import httpx
import pytest
from pytest_httpx import HTTPXMock

from threat_intel_mcp import audit, provenance, server
from threat_intel_mcp.adapters import base
from threat_intel_mcp.adapters.base import FetchResult, parse_time_range
from threat_intel_mcp.adapters.qfeeds import QFeedsAdapter
from threat_intel_mcp.normalize import finalize_iocs
from threat_intel_mcp.vulns import finalize_vulns

from .test_server_smoke import _ALL_CRED_VARS, _ALL_SINGLE_FEED_TOOLS

# Written in pieces so that this file holds nothing shaped like a private key: the secret scan
# reads test files too.
_BEGIN = "-----BEGIN " + "PRIVATE KEY-----"
_END = "-----END " + "PRIVATE KEY-----"


def _timed(call, *args):
    started = time.perf_counter()
    result = call(*args)
    return result, time.perf_counter() - started


# ─── 7a. Redaction ───────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "line",
    [
        "a." * 50_000,  # every letter starts a URL scheme that never ends
        _BEGIN * 4_000,  # every marker starts a block that never ends
        "x://" + "a" * 100_000,
        "'token' : " * 10_000,
    ],
    ids=["scheme", "pem", "userinfo", "quoted"],
)
def test_redaction_of_a_hostile_line_is_quick(line):
    _, seconds = _timed(audit.redact_url, line)

    assert seconds < 2.0, f"redacting {len(line):,} characters took {seconds:.1f}s"


@pytest.mark.parametrize(
    "line",
    [
        "a." * 50_000,
        _BEGIN * 4_000,
        "x://" + "a" * 100_000,
        "'token' : " * 10_000,
    ],
    ids=["scheme", "pem", "userinfo", "quoted"],
)
def test_each_pattern_is_quick_on_a_hostile_line_that_was_not_cut(line):
    """The patterns themselves, on the whole of a line of 100,000 characters.

    The test above proved less than it read as: ``redact_url`` cuts its input
    to 16,384 characters before a pattern runs, and at that length the pattern
    that once took 78 seconds takes half a second, so the test passed with that
    pattern put back. Here nothing is cut. Measured on the machine this was
    written on: every pattern as it stands, 0.5 seconds at most (the key block,
    which may look 16,384 characters ahead from each marker); the unbounded
    address pattern, 18 seconds on the first line.
    """
    slowest = 0.0
    for pattern in [audit._HEADER_VALUE_RE, *(pattern for pattern, _ in audit._SECRET_PATTERNS)]:
        _, seconds = _timed(pattern.sub, "x", line)
        slowest = max(slowest, seconds)

    assert slowest < 5.0, f"one pattern took {slowest:.1f}s on {len(line):,} characters"


def test_a_value_of_one_character_is_not_taken_to_lie_across_the_cut(monkeypatch):
    """Nothing under four characters is registered, and the search across the
    cut must not depend on that: a value with no second character cannot lie
    across anything, and was found wherever it first stood."""
    monkeypatch.setattr(audit, "_SECRET_VALUES", {"b": None})

    out = audit.redact_url("ab" * 20_000)

    assert out.startswith("a[REDACTED]a[REDACTED]a[REDACTED]")
    assert len(out) > audit._MAX_REDACT_CHARS


def test_an_over_long_line_is_cut_and_says_so():
    line = "x" * 1_000_000

    out = audit.redact_url(line)

    assert len(out) < 20_000
    assert re.search(r"\[983616 more characters not shown\]$", out)


def test_an_ordinary_line_is_not_cut():
    line = "GET https://api.example.test/v1/feed?page=2 200 OK " * 20

    assert audit.redact_url(line) == line


def test_a_known_value_lying_across_the_cut_is_removed_whole(monkeypatch):
    monkeypatch.setattr(audit, "_SECRET_VALUES", {})
    audit.register_secret("S3CRET-VALUE-0123456789")
    line = "x" * (audit._MAX_REDACT_CHARS - 6) + "S3CRET-VALUE-0123456789" + "y" * 50_000

    out = audit.redact_url(line)

    assert "S3CRET" not in out


def test_a_value_past_the_cut_is_not_pulled_back_into_view_by_earlier_replacements(monkeypatch):
    """REGRESSION: the text was cut a little past the limit, known values were
    replaced, and it was cut again by length. Two long values replaced before
    the limit shortened the text by sixteen thousand characters, which slid a
    third value, cut in two by the first cut, back under the second: 888
    characters of it were shown."""
    monkeypatch.setattr(audit, "_SECRET_VALUES", {})
    long_value = "L" * audit._MAX_SECRET_LENGTH
    third = "V1c71m-" + "s3cr3t" * 300
    audit.register_secret(long_value)
    audit.register_secret(third)
    filler = audit._MAX_REDACT_CHARS + audit._MAX_SECRET_LENGTH - 2 * len(long_value) - 900
    line = long_value * 2 + "x" * filler + third

    out = audit.redact_url(line)

    assert "s3cr3t" not in out and "V1c71m" not in out
    assert out.startswith("[REDACTED][REDACTED]")


def test_a_value_across_the_cut_goes_whole_when_others_stand_before_it(monkeypatch):
    """The same with the third value lying across the limit itself, and with a
    shorter known value inside it: the longest is looked for first."""
    monkeypatch.setattr(audit, "_SECRET_VALUES", {})
    across = "ACR0SS-" + "p4yl04d" * 40
    audit.register_secret(across)
    audit.register_secret("p4yl04d")
    audit.register_secret("sh0rt-value")
    head = "sh0rt-value " * 100
    line = head + "x" * (audit._MAX_REDACT_CHARS - len(head) - 100) + across + " and then sh0rt-value" + "y" * 40_000

    out = audit.redact_url(line)

    assert "ACR0SS" not in out and "p4yl04d" not in out and "sh0rt" not in out
    assert out.count("[REDACTED]") == 101, "a hundred short values and the one across the cut, once"
    assert "and then" not in out, "what lay past the cut is not shown"


def test_two_values_across_the_cut_both_go_from_where_the_first_begins(monkeypatch):
    monkeypatch.setattr(audit, "_SECRET_VALUES", {})
    later = "LATER-" + "a" * 40
    earlier = "EARLY-xx-LATER-a"  # begins nine characters before the other, and ends inside it
    audit.register_secret(later)
    audit.register_secret(earlier)
    line = "x" * (audit._MAX_REDACT_CHARS - 15) + "EARLY-xx-" + later + "y" * 40_000

    out = audit.redact_url(line)

    assert "EARLY" not in out and "LATER" not in out
    assert out.startswith("x" * (audit._MAX_REDACT_CHARS - 15) + "[REDACTED] ...[")


def test_what_is_shown_stays_bounded_when_the_markers_are_longer_than_the_values(monkeypatch):
    monkeypatch.setattr(audit, "_SECRET_VALUES", {})
    audit.register_secret("k3y!")  # four characters; the marker that replaces it is ten

    out = audit.redact_url("k3y! " * 10_000)

    assert "k3y!" not in out
    assert len(out) <= audit._MAX_REDACT_CHARS + 60


def test_a_reason_is_redacted_before_it_is_cut_to_length(monkeypatch):
    """REGRESSION: a failure's reason was cut to five hundred characters and
    then searched. A known value lying across that cut was no longer whole, so
    it was not recognised, and its first part stayed in the reason."""
    from threat_intel_mcp.adapters.base import UpstreamError

    monkeypatch.setattr(audit, "_SECRET_VALUES", {})
    value = "S3CRET-VALUE-" + "0123456789" * 4
    audit.register_secret(value)

    reason = audit.safe_reason(UpstreamError("x " * ((audit._REASON_MAX - 20) // 2) + value + " and more"))

    assert "S3CRET" not in reason
    assert reason.startswith("UpstreamError: x x x") and len(reason) < audit._REASON_MAX + 40


def test_a_reason_of_any_length_is_bounded_and_keeps_to_one_line():
    from threat_intel_mcp.adapters.base import UpstreamError

    reason = audit.safe_reason(UpstreamError("line one\nline two\u200b " + "z" * 1_000_000))

    assert reason.startswith("UpstreamError: line one line two")
    assert "\n" not in reason and "\u200b" not in reason
    assert len(reason) == len("UpstreamError: ") + audit._REASON_MAX + 3


def test_a_key_block_whose_end_was_cut_off_is_still_removed():
    body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC" * 40
    line = "x" * (audit._MAX_REDACT_CHARS - 600) + "-----BEGIN RSA " + "PRIVATE KEY-----\n" + body + "y" * 50_000

    out = audit.redact_url(line)

    assert "MIIEvQIB" not in out
    assert "[REDACTED RSA PRIVATE KEY]" in out


def test_the_bounded_patterns_still_redact():
    """Non-vacuity: a limit on a repetition must not cost an ordinary match."""
    assert audit.redact_url("mqtts://alice:hunter2@broker.example.test:8883") == (
        "mqtts://alice:[REDACTED]@broker.example.test:8883"
    )
    pem = _BEGIN + "\nMIIEvQIBADANBg\n" + _END
    assert audit.redact_url(f"key is {pem} ok") == "key is [REDACTED PRIVATE KEY] ok"
    assert audit.redact_url("{'Authorization': 'token abc def'}") == "{'Authorization': '[REDACTED]'}"
    assert audit.redact_url("password: hunter2, next") == "password: [REDACTED], next"


# ─── 7b. The duplicate merge ─────────────────────────────────────────────────


def _repeated_ioc(n: int, source: str = "Feed") -> list[dict]:
    return [
        {"type": "IPv4", "value": "203.0.113.9", "confidence": "High", "source": source,
         "first_seen": f"2026-01-01T00:{i // 60 % 60:02d}:{i % 60:02d}+00:00",
         "last_seen": f"2026-06-{1 + i % 28:02d}T00:00:00+00:00",
         "tags": [f"tag-{i}-{j}" for j in range(8)]}
        for i in range(n)
    ]


def test_one_indicator_repeated_a_thousand_times_merges_quickly():
    rows = _repeated_ioc(1000)

    merged, seconds = _timed(finalize_iocs, rows)

    assert seconds < 2.0, f"1,000 rows took {seconds:.1f}s (was 5.9s, and 49s for 2,000)"
    assert len(merged) == 1


def test_merged_evidence_is_capped_and_counted():
    [record] = finalize_iocs(_repeated_ioc(200))

    kept = record["source_evidence"]
    assert len(kept) == provenance.MAX_EVIDENCE_PER_SOURCE
    # Nothing is dropped without a word.
    assert record["source_evidence_omitted"] == 200 - len(kept)
    assert len(record["tags"]) == provenance.MAX_TAGS


def test_the_evidence_of_many_sources_stops_at_the_overall_limit():
    rows = [row for n in range(40) for row in _repeated_ioc(1, source=f"Feed {n:02d}")]

    [record] = finalize_iocs(rows)

    assert len(record["source_evidence"]) == provenance.MAX_EVIDENCE == 32
    assert record["source_evidence_omitted"] == 8
    # Who else reported it is kept for every source, past the plain-tag limit.
    corroborated = [t for t in record["tags"] if t.startswith("corroborated-by:")]
    assert len(corroborated) == 39


def test_a_feed_that_repeats_itself_cannot_crowd_out_another_feeds_evidence():
    rows = _repeated_ioc(500, source="Loud") + _repeated_ioc(1, source="Quiet")

    [record] = finalize_iocs(rows)

    sources = [entry["source"] for entry in record["source_evidence"]]
    assert sources.count("Loud") == provenance.MAX_EVIDENCE_PER_SOURCE
    assert sources.count("Quiet") == 1
    assert "corroborated-by:Quiet" in record["tags"]


def test_a_small_merge_is_as_it_was():
    """Non-vacuity: under the limits nothing is cut and nothing is counted."""
    a = {"type": "IPv4", "value": "203.0.113.9", "confidence": "High", "source": "A", "tlp": "WHITE", "tags": ["x"]}
    b = {"type": "IPv4", "value": "203.0.113.9", "confidence": "Low", "source": "B", "tlp": "RED", "tags": ["y"]}

    [record] = finalize_iocs([a, b])

    assert [e["source"] for e in record["source_evidence"]] == ["A", "B"]
    assert "source_evidence_omitted" not in record
    assert record["tags"] == ["x", "y", "corroborated-by:B"]
    assert record["tlp"] == "RED"
    assert a == {"type": "IPv4", "value": "203.0.113.9", "confidence": "High", "source": "A",
                 "tlp": "WHITE", "tags": ["x"]}, "the inputs are not changed"


def test_one_cve_repeated_a_thousand_times_merges_quickly_and_stays_bounded():
    rows = [
        {"cve_id": "CVE-2026-0001", "source": "Feed", "cvss_score": 5.0 + (i % 40) / 10,
         "published": f"2026-01-{1 + i % 28:02d}T00:00:00+00:00",
         "cwes": [f"CWE-{i}"], "tags": [f"t{i}"],
         "references": [{"url": f"https://example.test/{i}/{j}"} for j in range(8)]}
        for i in range(1000)
    ]

    merged, seconds = _timed(finalize_vulns, rows)

    assert seconds < 3.0, f"1,000 rows took {seconds:.1f}s"
    [record] = merged
    assert len(record["cwes"]) == 64 and len(record["references"]) == 64
    assert len(record["tags"]) == provenance.MAX_TAGS
    assert len(record["source_evidence"]) <= provenance.MAX_EVIDENCE
    # Nothing is dropped without a word here either.
    assert record["cwes_omitted"] == 1000 - 64
    assert record["references_omitted"] == 8000 - 64


# ─── 7b, second round: the two paths treat a merge alike ─────────────────────
#
# The indicator path and the CVE path are a sanctioned pair
# (tests/test_pipeline_duplication.py), and the first version of these limits
# came out differently on each: see ``provenance.merge_tags`` and
# ``vulns._merge_duplicate``.


def _ioc_row(source: str, tags: list, **more) -> dict:
    return {"type": "IPv4", "value": "198.51.100.7", "source": source, "confidence": "Medium", "tags": tags, **more}


def _cve_row(source: str, tags: list, **more) -> dict:
    return {"cve_id": "CVE-2026-0001", "source": source, "tags": tags, **more}


def _merged(path: str, rows: list[tuple]) -> dict:
    """Each source finalised on its own and the results merged, as the fan-out does."""
    from threat_intel_mcp.normalize import deduplicate_iocs
    from threat_intel_mcp.vulns import deduplicate_vulns

    if path == "iocs":
        [record] = deduplicate_iocs([r for source, tags, more in rows for r in finalize_iocs([_ioc_row(source, tags, **more)])])
    else:
        [record] = deduplicate_vulns([r for source, tags, more in rows for r in finalize_vulns([_cve_row(source, tags, **more)])])
    return record


def _from(record: dict, letter: str) -> int:
    # A feed's own tags only: "corroborated-by:" starts with a letter too.
    return sum(1 for tag in record["tags"] if tag.startswith(letter) and not tag.startswith("corroborated-by:"))


def _full(letter: str) -> list:
    # More than either path's row limit (32 and 64), so each row arrives full.
    return [f"{letter}{n}" for n in range(100)]


@pytest.mark.parametrize("path", ["iocs", "vulns"])
def test_two_feeds_with_full_tag_lists_each_keep_a_share(path):
    """REGRESSION: the limit was the CVE path's whole row, so there the first
    feed kept 64 tags and the second none, while an indicator kept 32 of each."""
    record = _merged(path, [("Feed A", _full("a"), {}), ("Feed B", _full("b"), {})])

    assert (_from(record, "a"), _from(record, "b")) == (32, 32)
    assert [t for t in record["tags"] if t.startswith("corroborated-by:")] == ["corroborated-by:Feed B"]


@pytest.mark.parametrize("path", ["iocs", "vulns"])
@pytest.mark.parametrize("best_last", [False, True], ids=["in-order", "kept-copy-arrives-last"])
def test_three_feeds_each_keep_about_a_third(path, best_last):
    """Whichever copy is kept as the base: the one with the highest confidence
    or score may be the first to arrive or the last."""
    best = {"confidence": "High"} if path == "iocs" else {"cvss_score": 9.8}
    rows = [("Feed A", _full("a"), {}), ("Feed B", _full("b"), {}), ("Feed C", _full("c"), best if best_last else {})]

    record = _merged(path, rows)

    shares = [_from(record, letter) for letter in "abc"]
    assert sum(shares) == provenance.MAX_TAGS
    assert min(shares) >= 20 and max(shares) <= 23, shares
    assert len([t for t in record["tags"] if t.startswith("corroborated-by:")]) == 2


@pytest.mark.parametrize("path", ["iocs", "vulns"])
def test_a_feed_that_repeats_itself_is_owed_no_share_for_the_repeats(path):
    """A share is for a source that is new to the record. The same feed again
    fills free room only, so its thousandth row cannot push out another's tags."""
    loud = [("Loud", [f"l{i}-{n}" for n in range(32)], {}) for i in range(10)]
    quiet = [("Quiet", [f"q{n}" for n in range(8)], {})]

    record = _merged(path, loud + quiet + [("Loud", [f"m{i}-{n}" for n in range(32)], {}) for i in range(10)])

    assert _from(record, "q") == 8, "all of the second feed's tags, which are fewer than its share"
    assert _from(record, "m") == 0 and _from(record, "l") == provenance.MAX_TAGS - 8


def test_a_record_that_names_no_source_still_keeps_its_share():
    """The merge is also called on records nothing has validated. One without a
    ``source`` counted as no source at all, so the other side was owed all of
    the limit and the unnamed record kept none of its own tags."""
    unnamed = {"tags": _full("a")[:64]}

    tags = provenance.merge_tags(unnamed, {"source": "Feed B", "tags": _full("b")[:64]})

    assert (sum(t.startswith("a") for t in tags), sum(t.startswith("b") for t in tags)) == (32, 32)
    # And two unnamed records are one source repeating itself: free room only.
    assert provenance.merge_tags(unnamed, {"tags": _full("b")[:64]}) == unnamed["tags"]


@pytest.mark.parametrize("path", ["iocs", "vulns"])
def test_tags_under_the_limit_are_all_kept_in_the_order_they_came(path):
    """Non-vacuity: a share is only worked out when there is something to cut."""
    record = _merged(path, [("Feed A", ["a1", "a2", "a3"], {}), ("Feed B", ["b1", "a2", "b2"], {})])

    assert record["tags"] == ["a1", "a2", "a3", "b1", "b2", "corroborated-by:Feed B"]


@pytest.mark.parametrize("path", ["iocs", "vulns"])
@pytest.mark.parametrize(
    "written",
    ["corroborated-by:CISA KEV", "Corroborated-By:CISA KEV", "corroborated\u200b-by:CISA KEV", " corroborated-by:x"],
    ids=["as-the-server-writes-it", "capitals", "hidden-character", "leading-space"],
)
def test_a_feed_cannot_write_the_servers_corroboration_tag(path, written):
    """REGRESSION: a row from one feed carried ``corroborated-by:CISA KEV`` and
    kept it. That tag is this server saying a second feed reported the same
    thing; only a merge writes it."""
    record = _merged(path, [("Feed A", ["botnet", written, "c2"], {})])

    assert record["tags"] == ["botnet", "c2"]


@pytest.mark.parametrize("path", ["iocs", "vulns"])
def test_a_feeds_own_corroboration_tags_do_not_get_past_the_tag_limit(path):
    """REGRESSION: such tags were exempt from the limit on a feed's tags, so
    one feed kept 128 tags by writing them that way."""
    from threat_intel_mcp.normalize import finalize_iocs as finalize_i
    from threat_intel_mcp.vulns import finalize_vulns as finalize_v

    row = _ioc_row if path == "iocs" else _cve_row
    rows = [row("Feed A", [f"corroborated-by:text-{i}-{n}" for n in range(32)] + [f"t{i}"]) for i in range(100)]

    [record] = (finalize_i if path == "iocs" else finalize_v)(rows)

    assert len(record["tags"]) <= provenance.MAX_TAGS
    assert not [t for t in record["tags"] if "corroborated" in t]


@pytest.mark.parametrize("path", ["iocs", "vulns"])
def test_a_record_is_not_said_to_be_corroborated_by_its_own_source(path):
    """The copy that is kept can change: a later row from a feed already merged
    in may be the better one. The record is then that feed's, and the mark
    naming that feed came along with the old copy."""
    low, high = ({"confidence": "Low"}, {"confidence": "High"}) if path == "iocs" else ({"cvss_score": 1.0}, {"cvss_score": 9.0})
    mid = {"confidence": "Medium"} if path == "iocs" else {"cvss_score": 5.0}

    record = _merged(path, [("Feed A", ["a"], mid), ("Feed N", ["n"], low), ("Feed N", ["n2"], high)])

    assert record["source"] == "Feed N"
    assert [t for t in record["tags"] if t.startswith("corroborated-by:")] == ["corroborated-by:Feed A"]


def test_merged_cwes_and_references_say_how_many_were_left_out():
    """REGRESSION: both stopped at 64 of 120 with nothing in the record to say
    so, while the evidence beside them was counted."""
    from threat_intel_mcp import vulns

    rows = [
        _cve_row("Feed A", [], cwes=[f"CWE-{n}" for n in range(60)],
                 references=[{"url": f"https://a.example/{n}"} for n in range(60)]),
        _cve_row("Feed B", [], cwes=[f"CWE-{n}" for n in range(100, 160)],
                 references=[{"url": f"https://b.example/{n}"} for n in range(60)]),
    ]

    [record] = finalize_vulns(rows)

    assert len(record["cwes"]) == 64 and record["cwes_omitted"] == 56
    assert len(record["references"]) == 64 and record["references_omitted"] == 56
    # The counts add up over further merges, and one already kept is not counted again.
    [again] = vulns.deduplicate_vulns([record, *finalize_vulns([
        _cve_row("Feed C", [], cwes=["CWE-0", "CWE-900", "CWE-901"], references=[{"url": "https://a.example/0"}]),
    ])])
    assert again["cwes_omitted"] == 58 and again["references_omitted"] == 56
    # The record schema takes the two counts: it is a record like any other.
    assert not list(vulns._validator.iter_errors(again))


def test_lists_under_the_limit_are_not_counted():
    rows = [_cve_row("Feed A", [], cwes=["CWE-79"], references=[{"url": "https://a.example/1"}]),
            _cve_row("Feed B", [], cwes=["CWE-79", "CWE-89"], references=[{"url": "https://b.example/1"}])]

    [record] = finalize_vulns(rows)

    assert record["cwes"] == ["CWE-79", "CWE-89"] and len(record["references"]) == 2
    assert "cwes_omitted" not in record and "references_omitted" not in record


def test_every_source_keeps_a_sighting_when_the_evidence_is_full():
    """REGRESSION: four feeds with eight rows each are all thirty-two places,
    and a fifth feed's only sighting was the one left out: the record said
    ``corroborated-by:Feed E`` and held nothing of Feed E's."""
    from threat_intel_mcp.normalize import deduplicate_iocs

    def rows(source: str, count: int) -> list[dict]:
        return [_ioc_row(source, [], first_seen=f"2026-12-{day:02d}T00:00:00+00:00") for day in range(1, count + 1)]

    per_source = [finalize_iocs(rows(name, 9)) for name in ("Feed A", "Feed B", "Feed C", "Feed D")]
    [record] = deduplicate_iocs([r for part in per_source for r in part] + finalize_iocs(rows("Feed E", 1)))

    held = [entry["source"] for entry in record["source_evidence"]]
    assert len(held) == provenance.MAX_EVIDENCE
    assert held.count("Feed E") == 1
    assert sorted(held.count(name) for name in ("Feed A", "Feed B", "Feed C", "Feed D")) == [7, 8, 8, 8]
    # The row that made room is counted with the four that never fitted.
    assert record["source_evidence_omitted"] == 5


# ─── 7c. The size of an answer ───────────────────────────────────────────────


def _client(handler, **kwargs) -> httpx.AsyncClient:
    return base.CappedAsyncClient(transport=httpx.MockTransport(handler), **kwargs)


@pytest.mark.asyncio
async def test_an_answer_over_the_limit_is_refused_before_it_is_all_read(monkeypatch):
    monkeypatch.setattr(base, "MAX_RESPONSE_BYTES", 10_000)
    pulled = 0

    async def endless():
        nonlocal pulled
        for _ in range(1000):
            pulled += 1
            yield b"x" * 1000

    async with _client(lambda request: httpx.Response(200, content=endless())) as client:
        with pytest.raises(base.ResponseTooLargeError) as excinfo:
            await client.get("https://feed.example.test/big")

    assert pulled <= 12, f"{pulled} pieces were read of an answer refused after ten"
    assert "feed.example.test" in str(excinfo.value)
    assert isinstance(excinfo.value, RuntimeError) and not isinstance(excinfo.value, ValueError)


@pytest.mark.asyncio
async def test_the_limit_counts_what_the_answer_expands_to(monkeypatch):
    """The proof from the review was 398 kB of gzip that became 800 MB."""
    monkeypatch.setattr(base, "MAX_RESPONSE_BYTES", 100_000)
    packed = gzip.compress(b"\0" * 5_000_000)
    assert len(packed) < 10_000

    def handler(request):
        return httpx.Response(200, content=packed, headers={"Content-Encoding": "gzip"})

    async with _client(handler) as client:
        with pytest.raises(base.ResponseTooLargeError):
            await client.get("https://feed.example.test/bomb")


def _zeros_gzipped(megabytes: int) -> bytes:
    packer = zlib.compressobj(9, zlib.DEFLATED, 16 + zlib.MAX_WBITS)
    block = b"\0" * (1 << 20)
    return b"".join(packer.compress(block) for _ in range(megabytes)) + packer.flush()


def _in_pieces(data: bytes, size: int):
    """A body that arrives ``size`` bytes at a time, as one does from the network.

    An async generator on purpose: ``httpx.Response(content=<bytes>)`` decodes
    the body as it is built, in the test's own handler, and hands the client a
    body already read.
    """
    async def pieces():
        for start in range(0, len(data), size):
            yield data[start:start + size]

    return pieces()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "headers",
    [
        [("Content-Encoding", "gzip, gzip")],
        [("Content-Encoding", "gzip"), ("Content-Encoding", "gzip")],
        [("Content-Encoding", "deflate, gzip")],
        [("Content-Encoding", "identity, gzip, GZIP")],
        [("Content-Encoding", "gzip, gzip, gzip")],
    ],
    ids=["gzip-twice", "two-header-lines", "deflate-then-gzip", "identity-first", "three"],
)
async def test_an_answer_that_names_two_content_codings_is_refused_unread(headers):
    """The proof from the review: 1,412 bytes sent as gzip of gzip took this
    process from 36 MiB to 1,579 MiB before the size limit saw a byte. Each
    coding multiplies the one inside it, and only the outermost is counted."""
    pulled = 0

    async def body():
        nonlocal pulled
        for _ in range(8):
            pulled += 1
            yield b"x" * 1024

    async with _client(lambda request: httpx.Response(200, headers=headers, content=body())) as client:
        with pytest.raises(base.ContentEncodingError) as excinfo:
            await client.get("https://feed.example.test/stacked")

    assert pulled == 0, "the body was read before the answer was refused"
    # Degrade-and-retry, in this package's own fixed words.
    assert isinstance(excinfo.value, base.UpstreamError) and not isinstance(excinfo.value, ValueError)
    assert str(excinfo.value) == "the answer names more than one content coding; its body was not read"
    assert audit.safe_reason(excinfo.value).startswith("ContentEncodingError: the answer names more than one")


@pytest.mark.asyncio
@pytest.mark.parametrize("coding", ["br", "zstd", "compress", "bogus"])
async def test_an_answer_in_a_coding_nobody_asked_for_is_refused_unread(coding):
    pulled = 0

    async def body():
        nonlocal pulled
        pulled += 1
        yield b"x" * 1024

    def handler(request):
        return httpx.Response(200, headers={"Content-Encoding": coding}, content=body())

    async with _client(handler) as client:
        with pytest.raises(base.ContentEncodingError, match="other than gzip or deflate"):
            await client.get("https://feed.example.test/other")

    assert pulled == 0


@pytest.mark.asyncio
async def test_only_gzip_and_deflate_are_asked_for(monkeypatch):
    """What is refused above is never asked for: ``httpx`` adds br and zstd to
    its own list wherever their libraries happen to be installed, and a feed
    that then answered in one of them would be refused for being asked."""
    # As httpx builds its default where brotli and zstandard are installed.
    monkeypatch.setattr(httpx._client, "ACCEPT_ENCODING", "gzip, deflate, br, zstd")
    seen = []

    def handler(request):
        seen.append(request.headers["accept-encoding"])
        return httpx.Response(200, text="ok")

    async with _client(handler) as client:
        await client.get("https://feed.example.test/x")
    async with _client(handler, headers={"Accept-Encoding": "br", "Accept": "application/json"}) as client:
        await client.get("https://feed.example.test/x")

    assert seen == ["gzip, deflate", "gzip, deflate"]


@pytest.mark.asyncio
async def test_output_still_waiting_when_the_input_runs_out_is_not_lost(monkeypatch):
    """A step can end with all of the input taken and output still to come: the
    end of a bare deflate stream does, where no trailer follows it. These 16
    bytes are 2,066 zeros; read 1,000 at a time, the last 66 were dropped by a
    loop that stopped when no input was left over."""
    monkeypatch.setattr(base, "_DECODE_STEP", 1000)
    packed = bytes.fromhex("edc101010000008090feafee080a0060")
    assert zlib.decompress(packed, wbits=-zlib.MAX_WBITS) == b"\0" * 2066

    def handler(request):
        return httpx.Response(200, headers={"Content-Encoding": "deflate"}, content=_in_pieces(packed, 65536))

    async with _client(handler) as client:
        resp = await client.get("https://feed.example.test/ok")

    assert resp.content == b"\0" * 2066


@pytest.mark.asyncio
async def test_a_compressed_answer_is_decoded_a_bounded_step_at_a_time(monkeypatch):
    """REGRESSION: one piece from the network (64 kB) was decoded whole before
    anything was counted, and 64 kB of gzip is 64 MB. The limit was 64 MiB and
    the process peaked 135 MiB above where it began. Here the limit is 1 MiB,
    so what is held may reach the limit and a step, not a piece's worth."""
    import tracemalloc

    monkeypatch.setattr(base, "MAX_RESPONSE_BYTES", 1024 * 1024)
    packed = _zeros_gzipped(128)
    assert len(packed) < 200_000

    def handler(request):
        return httpx.Response(200, headers={"Content-Encoding": "gzip"}, content=_in_pieces(packed, 65536))

    async with _client(handler) as client:
        tracemalloc.start()
        try:
            with pytest.raises(base.ResponseTooLargeError):
                await client.get("https://feed.example.test/bomb")
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()

    assert peak < 8 * 1024 * 1024, f"{peak / 2**20:.0f} MiB held while refusing an answer limited to 1 MiB"


@pytest.mark.asyncio
@pytest.mark.parametrize("coding", ["gzip", None], ids=["compressed", "as-it-is"])
async def test_a_body_within_the_limit_is_held_once_as_it_is_handed_over(coding):
    """What was gathered was copied into the answer, so a body near the limit
    was held twice for a moment: the process peaked 131 MiB above where it
    began for a body of 63 MiB, and 71 MiB once the copy was gone. Here the
    body is 12 MiB, and twice that is what must not be held."""
    import tracemalloc

    size = 12 * 1024 * 1024
    sent = _zeros_gzipped(12) if coding else b"\0" * size

    def handler(request):
        headers = {"Content-Encoding": coding} if coding else {}
        return httpx.Response(200, headers=headers, content=_in_pieces(sent, 65536))

    async with _client(handler) as client:
        tracemalloc.start()
        try:
            resp = await client.get("https://feed.example.test/large")
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()

    assert len(resp.content) == size
    # The body once, the room a growing buffer keeps spare, a step; not the body twice.
    assert peak < 1.6 * size, f"{peak / 2**20:.0f} MiB held for a body of 12 MiB"


_VARIED = bytes(range(256)) * 400 + b"\0" * 300_000 + b"tail-of-the-body"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("coding", "pack"),
    [
        ("gzip", gzip.compress),
        ("x-gzip", gzip.compress),
        ("deflate", zlib.compress),
        # The bare stream with no zlib wrapper, which some servers send under this name.
        ("deflate", lambda data: zlib.compress(data, wbits=-zlib.MAX_WBITS)),
        ("gzip, identity", gzip.compress),
    ],
    ids=["gzip", "x-gzip", "deflate", "deflate-without-wrapper", "gzip-and-identity"],
)
@pytest.mark.parametrize("size", [7, 65536], ids=["tiny-pieces", "network-pieces"])
async def test_a_body_decoded_in_steps_is_the_whole_body(coding, pack, size, monkeypatch):
    """Non-vacuity for the bound: steps far smaller than the body, and pieces
    that end in the middle of anything, lose and repeat nothing."""
    monkeypatch.setattr(base, "_DECODE_STEP", 1000)
    packed = pack(_VARIED)

    def handler(request):
        return httpx.Response(200, headers={"Content-Encoding": coding}, content=_in_pieces(packed, size))

    async with _client(handler) as client:
        resp = await client.get("https://feed.example.test/ok")

    assert resp.content == _VARIED
    assert "content-encoding" not in resp.headers


@pytest.mark.asyncio
async def test_a_body_that_is_not_what_its_coding_says_is_a_decoding_error():
    def handler(request):
        return httpx.Response(200, headers={"Content-Encoding": "gzip"}, content=_in_pieces(b"not gzip at all" * 50, 64))

    async with _client(handler) as client:
        with pytest.raises(httpx.DecodingError) as excinfo:
            await client.get("https://feed.example.test/broken")

    # The class alone reaches a result: the text is the library's, so it is not kept.
    assert audit.safe_reason(excinfo.value) == "DecodingError"


@pytest.mark.asyncio
async def test_an_uncompressed_answer_at_the_limit_is_read_and_one_byte_more_is_not(monkeypatch):
    monkeypatch.setattr(base, "MAX_RESPONSE_BYTES", 10_000)

    async with _client(lambda request: httpx.Response(200, content=_in_pieces(b"x" * 10_000, 999))) as client:
        assert len((await client.get("https://feed.example.test/at")).content) == 10_000

    async with _client(lambda request: httpx.Response(200, content=_in_pieces(b"x" * 10_001, 999))) as client:
        with pytest.raises(base.ResponseTooLargeError):
            await client.get("https://feed.example.test/over")

    packed = gzip.compress(b"x" * 10_000)
    async with _client(
        lambda request: httpx.Response(200, headers={"Content-Encoding": "gzip"}, content=_in_pieces(packed, 999))
    ) as client:
        assert len((await client.get("https://feed.example.test/at-gz")).content) == 10_000


@pytest.mark.asyncio
async def test_an_ordinary_compressed_answer_is_decoded_once():
    packed = gzip.compress(b'{"data": [1, 2, 3]}')

    def handler(request):
        return httpx.Response(
            200, content=packed,
            headers={"Content-Encoding": "gzip", "Content-Type": "application/json", "X-Rate-Remaining": "7"},
        )

    async with _client(handler) as client:
        resp = await client.get("https://feed.example.test/ok")

    assert resp.json() == {"data": [1, 2, 3]}
    assert resp.text == '{"data": [1, 2, 3]}'
    assert resp.headers["x-rate-remaining"] == "7"
    assert "content-encoding" not in resp.headers
    assert str(resp.request.url) == "https://feed.example.test/ok"
    resp.raise_for_status()


@pytest.mark.asyncio
async def test_a_failing_status_still_raises_as_before():
    async with _client(lambda request: httpx.Response(503, text="down")) as client:
        resp = await client.get("https://feed.example.test/x")

    with pytest.raises(httpx.HTTPStatusError):
        resp.raise_for_status()
    assert resp.text == "down"


@pytest.mark.asyncio
async def test_the_body_of_a_redirect_is_not_read():
    pulled = 0

    async def long_body():
        # Long, and finite: when it had no end, taking the fix out did not fail
        # this test, it filled the machine's memory until the run was killed.
        nonlocal pulled
        for _ in range(64):
            pulled += 1
            yield b"x" * 65536

    def handler(request):
        if request.url.host == "feed.example.test":
            return httpx.Response(302, headers={"Location": "https://mirror.example.test/feed"}, content=long_body())
        return httpx.Response(200, text="final")

    async with _client(handler, follow_redirects=True) as client:
        resp = await client.get("https://feed.example.test/feed")

    assert resp.text == "final" and pulled == 0
    assert [r.status_code for r in resp.history] == [302]
    assert resp.url.host == "mirror.example.test"


@pytest.mark.asyncio
async def test_a_redirect_to_another_host_does_not_take_the_credentials_along():
    seen = []

    def handler(request):
        seen.append((request.url.host, request.headers.get("authorization")))
        if request.url.host == "feed.example.test":
            return httpx.Response(302, headers={"Location": "https://other.example.test/feed"})
        return httpx.Response(200, text="final")

    async with _client(handler, follow_redirects=True, auth=("user", "pass")) as client:
        await client.get("https://feed.example.test/feed")

    assert seen[0][0] == "feed.example.test" and seen[0][1].startswith("Basic ")
    assert seen[1] == ("other.example.test", None)


@pytest.mark.asyncio
async def test_a_redirect_is_not_followed_unless_asked():
    def handler(request):
        return httpx.Response(302, headers={"Location": "https://other.example.test/feed"})

    async with _client(handler) as client:
        resp = await client.get("https://feed.example.test/feed")

    assert resp.status_code == 302 and resp.history == []


@pytest.mark.asyncio
async def test_redirects_that_never_end_are_given_up_on():
    def handler(request):
        return httpx.Response(302, headers={"Location": str(request.url) + "x"})

    async with _client(handler, follow_redirects=True, max_redirects=5) as client:
        with pytest.raises(httpx.TooManyRedirects):
            await client.get("https://feed.example.test/feed")


@pytest.mark.asyncio
async def test_the_egress_guard_still_sees_every_hop():
    from threat_intel_mcp.netpolicy import EgressNotAllowedError, egress_event_hooks

    def handler(request):
        return httpx.Response(302, headers={"Location": "https://elsewhere.example.test/feed"})

    hooks = egress_event_hooks("feed.example.test")
    async with _client(handler, follow_redirects=True, event_hooks=hooks) as client:
        with pytest.raises(EgressNotAllowedError):
            await client.get("https://feed.example.test/feed")


def test_every_built_in_adapter_makes_its_client_from_the_capped_class():
    import pathlib

    adapters = pathlib.Path(server.__file__).parent / "adapters"
    plain = {
        path.name: path.read_text(encoding="utf-8").count("httpx.AsyncClient(")
        for path in adapters.glob("*.py")
        if path.name != "base.py"
    }
    capped = {
        path.name
        for path in adapters.glob("*.py")
        if "CappedAsyncClient(" in path.read_text(encoding="utf-8") and path.name != "base.py"
    }

    assert not {name: n for name, n in plain.items() if n}
    assert len(capped) >= 19


class _Creds:
    def get(self, adapter, key):
        return "user@example.test" if key == "email" else "dummy-value-for-test"


@pytest.mark.asyncio
@pytest.mark.httpx_mock(can_send_already_matched_responses=True, assert_all_responses_were_requested=False)
@pytest.mark.parametrize("source", server._FEED_SOURCES + server._VULN_SOURCES, ids=lambda s: s.name)
async def test_every_feed_refuses_an_answer_over_the_limit(source, httpx_mock: HTTPXMock, monkeypatch):
    import inspect

    monkeypatch.setattr(base, "MAX_RESPONSE_BYTES", 50_000)
    httpx_mock.add_response(url=re.compile(r"https://.+"), content=b"[" + b"1," * 60_000 + b"1]")
    kind = type(source.adapter)
    fresh = kind(_Creds()) if inspect.signature(kind).parameters else kind()

    with pytest.raises(base.ResponseTooLargeError):
        await fresh.fetch(time_range="7d")


# ─── 7d. A paging walk with no last page ─────────────────────────────────────


class _Key:
    def get(self, adapter, key):
        return "qfeeds-test-key"


@pytest.mark.asyncio
@pytest.mark.httpx_mock(can_send_already_matched_responses=True)
async def test_qfeeds_stops_at_its_page_limit_and_says_so(httpx_mock: HTTPXMock, monkeypatch):
    from threat_intel_mcp.adapters import qfeeds

    monkeypatch.setattr(qfeeds, "INTER_PAGE_DELAY_SECONDS", 0)
    monkeypatch.setattr(qfeeds, "PAGE_SIZE", 3)
    monkeypatch.setattr(qfeeds, "MAX_PAGES", 4)
    # Every page is full, so nothing ever says "this was the last one".
    httpx_mock.add_response(text="203.0.113.1\n203.0.113.2\n203.0.113.3\n")
    adapter = QFeedsAdapter(_Key())

    result = await asyncio.wait_for(adapter.fetch(feed_types=["malware_ip"]), timeout=10)

    assert len(httpx_mock.get_requests()) == 4
    assert result.feed_types_fetched == ["malware_ip"], "it was consulted, and gave records"
    [note] = result.partial_failure
    assert "stopped at its limit of 4 pages" in note and "malware_ip" in note
    # A walk that stopped early is not served again as if it were whole.
    assert "malware_ip" not in adapter._cache


@pytest.mark.asyncio
async def test_a_qfeeds_walk_that_ends_is_whole(httpx_mock: HTTPXMock, monkeypatch):
    from threat_intel_mcp.adapters import qfeeds

    monkeypatch.setattr(qfeeds, "INTER_PAGE_DELAY_SECONDS", 0)
    monkeypatch.setattr(qfeeds, "PAGE_SIZE", 3)
    httpx_mock.add_response(text="203.0.113.1\n203.0.113.2\n203.0.113.3\n")
    httpx_mock.add_response(text="203.0.113.4\n")

    result = await QFeedsAdapter(_Key()).fetch(feed_types=["malware_ip"])

    assert result.partial_failure == [] and result.record_count == 4


# ─── 7e. An overall deadline on every tool ───────────────────────────────────


@pytest.mark.asyncio
@pytest.mark.httpx_mock(can_send_already_matched_responses=True, assert_all_responses_were_requested=False)
@pytest.mark.parametrize("tool_name", _ALL_SINGLE_FEED_TOOLS)
async def test_a_single_feed_tool_gives_up_on_a_feed_that_never_answers(
    tool_name, httpx_mock: HTTPXMock, monkeypatch
):
    for var in _ALL_CRED_VARS:
        monkeypatch.setenv(var, "dummy-value-for-test")
    monkeypatch.setattr(server, "_TOOL_DEADLINE_SECONDS", 0.05)

    async def never(request):
        await asyncio.sleep(3600)

    httpx_mock.add_callback(never, url=re.compile(r"https://.+"))

    result = await asyncio.wait_for(getattr(server, tool_name)(), timeout=10)

    assert result["coverage_ledger_entry"]["status"] == "unverified"
    assert result["record_count"] == 0
    assert result["error"].endswith("TimeoutError")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("tool", "adapter", "args"),
    [
        ("virustotal_enrich_iocs", "_virustotal", (["203.0.113.7"],)),
        ("epss_enrich_cves", "_epss", (["CVE-2021-44228"],)),
        ("osv_enrich_cves", "_osv", (["CVE-2021-44228"],)),
    ],
)
async def test_an_enrichment_tool_gives_up_too(tool, adapter, args, monkeypatch):
    monkeypatch.setattr(server, "_TOOL_DEADLINE_SECONDS", 0.05)
    monkeypatch.setattr(server, "VT_SECONDS_PER_LOOKUP", 0.0)

    async def never(*_args, **_kwargs):
        await asyncio.sleep(3600)

    monkeypatch.setattr(getattr(server, adapter), "enrich", never)

    result = await asyncio.wait_for(getattr(server, tool)(*args), timeout=10)

    assert result["record_count"] == 0
    assert result["error"].endswith("TimeoutError")


@pytest.mark.asyncio
async def test_a_paced_enrichment_is_given_the_time_its_pace_needs(monkeypatch):
    """VirusTotal is one lookup every 15 seconds by design: fifty of them are
    twelve minutes of honest work, which a flat limit would cut off."""
    limits = []

    class _Timeout:
        def __init__(self, seconds):
            limits.append(seconds)

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

    async def done(*_args, **_kwargs):
        return {"enrichments": [], "record_count": 0}

    monkeypatch.setattr(server.asyncio, "timeout", _Timeout)
    monkeypatch.setattr(server._virustotal, "enrich", done)
    monkeypatch.setattr(server._osv, "enrich", done)

    await server.virustotal_enrich_iocs(["203.0.113.7"] * 50)
    await server.osv_enrich_cves(["CVE-2021-44228"] * 200)

    assert limits[0] >= 300 + 50 * 15
    assert limits[1] >= 300 + 200 * 3


# ─── 14. Caches ──────────────────────────────────────────────────────────────


def test_a_cache_drops_what_has_run_out_and_stops_at_its_limit():
    cache: dict = {}
    now = time.monotonic()
    base.remember(cache, "stale", ("records", now - 1), 4)
    for key in "abcd":
        base.remember(cache, key, ("records", now + 3600), 4)

    assert "stale" not in cache, "an entry past its time goes when another is stored"
    assert len(cache) <= 4

    for key in "efgh":
        base.remember(cache, key, ("records", now + 3600), 4)

    assert len(cache) <= 4 and "h" in cache and "a" not in cache


def test_a_large_cache_is_not_searched_on_every_insert():
    cache: dict = {}
    expiry = time.monotonic() + 3600

    def fill():
        for n in range(60_000):
            base.remember(cache, n, ("record", expiry), 20_000)

    _, seconds = _timed(fill)

    assert len(cache) <= 20_000
    assert seconds < 5.0


class _Window:
    """A feed whose every answer is empty, asked about many different windows."""

    @staticmethod
    def body(url: str) -> dict:
        if "otx.alienvault.com" in url:
            return {"results": [], "next": None}
        if "greynoise" in url:
            return {"data": [], "request_metadata": {"complete": True, "count": 0}}
        if "intel471" in url:
            return {"indicators": [], "indicatorTotalCount": 0}
        if "nvd.nist.gov" in url:
            return {"vulnerabilities": [], "totalResults": 0, "resultsPerPage": 0, "startIndex": 0}
        raise AssertionError(url)


@pytest.mark.asyncio
@pytest.mark.httpx_mock(can_send_already_matched_responses=True, assert_all_responses_were_requested=False)
@pytest.mark.parametrize("name", ["AlienVault OTX", "GreyNoise", "Intel 471", "NVD"])
async def test_a_feed_asked_about_many_windows_keeps_few(name, httpx_mock: HTTPXMock):
    import inspect

    [source] = [s for s in server._FEED_SOURCES + server._VULN_SOURCES if s.name == name]
    httpx_mock.add_callback(lambda request: httpx.Response(200, json=_Window.body(str(request.url))))
    kind = type(source.adapter)
    adapter = kind(_Creds()) if inspect.signature(kind).parameters else kind()

    for days in range(1, 41):
        await adapter.fetch(time_range=f"{days}d")

    assert 0 < len(adapter._cache) <= base.MAX_CACHED_WINDOWS


@pytest.mark.asyncio
@pytest.mark.httpx_mock(can_send_already_matched_responses=True, assert_all_responses_were_requested=False)
async def test_the_lookup_caches_stop_at_their_limit(httpx_mock: HTTPXMock, monkeypatch):
    from threat_intel_mcp.adapters.epss import EPSSAdapter

    monkeypatch.setattr("threat_intel_mcp.adapters.epss.MAX_CVES_PER_CALL", 50)

    def answer(request):
        ids = request.url.params["cve"].split(",")
        return httpx.Response(200, json={"data": [{"cve": cve, "epss": "0.1"} for cve in ids]})

    httpx_mock.add_callback(answer)
    adapter = EPSSAdapter()

    for batch in range(40):
        await adapter.enrich([f"CVE-2026-{batch * 50 + n:05d}" for n in range(50)])

    assert 0 < len(adapter._cache) <= 500


def test_the_known_secret_values_are_bounded_and_the_newest_are_kept(monkeypatch):
    monkeypatch.setattr(audit, "_SECRET_VALUES", {})

    for n in range(5_000):
        audit.register_secret(f"token-{n:06d}-abcdefghij")

    assert len(audit._SECRET_VALUES) <= audit._MAX_SECRET_VALUES
    assert "token-004999-abcdefghij" not in audit.redact_url("sent token-004999-abcdefghij upstream")

    # One that is registered again each time it is used outlives any number of others.
    audit.register_secret("long-lived-key-0123456789")
    for n in range(5_000):
        audit.register_secret(f"other-{n:06d}-abcdefghij")
        if n % 500 == 0:
            audit.register_secret("long-lived-key-0123456789")
    assert "long-lived-key" not in audit.redact_url("sent long-lived-key-0123456789 upstream")


# ─── 15. A window longer than the calendar ───────────────────────────────────


@pytest.mark.parametrize("window", ["36501d", "999999999d", "5215w", "1217mo", "52560001m", "876001h"])
def test_a_window_over_a_hundred_years_is_the_callers_mistake(window):
    with pytest.raises(ValueError, match="Unrecognised time_range"):
        parse_time_range(window)


@pytest.mark.parametrize(
    ("window", "length"),
    [("36500d", timedelta(days=36_500)), ("5214w", timedelta(weeks=5214)), ("7d", timedelta(days=7))],
)
def test_a_window_within_a_hundred_years_is_read(window, length):
    assert parse_time_range(window) == length


class _Counting:
    name, tier = "AlienVault OTX", 3

    def __init__(self, adapter):
        self.adapter, self.calls = adapter, 0

    async def fetch(self, *, time_range, feed_types=None) -> FetchResult:
        self.calls += 1
        return await self.adapter.fetch(time_range=time_range, feed_types=feed_types)


@pytest.mark.asyncio
@pytest.mark.parametrize("name", ["AlienVault OTX", "Intel 471"])
async def test_an_impossible_window_does_not_open_the_circuit(name, httpx_mock: HTTPXMock):
    """The proof from the review: five calls with ``999999999d`` raised
    ``OverflowError`` inside the adapter, which counts against the feed, and the
    sixth caller was told ``circuit_open`` with the feed in perfect health."""
    from threat_intel_mcp.fanout import FeedSource, fan_out
    from threat_intel_mcp.resilience import CircuitBreaker

    [registered] = [s for s in server._FEED_SOURCES if s.name == name]
    adapter = type(registered.adapter)(_Creds())
    breaker = CircuitBreaker(name)
    source = FeedSource(adapter, 3, name, breaker, server._CONFIG_ERRORS)

    async def _no_sleep(_):
        pass

    for _ in range(6):
        result = await fan_out([source], time_range="999999999d", retry_kwargs={"retries": 0, "sleep": _no_sleep})
        error = result["sources_degraded"][0]["error"]
        # The caller's mistake, and told as one: what was wrong with the window.
        assert error.startswith("CallerInputError: Unrecognised time_range: '999999999d'")

    assert breaker.state == "closed"
    assert httpx_mock.get_requests() == []
