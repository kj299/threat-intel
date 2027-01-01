"""``digest_feeds.py`` counts what a feed file holds, exactly, and chooses nothing.

The report agent has no shell, so these counts are the ones its report states. A count that
is off, or a list that is cut short without saying so, would put a wrong number into a
report whose whole claim is that its numbers come from the feeds.

Standard library only: no pytest import, no fixtures.
"""

from __future__ import annotations

import json
import pathlib
import sys
import tempfile

_MCP = pathlib.Path(__file__).resolve().parents[1]

sys.path.insert(0, str(_MCP / "scripts"))

import digest_feeds  # noqa: E402

_PAYLOAD = {
    "generated_at": "2027-01-01T05:30:00+00:00",
    "time_range": "7d",
    "iocs": {
        "record_count": 5,
        "iocs": [
            {
                "source": "Feed A",
                "type": "IPv4",
                "value": "198.51.100.7",
                "action": "block",
                "confidence": "High",
                "associated_threat": "malware",
                "tags": ["a", "shared"],
                "first_seen": "2026-12-30T10:00:00+00:00",
                "source_evidence": [{"source": "Feed A"}, {"source": "Feed B"}],
            },
            {
                "source": "Feed A",
                "type": "Domain",
                "value": "one.example",
                "action": "alert",
                "confidence": "High",
                "associated_threat": "malware",
                "tags": ["a"],
                # No zone: read as UTC, so it is the newest of Feed A's three.
                "first_seen": "2026-12-31T23:00:00",
                "source_evidence": [{"source": "Feed A"}, {"source": "Feed A"}],
            },
            {
                "source": "Feed A",
                "type": "IPv4",
                "value": "198.51.100.8",
                "action": "block",
                "confidence": "Low",
                "tags": ["shared"],
                # The same instant as 21:00 UTC on the 30th: later than the first, by the clock.
                "first_seen": "2026-12-31T02:00:00+05:00",
            },
            {
                "source": "Feed B",
                "type": "URL",
                "value": "https://two.example/x",
                "action": "block",
                "confidence": "High",
                "associated_threat": "phishing",
                "tags": [],
                "first_seen": "not a date",
                "last_seen": "2026-12-29T00:00:00Z",
                "source_evidence": [{"source": "Feed B"}, {"source": "Feed A"}, "stray"],
            },
            {"type": "IPv4", "value": "198.51.100.9", "tags": "not a list"},
            "not a record",
        ],
    },
    "vulns": {
        "vulns": [
            {
                "source": "KEV",
                "cve_id": "CVE-2026-0001",
                "exploit_status": "known_exploited",
                "known_ransomware_use": True,
                "cwes": ["CWE-79", "CWE-89"],
                "date_added": "2026-12-28T00:00:00+00:00",
                "source_evidence": [{"source": "KEV"}, {"source": "NVD"}],
            },
            {
                "source": "NVD",
                "cve_id": "CVE-2026-0002",
                "cvss_severity": "HIGH",
                "cwes": ["CWE-79"],
                "published": "2026-12-27T00:00:00+00:00",
            },
        ],
    },
}


def test_every_count_is_the_count_of_the_records_in_the_file():
    found = digest_feeds.digest(_PAYLOAD)
    iocs = found["iocs"]

    # Five records are objects; the stray string is not one and is not counted.
    assert iocs["records"] == 5
    assert {name: entry["records"] for (name, entry) in iocs["by_source"].items()} == {
        "(no source)": 1,
        "Feed A": 3,
        "Feed B": 1,
    }
    assert iocs["by_source"]["Feed A"]["by_type"] == {"IPv4": 2, "Domain": 1}
    assert iocs["by_type"] == {"distinct": 3, "truncated": False, "counts": {"IPv4": 3, "Domain": 1, "URL": 1}, "records_without": 0}
    assert iocs["by_action"]["counts"] == {"block": 3, "alert": 1} and iocs["by_action"]["records_without"] == 1
    assert iocs["associated_threat"] == {
        "distinct": 2,
        "truncated": False,
        "counts": {"malware": 2, "phishing": 1},
        "records_without": 2,
    }
    # A tag is counted once for each record that carries it; a `tags` that is not a list carries none.
    assert iocs["tags"] == {"distinct": 2, "truncated": False, "counts": {"a": 2, "shared": 2}}


def test_corroboration_counts_records_more_than_one_feed_reported():
    found = digest_feeds.digest(_PAYLOAD)

    # The second record names Feed A twice: one feed, so not corroborated. The order a record
    # lists its feeds in does not make a second group.
    assert found["iocs"]["corroborated"] == {"records": 2, "by_sources": {"Feed A + Feed B": 2}}
    assert found["vulns"]["corroborated"] == {"records": 1, "by_sources": {"KEV + NVD": 1}}


def test_the_oldest_and_newest_dates_are_compared_as_instants_and_written_as_the_file_writes_them():
    feed_a = digest_feeds.digest(_PAYLOAD)["iocs"]["by_source"]["Feed A"]

    assert feed_a["first_seen"] == {
        "records": 3,
        "oldest": "2026-12-30T10:00:00+00:00",
        "newest": "2026-12-31T23:00:00",
        # By UTC day, newest first: 02:00 at +05:00 on the 31st is the 30th.
        "newest_days": {"2026-12-31": 1, "2026-12-30": 2},
    }

    feed_b = digest_feeds.digest(_PAYLOAD)["iocs"]["by_source"]["Feed B"]
    # A date that cannot be read is counted as carried and as unreadable, and gives no range.
    assert feed_b["first_seen"] == {"records": 1, "unreadable": 1}
    assert feed_b["last_seen"] == {
        "records": 1,
        "oldest": "2026-12-29T00:00:00Z",
        "newest": "2026-12-29T00:00:00Z",
        "newest_days": {"2026-12-29": 1},
    }
    assert "last_seen" not in feed_a


def test_vulnerability_counts():
    vulns = digest_feeds.digest(_PAYLOAD)["vulns"]

    assert vulns["records"] == 2
    assert vulns["by_source"] == {
        "KEV": {
            "records": 1,
            "date_added": {
                "records": 1,
                "oldest": "2026-12-28T00:00:00+00:00",
                "newest": "2026-12-28T00:00:00+00:00",
                "newest_days": {"2026-12-28": 1},
            },
        },
        "NVD": {
            "records": 1,
            "published": {
                "records": 1,
                "oldest": "2026-12-27T00:00:00+00:00",
                "newest": "2026-12-27T00:00:00+00:00",
                "newest_days": {"2026-12-27": 1},
            },
        },
    }

    assert vulns["by_exploit_status"]["counts"] == {"known_exploited": 1}
    assert vulns["by_exploit_status"]["records_without"] == 1
    assert vulns["known_ransomware_use"]["counts"] == {"true": 1}
    assert vulns["cwes"]["counts"] == {"CWE-79": 2, "CWE-89": 1}


def test_only_the_newest_days_are_counted_by_day_and_every_record_of_such_a_day_is():
    records = [{"source": "F", "first_seen": f"2026-11-{day:02d}T00:00:00Z"} for day in range(1, 21) for _ in range(day)]
    found = digest_feeds.date_range(records, "first_seen")

    assert found["records"] == sum(range(1, 21))
    assert list(found["newest_days"]) == [f"2026-11-{day:02d}" for day in range(20, 20 - digest_feeds.DAYS, -1)]
    assert found["newest_days"]["2026-11-20"] == 20 and found["newest_days"]["2026-11-07"] == 7


def test_a_long_tally_says_it_is_cut_short_and_still_gives_the_exact_number_of_values():
    many = [{"source": "Feed A", "tags": ["tag-%04d" % number] * 1} for number in range(digest_feeds.LIMIT + 5)]
    many.append({"source": "Feed A", "tags": ["tag-0003"]})
    found = digest_feeds.digest({"iocs": {"iocs": many}})["iocs"]["tags"]

    assert found["distinct"] == digest_feeds.LIMIT + 5
    assert found["truncated"] is True
    assert len(found["counts"]) == digest_feeds.LIMIT
    # Most frequent first, then by name: the one tag seen twice leads, and the cut falls at the end.
    assert list(found["counts"])[:2] == ["tag-0003", "tag-0000"]
    assert "tag-%04d" % (digest_feeds.LIMIT + 4) not in found["counts"]

    exact = digest_feeds.digest({"iocs": {"iocs": many[: digest_feeds.LIMIT]}})["iocs"]["tags"]
    assert exact["truncated"] is False and len(exact["counts"]) == exact["distinct"] == digest_feeds.LIMIT


def test_a_file_with_nothing_in_it_counts_to_nothing_and_does_not_raise():
    for payload in ({}, {"iocs": None, "vulns": []}, {"iocs": {"iocs": "no"}, "vulns": {"vulns": [1, 2]}}):
        found = digest_feeds.digest(payload)
        assert found["iocs"]["records"] == 0 and found["vulns"]["records"] == 0
        assert found["iocs"]["by_source"] == {} and found["iocs"]["corroborated"] == {"records": 0, "by_sources": {}}


def test_the_command_writes_the_digest_and_says_which_file_is_right():
    with tempfile.TemporaryDirectory() as folder:
        source = pathlib.Path(folder) / "feed-data.json"
        out = pathlib.Path(folder) / "feed-digest.json"
        source.write_text(json.dumps(_PAYLOAD), encoding="utf-8")

        assert digest_feeds.main([str(source), "--out", str(out)]) == 0

        written = json.loads(out.read_text(encoding="utf-8"))
        assert written == digest_feeds.digest(_PAYLOAD)
        assert list(written)[0] == "about"
        assert "feed-data.json is right" in written["about"] and "untrusted" in written["about"]
        assert written["of_file"] == {"generated_at": "2027-01-01T05:30:00+00:00", "time_range": "7d"}

        source.write_text("[1, 2]", encoding="utf-8")
        assert digest_feeds.main([str(source), "--out", str(out)]) == 1
