"""Validate a scanned Actions feed artifact for a daily report; never fetch secrets.

Run metadata and artifact metadata must come from GitHub's API, not feed content.
An unavailable source is a report input, not a reason to cancel report delivery.
"""

import argparse
import hashlib
import json
import stat
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path


class ArtifactInputError(ValueError):
    """A fixed diagnostic safe to expose in the coverage ledger."""


# The weekly feed file was 94 to 128 MB in the seven runs from 2026-11-16 to
# 2026-12-28 (128,220,188 bytes in the last), and the limit was 128 MiB
# (134,217,728 bytes). Twice that leaves room and still bounds the read.
# mcp/scripts/prefetch_daily_feeds.py writes up to the same size.
MAX_ARTIFACT_BYTES = 256 * 1024 * 1024
# The daily producers upload the feed data alone; scheduled-report.yml adds the
# counts its agent reads. The counts are not read here.
ARCHIVE_MEMBERS = (["feed-data.json"], ["feed-data.json", "feed-digest.json"])


def check_archive(path, artifact):
    """Refuse an archive that is not the file GitHub stored.

    GitHub publishes the SHA-256 of every artifact's archive in the metadata this
    script is given anyway. Without the comparison the file could be any other
    one with the right member name in it.
    """
    if path.stat().st_size > MAX_ARTIFACT_BYTES:
        raise ArtifactInputError("Artifact exceeds 256 MiB input limit")
    with path.open("rb") as stream:
        found = hashlib.file_digest(stream, "sha256").hexdigest()
    if not isinstance(artifact, dict) or artifact.get("digest") != f"sha256:{found}":
        raise ArtifactInputError("Archive digest did not match GitHub")


def read_payload(path, *, archive=False):
    """Read feed-data.json only, under explicit byte limits."""
    if path.stat().st_size > MAX_ARTIFACT_BYTES:
        raise ArtifactInputError("Artifact exceeds 256 MiB input limit")
    if not archive:
        return path.read_bytes()
    with zipfile.ZipFile(path) as zipped:
        members = sorted(zipped.infolist(), key=lambda member: member.filename)
        if [member.filename for member in members] not in ARCHIVE_MEMBERS:
            raise ArtifactInputError("Unexpected archive members")
        if not all(stat.S_ISREG(member.external_attr >> 16) for member in members):
            raise ArtifactInputError("Archive member is not a regular file")
        member = members[0]
        if member.file_size > MAX_ARTIFACT_BYTES:
            raise ArtifactInputError("Uncompressed artifact exceeds 256 MiB limit")
        with zipped.open(member) as stream:
            raw = stream.read(MAX_ARTIFACT_BYTES + 1)
        if len(raw) > MAX_ARTIFACT_BYTES or len(raw) != member.file_size:
            raise ArtifactInputError("Archive member size mismatch")
        return raw


def stamp(value):
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("timestamp requires timezone")
    return parsed.astimezone(timezone.utc)


def zero_fit_counts(block, summary):
    """Accept only strict count-only evidence of a source-producer overflow."""
    counts = summary.get("output_limit")
    if (
        not isinstance(counts, dict)
        or counts.keys() != {"eligible_count", "omitted_count"}
        or any(type(value) is not int for value in counts.values())
        or not 0 < counts["eligible_count"] == counts["omitted_count"]
        or block.get("iocs") != []
        or any(type(count) is not int or count != 0 for count in (
            block.get("record_count"), summary.get("record_count"),
        ))
    ):
        return None
    return counts


def consume(
    payload, run, artifact, jobs, *, report_end, expected_sha, max_age_minutes=120,
    expected_repository="kj299/threat-intel",
):
    result = {
        "source": "ThreatFox",
        "status": "unverified",
        "iocs": [],
        "report_end": report_end.isoformat(),
        "limitations": [
            "get_iocs selects first_seen, not all updated or active IOCs.",
            "Technical access does not establish commercial-use entitlement.",
        ],
    }
    try:
        routes = {
            ".github/workflows/daily-feeds-prefetch.yml": (
                "daily-feed-data",
                "Fetch daily feeds (holds credentials; no agent)",
                {"workflow_dispatch"},
            ),
            ".github/workflows/scheduled-report.yml": (
                "feed-data",
                "Fetch feeds (holds credentials; no agent)",
                {"workflow_dispatch"},
            ),
            ".github/workflows/threatfox-prefetch.yml": (
                "threatfox-feed-data",
                "Fetch ThreatFox (holds credential; no agent)",
                {"schedule", "workflow_dispatch"},
            ),
        }
        route = routes.get(run["path"])
        if (
            run["repository"]["full_name"] != expected_repository
            or route is None
            or run["head_branch"] != "main"
            or run["head_sha"] != expected_sha
            or run["event"] not in route[2]
        ):
            raise ArtifactInputError("unexpected workflow, branch, commit or event")
        if (
            artifact["name"] != route[0]
            or artifact["expired"]
            or artifact["workflow_run"]["id"] != run["id"]
            or artifact["size_in_bytes"] <= 0
        ):
            raise ArtifactInputError("missing, expired or mismatched artifact")
        prefetch = [j for j in jobs["jobs"] if j["name"] == route[1]]
        if len(prefetch) != 1 or prefetch[0]["conclusion"] != "success":
            raise ArtifactInputError("prefetch job did not succeed")
        if payload["time_range"] not in ("24h", "1d"):
            raise ArtifactInputError("artifact is not a 24-hour collection")
        started = stamp(prefetch[0]["started_at"])
        collected = stamp(payload["iocs"]["retrieved_at"])
        generated = stamp(payload["generated_at"])
        if not started <= collected <= generated <= report_end:
            raise ArtifactInputError("inconsistent or future acquisition timestamps")
        if report_end - started > timedelta(minutes=max_age_minutes):
            raise ArtifactInputError("collection exceeds freshness budget")
        block = payload["iocs"]
        summaries = [s for s in block["per_source"] if s["source"] == "ThreatFox"]
        if len(summaries) != 1:
            raise ArtifactInputError("ThreatFox unavailable in this collection")
        summary = summaries[0]
        status = summary["status"]
        counts = None
        if status == "unverified" and run["path"] == ".github/workflows/threatfox-prefetch.yml":
            counts = zero_fit_counts(block, summary)
        if status not in ("consulted", "partial") and counts is None:
            raise ArtifactInputError("ThreatFox unavailable in this collection")
        source_started = stamp(
            summary.get("collection_started_at", started.isoformat())
        )
        source_completed = stamp(
            summary.get("collection_completed_at", collected.isoformat())
        )
        if not started <= source_started <= source_completed <= collected:
            raise ArtifactInputError("inconsistent source acquisition bounds")
        report_start = report_end - timedelta(days=1)
        provenance = {
            "run_url": run["html_url"],
            "run_id": run["id"],
            "commit": run["head_sha"],
            "artifact_id": artifact["id"],
            "generated_at": generated.isoformat(),
            "acquisition_between": [
                source_started.isoformat(), source_completed.isoformat(),
            ],
            "report_start": report_start.isoformat(),
        }
        if counts is not None:
            # This exception to the usual source status gate is count-only.
            # Require explicit source bounds and a successful retrieval stamp,
            # never default them from the job, and never echo feed diagnostics.
            if not (
                "collection_started_at" in summary
                and "collection_completed_at" in summary
                and source_started <= stamp(summary["retrieved_at"]) <= source_completed
            ):
                raise ArtifactInputError("inconsistent source acquisition bounds")
            result.update(
                **provenance,
                upstream_status="unverified",
                upstream_record_count=0,
                upstream_output_limit=counts,
                record_count=0,
                reason="ThreatFox output exceeded 1 MiB; no whole record was exported.",
            )
            return result
        selected = []
        for record in payload["iocs"]["iocs"]:
            # The winning merged record can belong to another provider. Use
            # ThreatFox's own earliest evidence, never that winner's first_seen
            # or a later re-observation that could make an old record look new.
            evidence = record.get("source_evidence") or [record]
            matching = [e for e in evidence if e.get("source") == "ThreatFox"]
            dated = [(stamp(entry["first_seen"]), entry) for entry in matching]
            if dated:
                first_seen, entry = min(dated, key=lambda pair: pair[0])
                if not report_start <= first_seen <= source_completed:
                    continue
                selected.append(
                    {
                        "type": record["type"],
                        "value": record["value"],
                        "source": "ThreatFox",
                        "first_seen": first_seen.isoformat(),
                        "confidence": entry.get("confidence"),
                        "tlp": record.get("tlp"),
                        "source_evidence": matching,
                    }
                )
        result.update(
            status="partial",
            upstream_status=status,
            upstream_record_count=summary.get("record_count"),
            upstream_partial_failure=summary.get("partial_failure", []),
            iocs=selected,
            record_count=len(selected),
            **provenance,
        )
        if "output_limit" in summary:
            result["upstream_output_limit"] = summary["output_limit"]
        if "collection_started_at" in summary:
            result["limitations"].append(
                "Acquisition bounds come from the source-only collector. The interval "
                "before report_end remains unobserved; do not claim complete 24-hour coverage."
            )
        else:
            result["limitations"].append(
                "Per-source retrieval time is absent from this artifact. Acquisition is bounded "
                "by prefetch start and IOC fan-out completion; the remainder before report_end "
                "is unobserved. Do not claim complete 24-hour coverage."
            )
        if summary.get("partial_failure"):
            result["limitations"].append(
                "Upstream also reports partial coverage; preserve artifact caveats."
            )
    except ArtifactInputError as exc:
        result.update(reason=str(exc), record_count=0)
    except (KeyError, TypeError, ValueError, AttributeError):
        result.update(
            reason="Artifact missing, stale, incompatible, or ThreatFox unavailable; "
            "continue report with other verified sources.",
            record_count=0,
        )
    return result


MAX_COMPACT_BYTES = 1024 * 1024


def _json(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def encode_compact(result):
    """Expose a size-limited whole-record prefix without claiming full coverage."""
    encoded = _json(result)
    if len(encoded.encode("utf-8")) <= MAX_COMPACT_BYTES:
        return encoded

    records = result["iocs"]
    total = len(records)
    try:
        ordered = sorted(records, key=lambda row: (row["type"], row["value"]))
        ordered.sort(key=lambda row: stamp(row["first_seen"]), reverse=True)
        if result["status"] != "partial":
            ordered = []
    except (KeyError, TypeError, ValueError, AttributeError):
        ordered = []
    sizes = [0]
    for row in ordered:
        sizes.append(sizes[-1] + len(_json(row).encode("utf-8")))

    def candidate(count, selected):
        message = (
            f"Compact output 1 MiB limit: exported {count} of {total} "
            f"window-matched records; {total - count} omitted "
            "(newest first, whole records)."
        )
        packet = {
            **result,
            "status": "partial" if count else "unverified",
            "iocs": selected,
            "record_count": count,
            "compact_export": {"eligible_count": total, "omitted_count": total - count},
            "limitations": [*result.get("limitations", []), message],
        }
        if not count:
            packet["reason"] = message
        return packet

    lo, hi = 0, len(ordered)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        size = len(_json(candidate(mid, [])).encode("utf-8")) + sizes[mid] + mid - 1
        if size <= MAX_COMPACT_BYTES:
            lo = mid
        else:
            hi = mid - 1
    encoded = _json(candidate(lo, ordered[:lo]))
    if len(encoded.encode("utf-8")) <= MAX_COMPACT_BYTES:
        return encoded
    # Oversized metadata, not just records: retain the fixed diagnostic only.
    return _json(
        {
            "source": "ThreatFox",
            "status": "unverified",
            "iocs": [],
            "record_count": 0,
            "reason": "Compact output metadata exceeds 1 MiB; no records exported.",
        }
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--payload", type=Path)
    source.add_argument("--archive", type=Path)
    for name in ("run", "artifact", "jobs"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--expected-sha", required=True)
    parser.add_argument("--report-end", required=True)
    args = parser.parse_args()
    try:
        run, artifact, jobs = [
            json.loads(getattr(args, name).read_text())
            for name in ("run", "artifact", "jobs")
        ]
        if args.archive:
            check_archive(args.archive, artifact)
        raw_payload = read_payload(
            args.archive or args.payload, archive=bool(args.archive)
        )
        result = consume(
            json.loads(raw_payload), run, artifact, jobs, report_end=stamp(args.report_end), expected_sha=args.expected_sha
        )
        result["source_payload_sha256"] = hashlib.sha256(raw_payload).hexdigest()
    except (OSError, ValueError, zipfile.BadZipFile, RuntimeError) as exc:
        # Only this script's own fixed words say what was wrong with the input.
        cause = str(exc) if isinstance(exc, ArtifactInputError) else "Input unreadable"
        result = {
            "source": "ThreatFox",
            "status": "unverified",
            "iocs": [],
            "reason": f"{cause}; continue report with other verified sources.",
        }
    print(encode_compact(result), end="")


if __name__ == "__main__":
    main()
