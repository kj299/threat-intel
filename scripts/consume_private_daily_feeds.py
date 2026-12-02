"""Validate a private companion artifact using independently retrieved GitHub metadata."""
import argparse
import hashlib
import json
import os
import re
import stat
import zipfile
from datetime import timedelta
from pathlib import Path

from consume_daily_feeds import consume
from consume_threatfox import MAX_ARTIFACT_BYTES, ArtifactInputError, read_payload, stamp


def verify(archive, repository, run, artifact, jobs, *, expected_repository,
           expected_repository_id, expected_sha, report_end):
    if not re.fullmatch(r"[0-9a-f]{40}", expected_sha):
        raise ArtifactInputError("An exact trusted SHA is required")
    for repo in (repository, run["repository"], run["head_repository"]):
        if (type(repo["id"]) is not int or repo["id"] != expected_repository_id
                or repo["full_name"] != expected_repository or repo["private"] is not True):
            raise ArtifactInputError("Wrong private repository")
    if repository["visibility"] != "private" or repository["default_branch"] != "main":
        raise ArtifactInputError("Destination is not the configured private main")
    link = artifact["workflow_run"]
    if (link["repository_id"] != expected_repository_id
            or link["head_repository_id"] != expected_repository_id
            or link["head_branch"] != "main" or link["head_sha"] != expected_sha):
        raise ArtifactInputError("Artifact is not bound to the pinned private run")
    created, expires = stamp(artifact["created_at"]), stamp(artifact["expires_at"])
    if not created <= report_end < expires or expires - created > timedelta(hours=25):
        raise ArtifactInputError("Invalid artifact retention or edition bounds")
    info = archive.lstat()
    if (not stat.S_ISREG(info.st_mode)
            or not 0 < info.st_size == artifact["size_in_bytes"] <= MAX_ARTIFACT_BYTES):
        raise ArtifactInputError("Invalid archive size or type")
    with archive.open("rb") as stream:
        archive_digest = hashlib.file_digest(stream, "sha256").hexdigest()
    if artifact["digest"] != "sha256:" + archive_digest:
        raise ArtifactInputError("Archive digest did not match GitHub")
    raw = read_payload(archive, archive=True)
    result = consume(json.loads(raw), run, artifact, jobs, report_end=report_end,
                     expected_sha=expected_sha, expected_repository=expected_repository)
    result["source_payload_sha256"] = hashlib.sha256(raw).hexdigest()
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("archive", "repository", "run", "artifact", "jobs", "out"):
        p.add_argument("--" + name, required=True, type=Path)
    p.add_argument("--expected-repository", required=True)
    p.add_argument("--expected-repository-id", required=True, type=int)
    p.add_argument("--expected-sha", required=True)
    p.add_argument("--report-end", required=True)
    args = p.parse_args()
    try:
        result = verify(args.archive, *[
            json.loads(getattr(args, name).read_text()) for name in ("repository", "run", "artifact", "jobs")
        ], expected_repository=args.expected_repository,
            expected_repository_id=args.expected_repository_id, expected_sha=args.expected_sha,
            report_end=stamp(args.report_end))
        body = json.dumps(result, separators=(",", ":"))
        if len(body.encode()) > MAX_ARTIFACT_BYTES:
            raise ArtifactInputError("Derivative too large")
    except (OSError, ValueError, KeyError, AttributeError, TypeError, zipfile.BadZipFile, RuntimeError):
        result = {"status": "unverified", "candidate_data": None,
                  "reason": "Private handoff unavailable or rejected; continue with other sources."}
        body = json.dumps(result)
    # Use only a caller-owned restrictive workspace. Refuse to follow or replace a pre-existing output.
    fd = os.open(args.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as output:
        output.write(body)
    return 0 if result["status"] == "partial" else 1


if __name__ == "__main__":
    raise SystemExit(main())
