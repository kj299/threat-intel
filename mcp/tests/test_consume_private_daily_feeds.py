"""Offline, non-sensitive fixtures for the private feed handoff."""
import copy
import hashlib
import json
import stat
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[2] / "scripts"
sys.path.insert(0, str(SCRIPTS))

from consume_daily_feeds import REGISTRY  # noqa: E402
from consume_private_daily_feeds import verify  # noqa: E402
from consume_threatfox import ArtifactInputError, stamp  # noqa: E402

SHA = "c" * 40
NAME = "fixture/private-feeds"
REPO = {"id": 42, "full_name": NAME, "private": True, "visibility": "private",
        "default_branch": "main"}
END = "2026-11-30T12:00:00Z"
WHEN = "2026-11-30T11:41:00Z"


class PrivateHandoffTest(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.root = Path(d.name)
        self.archive = self.root / "fixture.zip"
        self.repository = copy.deepcopy(REPO)
        self.run = {"repository": dict(REPO), "head_repository": dict(REPO),
                    "path": ".github/workflows/daily-feeds-prefetch.yml",
                    "head_branch": "main", "head_sha": SHA, "event": "workflow_dispatch",
                    "status": "completed", "conclusion": "success", "id": 17,
                    "html_url": "https://example.invalid/test"}
        self.jobs = {"jobs": [{"name": "Fetch daily feeds (holds credentials; no agent)",
                              "conclusion": "success", "run_id": 17, "started_at": WHEN,
                              "completed_at": WHEN}]}
        self.payload = {"generated_at": WHEN, "time_range": "24h", "daily_contract": {
            "version": 1, "registry": REGISTRY, "collection_started_at": WHEN}}
        for section, names in REGISTRY.items():
            self.payload[section] = {section: [], "record_count": 0, "retrieved_at": WHEN,
                                     "per_source": [{"source": name, "status": "consulted",
                                                     "record_count": 0} for name in names]}
        self.artifact = {"name": "daily-feed-data", "id": 86, "expired": False,
                         "created_at": WHEN, "expires_at": "2026-12-01T11:41:00Z",
                         "workflow_run": {"id": 17, "repository_id": 42,
                                          "head_repository_id": 42, "head_branch": "main",
                                          "head_sha": SHA}}
        self.build()

    def build(self, name="feed-data.json"):
        entry = zipfile.ZipInfo(name)
        entry.create_system = 3
        entry.external_attr = (stat.S_IFREG | 0o600) << 16
        with zipfile.ZipFile(self.archive, "w") as z:
            z.writestr(entry, json.dumps(self.payload))
        raw = self.archive.read_bytes()
        self.artifact.update(size_in_bytes=len(raw), digest="sha256:" + hashlib.sha256(raw).hexdigest())

    def verify(self):
        return verify(self.archive, self.repository, self.run, self.artifact, self.jobs,
                      expected_repository=NAME, expected_repository_id=42, expected_sha=SHA,
                      report_end=stamp(END))

    def test_cli_writes_restricted_verified_result(self):
        cmd = [sys.executable, str(SCRIPTS / "consume_private_daily_feeds.py"),
               "--archive", str(self.archive), "--expected-repository", NAME,
               "--expected-repository-id", "42", "--expected-sha", SHA, "--report-end", END]
        for key in ("repository", "run", "artifact", "jobs"):
            location = self.root / (key + ".json")
            location.write_text(json.dumps(getattr(self, key)))
            cmd += ["--" + key, str(location)]
        out = self.root / "result.json"
        result = subprocess.run(cmd + ["--out", str(out)], check=True, capture_output=True)
        self.assertFalse(result.stdout or result.stderr)
        self.assertEqual(0o600, stat.S_IMODE(out.stat().st_mode))
        parsed = json.loads(out.read_text())
        self.assertEqual("partial", parsed["status"])
        self.assertEqual(16, len(parsed["coverage"]))
        self.assertEqual("partial", parsed["threatfox"]["status"])
        self.assertEqual(self.payload, parsed["candidate_data"])

    def test_reject_wrong_repository_and_visibility(self):
        for key, value in (("visibility", "public"), ("visibility", "internal"), ("id", 999)):
            with self.subTest(key=key, value=value):
                self.repository = dict(REPO, **{key: value})
                with self.assertRaises(ArtifactInputError):
                    self.verify()

    def test_reject_foreign_head_and_wrong_artifact_sha(self):
        self.run["head_repository"]["id"] = 43
        with self.assertRaises(ArtifactInputError):
            self.verify()
        self.run["head_repository"]["id"] = 42
        self.artifact["workflow_run"]["head_sha"] = "a" * 40
        with self.assertRaises(ArtifactInputError):
            self.verify()

    def test_reject_tampered_archive_and_traversal(self):
        self.artifact["digest"] = "sha256:" + "0" * 64
        with self.assertRaises(ArtifactInputError):
            self.verify()
        self.build("../feed-data.json")
        with self.assertRaises(ArtifactInputError):
            self.verify()

    def test_reject_stale_collection(self):
        self.jobs["jobs"][0]["started_at"] = "2026-11-30T08:00:00Z"
        result = self.verify()
        self.assertEqual("unverified", result["status"])
        self.assertIsNone(result["candidate_data"])

    def test_reject_expired_or_future_artifact(self):
        self.artifact["expires_at"] = END
        with self.assertRaises(ArtifactInputError):
            self.verify()
        self.artifact["expires_at"] = "2026-12-01T12:03:00Z"
        self.artifact["created_at"] = "2026-11-30T12:03:00Z"
        with self.assertRaises(ArtifactInputError):
            self.verify()


if __name__ == "__main__":
    unittest.main()
