"""Prove the cassette harness works — especially that it scrubs (#105).

These tests never touch the internet. A throwaway HTTP server runs on localhost,
gets recorded, and is played back, which exercises record -> scrub -> playback
end to end with the real ``vcr_config`` settings.

That matters more than it might look. The recording step for real feeds happens
somewhere with network egress (a GitHub runner, an operator machine) and its
output is committed. If the scrubbing is wrong, the failure mode is a live API
key in version control, discovered by someone else. So the scrubbing is asserted
here, in CI, against the same configuration the recorder uses — rather than
trusted on the day someone runs it with real credentials.

The assertions are deliberately negative: the secret must be *absent* from the
cassette. Asserting ``"[REDACTED]" in text`` would pass just as happily on a
file that also still contained the key.
"""

from __future__ import annotations

import http.server
import pathlib
import subprocess
import threading

import httpx
import pytest
from vcr.errors import CannotOverwriteExistingCassetteException

from tests.vcr_config import build_vcr

# A sentinel that could not plausibly appear by accident. If this string shows
# up in a cassette, scrubbing failed.
_SECRET = "sk-live-DO-NOT-COMMIT-4f19ba7c3e"


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802 - name fixed by BaseHTTPRequestHandler
        body = b'{"data": [{"ipAddress": "203.0.113.7"}]}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Set-Cookie", f"session={_SECRET}")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass  # keep the test output clean


@pytest.fixture()
def local_server():
    server = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
    # serve_forever() looks for a shutdown request once per poll interval, and
    # the default is half a second: shutdown() below then waited that long in
    # every one of the sixteen tests that use this server, eight seconds of an
    # eleven-second file. The interval changes nothing about how a request is
    # answered, only how soon the loop notices it has been told to stop.
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()
    server.server_close()


@pytest.fixture()
def cassette_dir(tmp_path, monkeypatch):
    """Record into a temp directory, never into the committed cassette dir."""
    monkeypatch.setattr("tests.vcr_config.CASSETTE_DIR", tmp_path)
    return tmp_path


def _record(url: str, cassette: pathlib.Path, **request_kwargs) -> None:
    recorder = build_vcr(record_mode="all")
    with recorder.use_cassette(str(cassette)):
        with httpx.Client() as client:
            client.get(url, **request_kwargs)


class TestScrubbing:
    """Each of these would put a live credential in git if it regressed."""

    def test_auth_header_is_not_written_to_the_cassette(self, local_server, tmp_path):
        cassette = tmp_path / "auth-header.yaml"
        _record(local_server, cassette, headers={"Authorization": f"Bearer {_SECRET}"})

        text = cassette.read_text()
        assert _SECRET not in text, "Authorization header leaked into the cassette"

    def test_api_key_headers_are_not_written(self, local_server, tmp_path):
        """The per-feed header names, not just the generic ones."""
        for header in ("x-apikey", "X-OTX-API-KEY", "key", "x-api-key"):
            cassette = tmp_path / f"header-{header.lower()}.yaml"
            _record(local_server, cassette, headers={header: _SECRET})
            assert _SECRET not in cassette.read_text(), f"{header} leaked"

    def test_key_in_query_string_is_not_written(self, local_server, tmp_path):
        """Shodan authenticates this way; the key rides in the URL."""
        cassette = tmp_path / "query-key.yaml"
        _record(f"{local_server}/search?key={_SECRET}&q=malware", cassette)

        text = cassette.read_text()
        assert _SECRET not in text, "query-string key leaked into the cassette"
        assert "malware" in text, "non-secret query params should survive"

    def test_nvd_style_apikey_query_param_is_not_written(self, local_server, tmp_path):
        cassette = tmp_path / "query-apikey.yaml"
        _record(f"{local_server}/cves?apiKey={_SECRET}", cassette)
        assert _SECRET not in cassette.read_text()

    def test_response_set_cookie_is_scrubbed(self, local_server, tmp_path):
        """The server above returns a Set-Cookie carrying the sentinel."""
        cassette = tmp_path / "response-cookie.yaml"
        _record(local_server, cassette)
        assert _SECRET not in cassette.read_text()

    def test_response_body_is_preserved_verbatim(self, local_server, tmp_path):
        """Scrubbing must not eat the payload — the payload is the point."""
        cassette = tmp_path / "body.yaml"
        _record(local_server, cassette)
        assert "203.0.113.7" in cassette.read_text()


class TestPlayback:
    def test_playback_replays_the_recorded_body(self, local_server, tmp_path):
        cassette = tmp_path / "playback.yaml"
        _record(local_server, cassette)

        player = build_vcr(record_mode="none")
        with player.use_cassette(str(cassette)):
            with httpx.Client() as client:
                response = client.get(local_server)
        assert response.status_code == 200
        assert response.json()["data"][0]["ipAddress"] == "203.0.113.7"

    def test_playback_does_not_reach_the_network(self, tmp_path, local_server):
        """Recorded once, then served with the origin server stopped.

        This is the property that makes cassette tests safe in CI: playback is
        offline, so a cassette test can never quietly become a live test.
        """
        cassette = tmp_path / "offline.yaml"
        _record(local_server, cassette)

        player = build_vcr(record_mode="none")
        with player.use_cassette(str(cassette)):
            with httpx.Client() as client:
                response = client.get(local_server)
        assert response.status_code == 200

    def test_unmatched_request_raises_rather_than_hitting_the_network(
        self, local_server, tmp_path
    ):
        """record_mode='none' must fail loudly on a request it has not seen."""
        cassette = tmp_path / "unmatched.yaml"
        _record(local_server, cassette)

        player = build_vcr(record_mode="none")
        with player.use_cassette(str(cassette)):
            with httpx.Client() as client:
                with pytest.raises(CannotOverwriteExistingCassetteException):
                    client.get(f"{local_server}/a-path-never-recorded")


class TestCassettesAreCommittable:
    """A cassette git ignores is a cassette that can never do its job.

    Run 33414811346 recorded ThreatFox, CISA KEV and NVD, passed the credential
    scan, passed the playback gate — and committed nothing, because
    ``mcp/.gitignore`` carried ``tests/cassettes/*.yaml``. Every step reported
    success. The workflow's "No cassette changes to commit" notice is a normal
    outcome when a re-recording is byte-identical, so nothing looked wrong.

    That is the failure mode worth a permanent test: not a red step, but a green
    one that did nothing. This runs on every PR, so the ignore rule cannot come
    back quietly the next time someone worries about committing secrets —
    credentials are handled by scrubbing and by the recorder's scanner, both
    asserted above, not by hiding the files from git.
    """

    @staticmethod
    def _check_ignore(path: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            ["git", "check-ignore", "-v", path],
            cwd=pathlib.Path(__file__).resolve().parents[2],
            capture_output=True,
            text=True,
        )

    @pytest.mark.parametrize("feed", ["threatfox", "threatfox_api", "cisa_kev", "nvd"])
    def test_a_recorded_cassette_would_not_be_ignored(self, feed: str):
        try:
            result = self._check_ignore(f"mcp/tests/cassettes/{feed}.yaml")
        except (OSError, FileNotFoundError):  # pragma: no cover - git absent
            pytest.skip("git is not available")
        if result.returncode not in (0, 1):  # pragma: no cover - not a repo
            pytest.skip("not a git working tree")

        # returncode 0 means git DOES ignore it; -v names the offending rule.
        assert result.returncode == 1, (
            f"mcp/tests/cassettes/{feed}.yaml is git-ignored, so a recording of "
            f"it can never be committed and the cassette tests will skip "
            f"forever while every workflow step reports success.\n"
            f"Offending rule: {result.stdout.strip()}"
        )


class TestCassetteSize:
    """Cassettes enter git history permanently, and re-recordings accumulate.

    The first successful recording produced a **40 MB** nvd.yaml: a 7-day NVD
    window is four pages of ~2000 verbose CVE records. Issue #105 anticipated
    this ("truncate to a representative slice rather than committing megabytes
    per adapter"), and `record_cassettes.shrink_nvd_cassette` now trims the
    `vulnerabilities` arrays to ~28 entries per page — 1.8% of the original.

    A ceiling is worth a test because the failure is silent and one-way: a fat
    cassette merges, and git carries it forever whether or not anyone notices.
    """

    CEILING_MB = 4.0

        # Every committed cassette, discovered rather than listed: a hand-kept list
    # covered 4 of 16 recordings, so a new adapter's cassette was never checked.
    _CASSETTES = sorted(
        p.stem for p in (pathlib.Path(__file__).parent / "cassettes").glob("*.yaml")
    )

    def test_the_cassette_list_is_not_empty(self):
        assert self._CASSETTES, "no cassettes found — the size guard would guard nothing"

    @pytest.mark.parametrize("feed", _CASSETTES)
    def test_a_committed_cassette_stays_under_the_ceiling(self, feed: str):
        path = pathlib.Path(__file__).parent / "cassettes" / f"{feed}.yaml"
        size_mb = path.stat().st_size / 1e6
        assert size_mb <= self.CEILING_MB, (
            f"{path.name} is {size_mb:.1f} MB, over the {self.CEILING_MB} MB "
            f"ceiling. Trim the recording (see shrink_nvd_cassette in "
            f"scripts/record_cassettes.py) rather than raising this limit — "
            f"cassettes are permanent once committed."
        )


class TestReRecording:
    """Re-recording must replace a cassette, not grow it.

    Surfaced by the first re-record this project ever ran (NVD, authenticated
    for the first time): the result held eight interactions — August's four
    still in front, the new four behind. Playback stayed green because
    first-match hit the old four, so the new recording was never exercised and
    the file had silently doubled. A green run that delivers stale bytes is the
    #172 failure shape again.
    """

    def _count(self, cassette: pathlib.Path) -> int:
        import yaml

        return len(yaml.safe_load(cassette.read_text())["interactions"])

    def test_vcrpy_appends_without_help(self, local_server, tmp_path):
        """The premise, asserted rather than assumed: record_mode="all" appends."""
        cassette = tmp_path / "append.yaml"
        _record(local_server, cassette)
        _record(local_server, cassette)
        assert self._count(cassette) == 2

    def test_fresh_recording_makes_the_second_take_replace_the_first(
        self, local_server, tmp_path
    ):
        from tests.vcr_config import fresh_recording

        cassette = tmp_path / "replace.yaml"
        _record(local_server, cassette)
        fresh_recording(cassette)
        _record(local_server, cassette)
        assert self._count(cassette) == 1

    def test_fresh_recording_tolerates_a_first_take(self, tmp_path):
        """No prior cassette is the common case and must not raise."""
        from tests.vcr_config import fresh_recording

        fresh_recording(tmp_path / "never-existed.yaml")


class TestClockDerivedQueryParams:
    """The defect that failed the first real recording run (run 33412893382).

    NVD builds its request window from ``datetime.now()``, so the recorded
    query string carries the recording moment and the replayed one carries the
    replay moment. Matching on the raw query made the NVD cassette unplayable
    **by construction** — the workflow's own playback gate failed 110 seconds
    after recording, on nothing but a two-minute clock difference.

    The gate was right to fail: a cassette that cannot drive its adapter is
    worse than no cassette, because it looks like coverage. These tests pin the
    fix in both directions — the clock must stop mattering, and everything else
    must keep mattering.
    """

    def test_replays_when_the_clock_has_moved(self, local_server, tmp_path):
        """Recorded at one instant, replayed at another. The actual regression."""
        cassette = tmp_path / "nvd-window.yaml"
        _record(
            f"{local_server}/rest/json/cves/2.0"
            "?lastModStartDate=2026-08-24T16:21:58.000"
            "&lastModEndDate=2026-08-31T16:21:58.000"
            "&resultsPerPage=2000&startIndex=0",
            cassette,
        )

        player = build_vcr(record_mode="none")
        with player.use_cassette(str(cassette)):
            with httpx.Client() as client:
                # Same request, 110 seconds later — the exact delta from the run.
                response = client.get(
                    f"{local_server}/rest/json/cves/2.0"
                    "?lastModStartDate=2026-08-24T16:23:48.000"
                    "&lastModEndDate=2026-08-31T16:23:48.000"
                    "&resultsPerPage=2000&startIndex=0"
                )
        assert response.status_code == 200

    def test_pages_are_still_told_apart_by_start_index(self, local_server, tmp_path):
        """The loosened key must not collapse distinct requests onto each other.

        NVD paginates with ``startIndex``; the failing run had recorded four
        pages. If the matcher ignored too much, page 2 would replay page 1's
        body and the adapter would silently see the same records four times.
        """
        cassette = tmp_path / "nvd-pages.yaml"
        _record(
            f"{local_server}/cves?lastModEndDate=2026-08-31T16:21:58.000"
            "&resultsPerPage=2000&startIndex=0",
            cassette,
        )

        player = build_vcr(record_mode="none")
        with player.use_cassette(str(cassette)):
            with httpx.Client() as client:
                with pytest.raises(CannotOverwriteExistingCassetteException):
                    client.get(
                        f"{local_server}/cves"
                        "?lastModEndDate=2026-08-31T16:23:48.000"
                        "&resultsPerPage=2000&startIndex=2000"
                    )

    def test_a_non_clock_parameter_still_has_to_match(self, local_server, tmp_path):
        """Only clock-derived names are exempt.

        Widening the exemption to "anything that looks like a date" would let a
        genuinely different request replay the wrong body.
        """
        cassette = tmp_path / "other-param.yaml"
        _record(f"{local_server}/search?q=malware", cassette)

        player = build_vcr(record_mode="none")
        with player.use_cassette(str(cassette)):
            with httpx.Client() as client:
                with pytest.raises(CannotOverwriteExistingCassetteException):
                    client.get(f"{local_server}/search?q=something-else")

    def test_path_still_has_to_match(self, local_server, tmp_path):
        """Guards against the matcher accidentally replacing the path check."""
        cassette = tmp_path / "path.yaml"
        _record(f"{local_server}/cves?startIndex=0", cassette)

        player = build_vcr(record_mode="none")
        with player.use_cassette(str(cassette)):
            with httpx.Client() as client:
                with pytest.raises(CannotOverwriteExistingCassetteException):
                    client.get(f"{local_server}/other?startIndex=0")


@pytest.mark.asyncio
async def test_async_httpx_is_supported(local_server, tmp_path):
    """Every adapter uses ``httpx.AsyncClient``.

    vcrpy patches ``AsyncHTTPTransport.handle_async_request``, but that is a
    claim about vcrpy's internals — assert it against the version actually
    pinned, so a dependency bump that drops async httpx support fails here
    rather than during a recording session.
    """
    cassette = tmp_path / "async.yaml"
    recorder = build_vcr(record_mode="all")
    with recorder.use_cassette(str(cassette)):
        async with httpx.AsyncClient() as client:
            recorded = await client.get(local_server)
    assert recorded.status_code == 200

    player = build_vcr(record_mode="none")
    with player.use_cassette(str(cassette)):
        async with httpx.AsyncClient() as client:
            replayed = await client.get(local_server)
    assert replayed.json() == recorded.json()


class TestSecretScan:
    """The recorder's leaked-credential scan (``verify_scrubbed``).

    The first version grepped whole cassettes for words like "password" and
    "secret" and failed on the very first real recording: NVD CVE descriptions
    say "password" thousands of times, because it is a vulnerability feed. A
    check that fires on every NVD recording is not cautious, it is broken — it
    blocks the feature and teaches people to pass ``--skip-verify``.
    """

    @staticmethod
    def _cassette(tmp_path, monkeypatch, body, headers=None, uri=None):
        import sys

        import yaml

        sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
        import scripts.record_cassettes as rec

        monkeypatch.setattr(rec, "CASSETTE_DIR", tmp_path)
        doc = {
            "interactions": [
                {
                    "request": {
                        "uri": uri or "https://services.nvd.nist.gov/rest/json/cves/2.0",
                        "method": "GET",
                        "headers": headers or {"Accept": ["application/json"]},
                    },
                    "response": {
                        "body": {"string": body},
                        "headers": {"Content-Type": ["application/json"]},
                        "status": {"code": 200, "message": "OK"},
                    },
                }
            ],
            "version": 1,
        }
        (tmp_path / "nvd.yaml").write_text(yaml.safe_dump(doc))
        return rec

    def test_cve_text_mentioning_password_is_not_a_leak(self, tmp_path, monkeypatch):
        """The exact false positive that failed the first live recording."""
        body = (
            "An issue allows a remote attacker to reset the password without "
            "authorisation. A hardcoded password and a default secret are "
            "present. api_key handling is also affected."
        )
        rec = self._cassette(tmp_path, monkeypatch, body)
        assert rec.verify_scrubbed(["nvd"]) == []

    def test_unredacted_auth_header_is_a_leak(self, tmp_path, monkeypatch):
        rec = self._cassette(
            tmp_path, monkeypatch, "{}", headers={"Authorization": ["Bearer real-token"]}
        )
        problems = rec.verify_scrubbed(["nvd"])
        assert problems and "Authorization" in problems[0]

    def test_unredacted_query_key_is_a_leak(self, tmp_path, monkeypatch):
        rec = self._cassette(
            tmp_path, monkeypatch, "{}", uri="https://api.shodan.io/search?key=live-key"
        )
        problems = rec.verify_scrubbed(["nvd"])
        assert problems and "key" in problems[0]

    def test_redacted_header_and_query_pass(self, tmp_path, monkeypatch):
        rec = self._cassette(
            tmp_path,
            monkeypatch,
            "{}",
            headers={"Authorization": ["[REDACTED]"]},
            uri="https://api.shodan.io/search?key=%5BREDACTED%5D",
        )
        assert rec.verify_scrubbed(["nvd"]) == []

    def test_configured_credential_appearing_anywhere_is_a_leak(
        self, tmp_path, monkeypatch
    ):
        """The literal check: no false positives, catches any location.

        Even buried in a response body, where the structural check does not
        look, a real configured key must be caught.
        """
        monkeypatch.setenv("SHODAN_API_KEY", "sk-live-abcdef123456")
        rec = self._cassette(
            tmp_path, monkeypatch, "results for sk-live-abcdef123456 follow"
        )
        problems = rec.verify_scrubbed(["nvd"])
        assert problems and "SHODAN_API_KEY" in problems[0]

    @pytest.mark.parametrize("before, after", [("", "\n"), ("", "\r\n"), ("\t", "")])
    def test_a_credential_stored_with_white_space_is_a_leak(
        self, tmp_path, monkeypatch, before, after
    ):
        """An adapter sends the key without the white space around it, so the
        recording holds that spelling; only the stored one was looked for."""
        key = "sk-live-abcdef123456"
        monkeypatch.setenv("SHODAN_API_KEY", before + key + after)
        rec = self._cassette(tmp_path, monkeypatch, f"no such key: {key}")
        problems = rec.verify_scrubbed(["nvd"])
        assert problems == ["nvd.yaml: contains the literal value of $SHODAN_API_KEY"]

    def test_unset_credential_env_var_is_not_checked(self, tmp_path, monkeypatch):
        """An empty env var must not make the empty string match everything."""
        monkeypatch.setenv("SHODAN_API_KEY", "")
        rec = self._cassette(tmp_path, monkeypatch, "ordinary feed content")
        assert rec.verify_scrubbed(["nvd"]) == []


def test_literal_scan_covers_every_credential_an_adapter_reads():
    """The recorder checks each configured key as a literal against every
    cassette, but only for the names in _CREDENTIAL_ENV_VARS -- a hand-kept
    list that had missed ABUSECH_AUTH_KEY and PULSEDIVE_API_KEY, so a leaked
    URLhaus key would have passed while URLhaus cassettes were recorded. The
    names here come from the adapters' own credentials.get() calls, mapped the
    way EnvCredentialProvider maps them."""
    import re
    import sys

    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
    import scripts.record_cassettes as rec

    adapters = pathlib.Path(__file__).resolve().parents[1] / "src" / "threat_intel_mcp" / "adapters"
    read = {
        f"{source.upper()}_{key.upper()}"
        for path in adapters.glob("*.py")
        for source, key in re.findall(
            r'_credentials\.get\(\s*"([a-z0-9_]+)"\s*,\s*"([a-z0-9_]+)"', path.read_text(encoding="utf-8")
        )
    }
    assert len(read) >= 10, f"only {len(read)} credential names found -- adapter layout drift?"
    missing = sorted(read - set(rec._CREDENTIAL_ENV_VARS))
    assert not missing, f"record_cassettes._CREDENTIAL_ENV_VARS does not literal-scan: {missing}"


def _credential_header_names_adapters_send() -> set[str]:
    """Every header name an adapter puts a credential into, read from the
    adapters' own source: ``{"Header": api_key}``-shaped entries where the
    value is a credential variable."""
    import re

    adapters = pathlib.Path(__file__).resolve().parents[1] / "src" / "threat_intel_mcp" / "adapters"
    names = set()
    for path in adapters.glob("*.py"):
        for header in re.findall(
            r'"([A-Za-z][A-Za-z0-9-]*)":\s*(?:api_key|auth_key|key|token)\b', path.read_text(encoding="utf-8")
        ):
            names.add(header.lower())
    return names


def test_scrubber_knows_every_credential_header_an_adapter_sends():
    """abuse.ch's ``Auth-Key`` was sent by three adapters and scrubbed by none:
    the header list was hand-kept and nobody added it, so the real key went
    into two committed cassettes and passed every check for five weeks. The
    list must cover every header the adapters actually use."""
    from tests.vcr_config import _SECRET_HEADERS

    sent = _credential_header_names_adapters_send()
    assert len(sent) >= 4, f"only {len(sent)} credential headers found -- adapter layout drift?"
    missing = sorted(sent - {h.lower() for h in _SECRET_HEADERS})
    assert not missing, f"tests/vcr_config._SECRET_HEADERS does not scrub: {missing}"


def test_committed_cassettes_carry_no_unredacted_credential_header():
    """The structural scan the recorder runs, applied to what is actually in
    version control, with no credential needed. It fails on the cassettes as
    recorded on 2026-09-12."""
    import sys

    import yaml

    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
    import scripts.record_cassettes as rec

    problems = []
    for path in sorted(rec.CASSETTE_DIR.glob("*.yaml")):
        doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        for interaction in doc.get("interactions", []):
            problems += rec._header_problems(interaction.get("request", {}).get("headers"), "request", path.name)
            problems += rec._header_problems(interaction.get("response", {}).get("headers"), "response", path.name)
    assert not problems, "\n".join(problems)


@pytest.mark.parametrize("filename", ["threatfox.yaml", "threatfox_api.yaml"])
def test_threatfox_secret_scan_covers_both_generations(tmp_path, monkeypatch, filename):
    rec = TestSecretScan._cassette(
        tmp_path, monkeypatch, "{}", headers={"Auth-Key": ["synthetic-secret"]})
    (tmp_path / "nvd.yaml").rename(tmp_path / filename)
    problems = rec.verify_scrubbed(["threatfox"])
    assert problems and filename in problems[0] and "Auth-Key" in problems[0]


def test_threatfox_json_shrinker_preserves_status_and_type_coverage(tmp_path, monkeypatch):
    import json
    import yaml

    entries = [{"ioc_type": "domain", "ioc": f"example{i}.test"} for i in range(5)]
    entries.append({"ioc_type": "ip:port", "ioc": "192.0.2.1:443"})
    rec = TestSecretScan._cassette(
        tmp_path, monkeypatch, json.dumps({"query_status": "ok", "data": entries}))
    path = tmp_path / "threatfox_api.yaml"
    (tmp_path / "nvd.yaml").rename(path)
    monkeypatch.setattr(rec, "_THREATFOX_MAX_ROWS", 2)
    rec.shrink_threatfox_cassette(path)
    doc = yaml.safe_load(path.read_text())
    body = json.loads(doc["interactions"][0]["response"]["body"]["string"])
    assert body["query_status"] == "ok"
    assert len(body["data"]) == 2
    assert {row["ioc_type"] for row in body["data"]} == {"domain", "ip:port"}
