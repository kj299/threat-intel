"""Tests of ``scripts/agent_tools.py``: the report agent runs on two programs, each held to a digest.

The action that runs the agent is pinned to a commit, and until 2027-01-02 it
downloaded Bun and Claude Code itself and compared them with nothing this
repository holds. No test here reaches the network: ``urlopen`` is replaced, and
the signatures are made by a key that lives as long as the test does.

``validate.yml`` runs this file in the ``validate`` job too, beside
``test_agent_isolation.py`` and for the same reason: that job is the one check
the branch rule on ``main`` requires.
"""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import pathlib
import re
import shutil
import subprocess
import sys
import zipfile

import pytest
import yaml

ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "agent_tools.py"
WORKFLOW = ROOT / ".github" / "workflows" / "scheduled-report.yml"

_spec = importlib.util.spec_from_file_location("agent_tools", SCRIPT)
tools = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tools)


# --- what is committed ----------------------------------------------------------


def _agent_steps() -> list[dict]:
    return yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]["generate"]["steps"]


def test_the_digests_are_the_ones_for_the_action_the_workflow_runs():
    """The action names the versions it wants in its source, so they move with its commit."""
    lock = json.loads(tools.LOCK.read_text(encoding="utf-8"))
    asked = tools.action_commit(WORKFLOW.read_text(encoding="utf-8"))

    assert lock["action"] == f"anthropics/claude-code-action@{asked}", (
        "scheduled-report.yml runs another commit of claude-code-action than scripts/agent-tools.json was made for. "
        "Run `python3 -I scripts/agent_tools.py lock` and commit the file with the workflow."
    )
    assert sorted(lock["tools"]) == ["bun", "claude"]
    for name, tool in lock["tools"].items():
        assert re.fullmatch(r"[0-9a-f]{64}", tool["sha256"]), name
        assert tool["url"].startswith("https://") and tool["version"] in tool["url"], name


def test_the_agent_job_fetches_both_and_hands_them_to_the_action():
    steps = _agent_steps()
    fetching = [at for at, step in enumerate(steps) if "agent_tools.py" in step.get("run", "")]
    running = [at for at, step in enumerate(steps) if "claude-code-action" in step.get("uses", "")]
    assert len(fetching) == 1 and len(running) == 1 and fetching[0] < running[0]

    assert set(steps[fetching[0]]) == {"name", "if", "run"}
    assert steps[fetching[0]]["run"] == 'python3 -I scripts/agent_tools.py fetch "$RUNNER_TEMP/agent-tools"'
    # The same condition as the agent's own step: fetched whenever the agent runs.
    assert steps[fetching[0]]["if"] == steps[running[0]]["if"]

    given = steps[running[0]]["with"]
    assert given["path_to_bun_executable"] == "${{ runner.temp }}/agent-tools/bun"
    assert given["path_to_claude_code_executable"] == "${{ runner.temp }}/agent-tools/claude"


# --- fetch ------------------------------------------------------------------------


class _Answer(io.BytesIO):
    """What ``urlopen`` gives back: a body to read, and a length that may promise more."""

    def __init__(self, body: bytes, length: int | None = None):
        super().__init__(body)
        self.headers = {"Content-Length": str(len(body) if length is None else length)}


@pytest.fixture
def web(monkeypatch):
    """Addresses and what each answers, in turn. An exception is raised; the last answer is given again."""
    pages: dict[str, list] = {}
    asked: list[str] = []

    def urlopen(url, timeout):
        asked.append(url)
        if url not in pages:
            raise AssertionError(f"nothing is served at {url}")
        answer = pages[url].pop(0) if len(pages[url]) > 1 else pages[url][0]
        if isinstance(answer, Exception):
            raise answer
        return answer if isinstance(answer, _Answer) else _Answer(answer)

    monkeypatch.setattr(tools.urllib.request, "urlopen", urlopen)
    monkeypatch.setattr(tools, "SECONDS_BETWEEN", 0)
    pages_and_log = type("Web", (), {"pages": pages, "asked": asked})
    return pages_and_log


def _zipped(name: str, body: bytes) -> bytes:
    packed = io.BytesIO()
    with zipfile.ZipFile(packed, "w") as archive:
        archive.writestr(name, body)
    return packed.getvalue()


PROGRAM, PACKED = b"#!/bin/sh\necho claude\n", _zipped("bun-linux-x64/bun", b"#!/bin/sh\necho bun\n")


def _lock() -> dict:
    return {"action": "x", "tools": {
        "bun": {"version": "1.0.0", "url": "https://bun.invalid/bun.zip", "member": "bun-linux-x64/bun",
                "sha256": hashlib.sha256(PACKED).hexdigest()},
        "claude": {"version": "2.0.0", "url": "https://claude.invalid/claude",
                   "sha256": hashlib.sha256(PROGRAM).hexdigest()},
    }}


@pytest.fixture
def fetching(tmp_path, monkeypatch, web):
    """Runs ``fetch`` as the workflow does, on a lock file of two small programs."""
    monkeypatch.setattr(tools, "LOCK", tmp_path / "agent-tools.json")
    tools.LOCK.write_text(json.dumps(_lock()), encoding="utf-8")
    web.pages.update({"https://bun.invalid/bun.zip": [PACKED], "https://claude.invalid/claude": [PROGRAM]})
    web.folder = tmp_path / "into" / "agent-tools"
    web.run = lambda: tools.main(["fetch", str(web.folder)])
    return web


def test_fetch_puts_both_programs_in_the_folder(fetching):
    assert fetching.run() == 0
    assert sorted(path.name for path in fetching.folder.iterdir()) == ["bun", "claude"]
    assert (fetching.folder / "claude").read_bytes() == PROGRAM
    assert (fetching.folder / "bun").read_bytes() == b"#!/bin/sh\necho bun\n"
    if sys.platform != "win32":
        assert all(path.stat().st_mode & 0o111 == 0o111 for path in fetching.folder.iterdir())


@pytest.mark.parametrize("name", ["bun", "claude"])
def test_fetch_refuses_a_file_that_is_not_the_recorded_one(fetching, capsys, name):
    url = _lock()["tools"][name]["url"]
    other = _zipped("bun-linux-x64/bun", b"another program") if name == "bun" else b"another program"
    fetching.pages[url] = [other]

    assert fetching.run() == 1
    said = capsys.readouterr().err
    assert said.startswith("FAILED: ") and hashlib.sha256(other).hexdigest() in said and "not installed" in said
    assert not (fetching.folder / name).exists()
    assert [path for path in fetching.folder.rglob("*") if path.name not in ("bun", "claude")] == [], "something was left"
    assert fetching.asked.count(url) == 1, "the wrong file is not asked for again"


@pytest.mark.parametrize("broken", [OSError("reset"), tools.http.client.IncompleteRead(b""), _Answer(PROGRAM[:5], len(PROGRAM))])
def test_fetch_tries_again_when_a_transfer_breaks_or_stops_short(fetching, broken):
    """``http.client`` ends a body that is cut short without a word, which would read as a replaced file."""
    fetching.pages["https://claude.invalid/claude"] = [broken, PROGRAM]
    assert fetching.run() == 0
    assert (fetching.folder / "claude").read_bytes() == PROGRAM


def test_fetch_gives_up_after_its_tries(fetching, capsys):
    fetching.pages["https://claude.invalid/claude"] = [OSError("no route")]
    assert fetching.run() == 1
    assert "could not be read in 5 tries: no route" in capsys.readouterr().err
    assert fetching.asked.count("https://claude.invalid/claude") == tools.ATTEMPTS


# --- lock -------------------------------------------------------------------------

COMMIT = "0123456789abcdef0123456789abcdef01234567"
SOURCE = f"https://raw.githubusercontent.com/anthropics/claude-code-action/{COMMIT}/"
RELEASE = "https://downloads.claude.ai/claude-code-releases/2.1.900/"
SUMS = "https://github.com/oven-sh/bun/releases/download/bun-v1.9.0/SHASUMS256.txt.asc"

needs_gpg = pytest.mark.skipif(shutil.which("gpg") is None, reason="gpg is not installed")


class _Signer:
    """A key made for one test, and what it signs."""

    def __init__(self, home: pathlib.Path):
        home.mkdir(mode=0o700)
        self.gpg = ["gpg", "--homedir", str(home), "--batch", "--quiet", "--passphrase", "", "--pinentry-mode", "loopback"]
        self.run("--quick-generate-key", "test@invalid", "ed25519", "sign", "never")
        self.public = self.run("--armor", "--export")
        listing = self.run("--with-colons", "--fingerprint").decode()
        self.fingerprint = next(line.split(":")[9] for line in listing.splitlines() if line.startswith("fpr"))

    def run(self, *arguments: str, text: bytes = b"") -> bytes:
        return subprocess.run([*self.gpg, *arguments], input=text, check=True, capture_output=True).stdout

    def beside(self, text: bytes) -> bytes:
        return self.run("--detach-sign", text=text)

    def around(self, text: bytes) -> bytes:
        return self.run("--clearsign", text=text)


@pytest.fixture(scope="module")
def signers(tmp_path_factory):
    home = tmp_path_factory.mktemp("g")
    return _Signer(home / "a"), _Signer(home / "b")


def _manifest(version: str = "2.1.900") -> bytes:
    return json.dumps({"version": version, "platforms": {"linux-x64": {"checksum": "c" * 64}}}).encode()


@pytest.fixture
def locking(tmp_path, monkeypatch, web, signers):
    """Runs ``lock`` for a workflow that names ``COMMIT``, on pages signed by the publisher's key."""
    publisher, _ = signers
    workflow = tmp_path / "scheduled-report.yml"
    workflow.write_text(f"      - name: x\n        uses: anthropics/claude-code-action@{COMMIT} # v1.0.999\n", encoding="utf-8")
    monkeypatch.setattr(tools, "WORKFLOW", workflow)
    monkeypatch.setattr(tools, "LOCK", tmp_path / "agent-tools.json")
    monkeypatch.setattr(tools, "CLAUDE_KEY", ("https://key.invalid/claude", publisher.fingerprint))
    monkeypatch.setattr(tools, "BUN_KEY", ("https://key.invalid/bun", publisher.fingerprint))
    web.pages.update({
        SOURCE + "action.yml": [b"      with:\n        bun-version: 1.9.0\n        token: x\n"],
        SOURCE + "src/entrypoints/run.ts": [b'  const claudeCodeVersion = "2.1.900";\n'],
        RELEASE + "manifest.json": [_manifest()],
        RELEASE + "manifest.json.sig": [publisher.beside(_manifest())],
        SUMS: [publisher.around(b"%s  bun-linux-x64-musl.zip\n%s  bun-linux-x64.zip\n" % (b"a" * 64, b"b" * 64))],
        "https://key.invalid/claude": [publisher.public],
        "https://key.invalid/bun": [publisher.public],
    })
    web.run = lambda: tools.main(["lock"])
    return web


@needs_gpg
def test_lock_records_what_the_action_asks_for(locking):
    assert locking.run() == 0
    assert json.loads(tools.LOCK.read_text(encoding="utf-8")) == {
        "action": f"anthropics/claude-code-action@{COMMIT}",
        "tools": {
            "bun": {"version": "1.9.0", "sha256": "b" * 64, "member": "bun-linux-x64/bun",
                    "url": "https://github.com/oven-sh/bun/releases/download/bun-v1.9.0/bun-linux-x64.zip"},
            "claude": {"version": "2.1.900", "sha256": "c" * 64, "url": RELEASE + "linux-x64/claude"},
        },
    }


@needs_gpg
@pytest.mark.parametrize("case", ["claude, another key", "claude, another text", "bun, another key", "bun, another text"])
def test_lock_takes_no_digest_the_publisher_did_not_sign(locking, signers, capsys, case):
    publisher, stranger = signers
    sums = b"%s  bun-linux-x64.zip\n" % (b"d" * 64)
    # The stranger's key is served where the publisher's was, as whoever holds that address could do.
    if case == "claude, another key":
        locking.pages.update({"https://key.invalid/claude": [stranger.public],
                              RELEASE + "manifest.json.sig": [stranger.beside(_manifest())]})
    elif case == "claude, another text":
        locking.pages[RELEASE + "manifest.json"] = [_manifest().replace(b"c" * 64, b"d" * 64)]
    elif case == "bun, another key":
        locking.pages.update({"https://key.invalid/bun": [stranger.public], SUMS: [stranger.around(sums)]})
    else:
        locking.pages[SUMS] = [publisher.around(sums).replace(b"d" * 64, b"e" * 64)]

    assert locking.run() == 1
    assert "not signed by" in capsys.readouterr().err
    assert not tools.LOCK.exists()


@needs_gpg
def test_lock_reads_only_what_the_signature_covers(locking, signers):
    """A signed list may have unsigned lines around it, and the file still verifies."""
    signed = signers[0].around(b"%s  bun-linux-x64.zip\n" % (b"b" * 64))
    locking.pages[SUMS] = [b"%s  bun-linux-x64.zip\n\n" % (b"d" * 64) + signed]
    assert locking.run() == 0
    assert json.loads(tools.LOCK.read_text(encoding="utf-8"))["tools"]["bun"]["sha256"] == "b" * 64


@needs_gpg
def test_lock_refuses_the_signed_manifest_of_another_version(locking, signers, capsys):
    """An older manifest is signed as well as this one, and names a file with known holes."""
    locking.pages.update({RELEASE + "manifest.json": [_manifest("2.1.1")],
                          RELEASE + "manifest.json.sig": [signers[0].beside(_manifest("2.1.1"))]})
    assert locking.run() == 1
    assert "it is the one of 2.1.1" in capsys.readouterr().err
    assert not tools.LOCK.exists()


@needs_gpg
@pytest.mark.parametrize("path, text", [
    ("action.yml", b"        bun-version: ${{ inputs.bun }}\n"),
    ("src/entrypoints/run.ts", b'const claudeCodeVersion = await latest();\n'),
    ("src/entrypoints/run.ts", b'claudeCodeVersion = "2.1.900";\nclaudeCodeVersion = "2.1.901";\n'),
])
def test_lock_stops_when_the_action_no_longer_says_its_version_once(locking, capsys, path, text):
    locking.pages[SOURCE + path] = [text]
    assert locking.run() == 1
    assert "correct this script" in capsys.readouterr().err
    assert not tools.LOCK.exists()


@pytest.mark.parametrize("line, commit", [
    (f"      - uses: anthropics/claude-code-action@{COMMIT} # v1.0.9", COMMIT),
    (f"        uses: Anthropics/Claude-Code-Action@{COMMIT}", COMMIT),
    ("        uses: anthropics/claude-code-action@v1", None),
    (f"        # uses: anthropics/claude-code-action@{COMMIT}", None),
])
def test_the_commit_is_read_from_a_step_that_names_one(line, commit):
    if commit is None:
        with pytest.raises(tools.ToolError, match="the action once and found it 0 times"):
            tools.action_commit(line)
    else:
        assert tools.action_commit(line) == commit
