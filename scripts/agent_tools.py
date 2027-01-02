#!/usr/bin/env python3
"""The two programs the report agent runs on, fetched and held to their digests.

``claude-code-action`` is pinned to a commit, and what it starts was not. Left to
itself it takes Bun from a GitHub release page and installs Claude Code with
``curl https://claude.ai/install.sh | bash``. Neither is compared with anything
this repository holds, and both run on the machine that is given the model
credential. ``scheduled-report.yml`` runs this first and hands the action the two
files (``path_to_bun_executable``, ``path_to_claude_code_executable``), which
turns its own downloads off. The packages it then installs for itself carry
SHA-512 digests in its ``bun.lock``, at the same commit.

    python3 -I scripts/agent_tools.py fetch <folder>   what the workflow runs
    python3 -I scripts/agent_tools.py lock             after the action has moved

``fetch`` downloads the files that ``scripts/agent-tools.json`` names, compares
each with its SHA-256, and only then puts it in the folder.

``lock`` rewrites that file for the commit the workflow names. It reads from the
action's source at that commit which versions it asks for, and takes their
digests from the lists the two publishers sign, once each list is shown to be
signed by the key named below. It needs ``gpg`` and changes nothing else. Read
the diff: a digest that changes for a version that did not is a replaced file.

When Dependabot moves the action, ``mcp/tests/test_agent_tools.py`` fails on its
pull request until ``lock`` has been run on that branch. Standard library only.
"""

from __future__ import annotations

import sys

# Run as a script, Python puts this file's folder first on its path, and a file
# there named as a standard module would be imported in its place. The same line
# and the whole reason are in check_agent_isolation.py.
if __name__ == "__main__" and sys.path and not (getattr(sys.flags, "safe_path", False) or sys.flags.isolated):
    del sys.path[0]

import argparse  # noqa: E402
import hashlib  # noqa: E402
import http.client  # noqa: E402
import json  # noqa: E402
import pathlib  # noqa: E402
import re  # noqa: E402
import shutil  # noqa: E402
import subprocess  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import urllib.request  # noqa: E402
import zipfile  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parents[1]
LOCK = ROOT / "scripts" / "agent-tools.json"
WORKFLOW = ROOT / ".github" / "workflows" / "scheduled-report.yml"

ACTION_SOURCE = "https://raw.githubusercontent.com/anthropics/claude-code-action/{commit}/{path}"
CLAUDE_RELEASE = "https://downloads.claude.ai/claude-code-releases/{version}"
BUN_RELEASE = "https://github.com/oven-sh/bun/releases/download/bun-v{version}"

# Where each publisher's key is, and its fingerprint as the publisher gives it: Anthropic on
# https://code.claude.com/docs/en/setup ("Verify the manifest signature"), Bun in dockerhub/debian/Dockerfile of
# oven-sh/bun. Both were read on 2027-01-02. The fingerprint is what counts; the address only says where to ask.
CLAUDE_KEY = ("https://downloads.claude.ai/keys/claude-code.asc", "31DDDE24DDFAB679F42D7BD2BAA929FF1A7ECACE")
BUN_KEY = (
    "https://keys.openpgp.org/vks/v1/by-fingerprint/F3DCC08A8572C0749B3E18888EAB4D40A7B22B59",
    "F3DCC08A8572C0749B3E18888EAB4D40A7B22B59",
)

ATTEMPTS = 5
SECONDS_BETWEEN = 3.0


class ToolError(Exception):
    """Something that must stop the job, in words for whoever reads its log."""


def download(url: str, target: pathlib.Path) -> str:
    """Write what ``url`` answers to ``target`` and return its SHA-256.

    A transfer that fails or stops short is tried again. ``http.client`` reports a body shorter than its
    ``Content-Length`` as the end of the file, so the length is compared here: without that a cut connection would
    read as a replaced file.
    """
    for attempt in range(1, ATTEMPTS + 1):
        digest, size = hashlib.sha256(), 0
        try:
            with urllib.request.urlopen(url, timeout=60) as answer, target.open("wb") as out:
                while chunk := answer.read(1 << 20):
                    digest.update(chunk)
                    size += len(chunk)
                    out.write(chunk)
                promised = answer.headers.get("Content-Length")
            if promised is not None and int(promised) != size:
                raise OSError(f"{size} of {promised} bytes arrived")
            return digest.hexdigest()
        except (OSError, http.client.HTTPException) as error:
            if attempt == ATTEMPTS:
                raise ToolError(f"{url} could not be read in {ATTEMPTS} tries: {error}") from error
            time.sleep(SECONDS_BETWEEN * attempt)
    raise AssertionError("unreachable")


def fetch(folder: pathlib.Path, lock: dict) -> None:
    """Put every tool of ``lock`` in ``folder``, each only once its digest is known to be the recorded one."""
    folder.mkdir(parents=True, exist_ok=True)
    for name, tool in lock["tools"].items():
        with tempfile.TemporaryDirectory(dir=folder) as scratch:
            got = pathlib.Path(scratch) / "download"
            found = download(tool["url"], got)
            if found != tool["sha256"]:
                raise ToolError(
                    f"{tool['url']} has the SHA-256 {found} and not {tool['sha256']}, which {LOCK.name} records for "
                    f"{name} {tool['version']}. It was not installed."
                )
            if "member" in tool:
                inside = pathlib.Path(scratch) / "member"
                with zipfile.ZipFile(got) as archive, archive.open(tool["member"]) as packed, inside.open("wb") as out:
                    shutil.copyfileobj(packed, out)
                got = inside
            got.chmod(0o755)
            got.replace(folder / name)
        print(f"{name} {tool['version']} is in {folder}, its SHA-256 as recorded", flush=True)


def _get(url: str) -> bytes:
    with tempfile.TemporaryDirectory() as scratch:
        target = pathlib.Path(scratch) / "text"
        download(url, target)
        return target.read_bytes()


def _only(pattern: str, text: str, what: str) -> str:
    found = re.findall(pattern, text, re.MULTILINE)
    if len(found) != 1:
        raise ToolError(f"expected {what} once and found it {len(found)} times; read the source and correct this script")
    return found[0]


def signed_text(key: tuple[str, str], text: bytes, signature: bytes | None = None) -> bytes:
    """``text`` if the key signed it. Without ``signature`` the text carries its own, and what comes back is the part
    it covers: a line written above or below the signed part is not in it."""
    address, fingerprint = key
    if shutil.which("gpg") is None:
        raise ToolError("gpg is needed to check the publishers' signatures, and it is not installed")
    with tempfile.TemporaryDirectory() as scratch:
        here = pathlib.Path(scratch)
        gpg = ["gpg", "--homedir", str(here), "--batch", "--no-tty", "--quiet"]
        subprocess.run([*gpg, "--import"], input=_get(address), check=True, capture_output=True)
        (here / "text").write_bytes(text)
        named = [str(here / "text")]
        if signature is not None:
            (here / "signature").write_bytes(signature)
            named.insert(0, str(here / "signature"))
        covered = [] if signature is not None else ["--output", str(here / "covered")]
        done = subprocess.run([*gpg, "--status-file", str(here / "status"), *covered, "--verify", *named],
                              capture_output=True, check=False)
        signers = [line.split()[-1] for line in (here / "status").read_text().splitlines()
                   if line.startswith("[GNUPG:] VALIDSIG ")]
        if done.returncode != 0 or signers != [fingerprint]:
            raise ToolError(f"a list is not signed by {fingerprint}: gpg ended with {done.returncode} and names {signers}")
        return text if signature is not None else (here / "covered").read_bytes()


def action_commit(workflow: str) -> str:
    """The commit of the action in the workflow's text."""
    return _only(r"(?i)^\s*(?:-\s+)?uses:\s*anthropics/claude-code-action@([0-9a-f]{40})\b", workflow, "the action")


def make_lock(commit: str) -> dict:
    """What ``scripts/agent-tools.json`` holds for the action at ``commit``."""
    source = {path: _get(ACTION_SOURCE.format(commit=commit, path=path)).decode()
              for path in ("action.yml", "src/entrypoints/run.ts")}
    bun = _only(r"^\s*bun-version:\s*([0-9]+\.[0-9]+\.[0-9]+)\s*$", source["action.yml"], "Bun's version")
    claude = _only(r'claudeCodeVersion = "([0-9]+\.[0-9]+\.[0-9]+)"', source["src/entrypoints/run.ts"],
                   "Claude Code's version")

    release = CLAUDE_RELEASE.format(version=claude)
    manifest = json.loads(signed_text(CLAUDE_KEY, _get(f"{release}/manifest.json"), _get(f"{release}/manifest.json.sig")))
    if manifest["version"] != claude:
        raise ToolError(f"the manifest at {release} is signed, and it is the one of {manifest['version']}")

    release_bun = BUN_RELEASE.format(version=bun)
    sums = signed_text(BUN_KEY, _get(f"{release_bun}/SHASUMS256.txt.asc")).decode()
    return {
        "action": f"anthropics/claude-code-action@{commit}",
        "tools": {
            "bun": {
                "version": bun,
                "url": f"{release_bun}/bun-linux-x64.zip",
                "sha256": _only(r"^([0-9a-f]{64})  bun-linux-x64\.zip$", sums, "Bun's digest"),
                "member": "bun-linux-x64/bun",
            },
            "claude": {
                "version": claude,
                "url": f"{release}/linux-x64/claude",
                "sha256": manifest["platforms"]["linux-x64"]["checksum"],
            },
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    fetching = commands.add_parser("fetch", help="download the recorded files, compare them, and put them in a folder")
    fetching.add_argument("folder", type=pathlib.Path)
    commands.add_parser("lock", help=f"rewrite {LOCK.name} for the commit the workflow names")
    asked = parser.parse_args(argv)
    try:
        if asked.command == "fetch":
            fetch(asked.folder, json.loads(LOCK.read_text(encoding="utf-8")))
        else:
            made = make_lock(action_commit(WORKFLOW.read_text(encoding="utf-8")))
            LOCK.write_text(json.dumps(made, indent=2) + "\n", encoding="utf-8")
            for name, tool in made["tools"].items():
                print(f"{name} {tool['version']}  {tool['sha256']}")
    except ToolError as error:
        print(f"FAILED: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
