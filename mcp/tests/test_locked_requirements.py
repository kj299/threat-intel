"""``requirements-locked.txt`` is what CI installs, by digest, and nothing else is.

Five jobs here hold every feed credential while they install packages: the weekly and the
two daily prefetches, the live feed check and the recorder. Until 2027-01-01 they installed
by version (``-c constraints-dev.txt``), and a
version is a name: the bytes behind it are whatever the index serves that day. The build tool
was not pinned at all: ``pip install -e`` fetched the newest hatchling into a build
environment that ``-c`` does not reach. A review found both. These tests hold the fix:

* the locked file pins exactly what ``constraints-dev.txt`` pins, plus the two packages that
  file leaves to their parents, and every pin carries at least one SHA-256;
* it holds no option that would point pip somewhere else;
* every install a workflow runs is one of the two commands that use it.

Nothing here reaches the network. ``lock_requirements.py`` is tested against a stand-in for
the package index. Standard library only: no pytest import, no YAML parser.
"""

from __future__ import annotations

import pathlib
import re
import sys

_MCP = pathlib.Path(__file__).resolve().parents[1]
_ROOT = _MCP.parent

sys.path.insert(0, str(_MCP / "scripts"))

import lock_requirements as lock  # noqa: E402

_LOCKED = (_MCP / "requirements-locked.txt").read_text(encoding="utf-8")
_CONSTRAINTS = (_MCP / "constraints-dev.txt").read_text(encoding="utf-8")

# The two commands, in the order a job runs them. A job that works inside mcp/ names the same
# files from there.
_HASHED = re.compile(
    r"python -m pip install --require-hashes --no-deps -r (?:mcp/)?requirements-locked\.txt"
)
_PROJECT = re.compile(r"python -m pip install --no-deps --no-build-isolation -e (?:\./mcp|\.)")
_INSTALLS = re.compile(
    r"\b(?:pip3?|uv|poetry|conda|npm|pnpm|yarn|gem|cargo)\b[^#\n]*\b(?:install|add)\b"
    r"|\b(?:pipx|uvx|npx|bunx)\b"
)


def _raises(call, *args) -> str:
    try:
        call(*args)
    except ValueError as error:
        return str(error)

    raise AssertionError("no ValueError")


def _workflow_commands() -> list[tuple[str, str]]:
    """(file, command) for each shell line of a workflow that installs something.

    A line is read as the shell reads it: a comment line is not a command, and a `run:` key or
    a list dash in front of a command is not part of it.
    """
    found = []

    for path in sorted((_ROOT / ".github" / "workflows").glob("*.yml")):
        for raw in path.read_text(encoding="utf-8").splitlines():
            line = re.sub(r"^(?:-\s*)?run:\s*[|>]?[+-]?\s*", "", raw.strip())

            if line and not line.startswith("#") and _INSTALLS.search(line):
                found.append((path.name, line))

    return found


def test_the_locked_file_pins_what_the_constraints_pin_and_the_two_parent_pinned_packages():
    locked = lock.read_locked(_LOCKED)
    pins = lock.read_pins("\n".join(line for line in _CONSTRAINTS.splitlines() if "==" in line))
    children = {lock.normal(child) for (_, child) in lock.PARENT_PINNED}

    assert {name: version for (name, (_, version)) in pins.items()} == {
        name: version for (name, (version, _)) in locked.items() if name not in children
    }
    assert children <= set(locked)
    assert not children & set(pins), "a parent-pinned package is pinned twice"
    # The build tool is in both: it is what `pip install -e` would otherwise fetch unpinned.
    assert {"hatchling", "editables"} <= set(pins)


def test_every_pin_carries_a_digest_and_no_digest_is_listed_twice():
    locked = lock.read_locked(_LOCKED)

    assert len(locked) > 50
    assert all(digests for (_, digests) in locked.values())
    everything = [digest for (_, digests) in locked.values() for digest in digests]
    assert len(everything) == len(set(everything))


def test_a_locked_file_with_anything_but_pins_and_digests_is_refused():
    pin = "a==1 \\\n    --hash=sha256:" + "0" * 64 + "\n"

    assert lock.read_locked("# note\n\n" + pin) == {"a": ("1", ["0" * 64])}

    for planted in (
        "--extra-index-url https://example.invalid/simple\n" + pin,
        "--index-url https://example.invalid/simple\n" + pin,
        "--find-links ./wheels\n" + pin,
        "-e ./elsewhere\n" + pin,
        pin + "b @ https://example.invalid/b.tar.gz\n",
        pin + "b>=1 \\\n    --hash=sha256:" + "1" * 64 + "\n",
        pin + "a==2 \\\n    --hash=sha256:" + "1" * 64 + "\n",
        "--hash=sha256:" + "0" * 64 + "\n",
        "a==1 \\\n    --hash=md5:" + "0" * 32 + "\n",
    ):
        assert "not a pin or a digest" in _raises(lock.read_locked, planted), planted


def test_every_install_in_a_workflow_is_one_of_the_two_commands():
    commands = _workflow_commands()
    other = [
        (name, line)
        for (name, line) in commands
        if not (_HASHED.fullmatch(line) or _PROJECT.fullmatch(line))
    ]

    assert other == []

    # Not vacuous: each workflow that installs at all installs by digest first, and the five
    # that hold feed credentials are all among them.
    by_file: dict[str, list[str]] = {}

    for name, line in commands:
        by_file.setdefault(name, []).append(line)

    assert {
        "scheduled-report.yml",
        "daily-feeds-prefetch.yml",
        "threatfox-prefetch.yml",
        "live-feed-check.yml",
        "record-cassettes.yml",
        "validate.yml",
    } <= set(by_file), sorted(by_file)

    for name, lines in by_file.items():
        assert _HASHED.fullmatch(lines[0]), (name, lines[0])
        assert all(_HASHED.fullmatch(line) or _PROJECT.fullmatch(line) for line in lines)


def test_the_reader_of_workflow_commands_sees_a_plain_install():
    # The check above proves nothing if the pattern stops matching what it is there to refuse.
    for line in (
        'pip install -e "./mcp[dev]" -c mcp/constraints-dev.txt',
        "python -m pip install pyyaml",
        "pip3 install --upgrade pip",
        "uv pip install ruff",
        "pipx run ruff",
        "npm install -g something",
        "npx -y something",
        "uvx something",
    ):
        assert _INSTALLS.search(line), line
        assert not (_HASHED.fullmatch(line) or _PROJECT.fullmatch(line)), line


# --- the script, against a stand-in for the package index ---------------------------------


def _release(digests, requires=(), yanked=()):
    return {
        "info": {"requires_dist": list(requires)},
        "urls": [{"digests": {"sha256": digest}, "yanked": digest in yanked} for digest in digests],
    }


def test_render_writes_each_pin_with_every_digest_in_name_order():
    index = {
        ("Zed", "2"): _release(["b" * 64, "a" * 64]),
        ("alpha_pkg", "1.0"): _release(["c" * 64]),
        ("httpx2", "2.13.1"): _release(["d" * 64], ["httpcore2==2.13.1", "idna"]),
        ("httpcore2", "2.13.1"): _release(["e" * 64]),
        ("pydantic", "2.13.4"): _release(["f" * 64], ['pydantic-core == 2.46.4 ; python_version >= "3.9"']),
        ("pydantic-core", "2.46.4"): _release(["1" * 64, "2" * 64], yanked=["2" * 64]),
    }
    pins = lock.read_pins("Zed==2\nalpha_pkg==1.0  # a note\nhttpx2==2.13.1\npydantic==2.13.4\n")
    text = lock.render("# head\n", pins, lambda name, version: index[(name, version)])

    assert text.startswith("# head\n\nalpha_pkg==1.0 \\\n    --hash=sha256:" + "c" * 64 + "\nhttpcore2==2.13.1 \\\n")
    assert "Zed==2 \\\n    --hash=sha256:" + "a" * 64 + " \\\n    --hash=sha256:" + "b" * 64 + "\n" in text
    assert lock.read_locked(text)["pydantic-core"] == ("2.46.4", ["1" * 64])
    assert list(lock.read_locked(text)) == ["alpha-pkg", "httpcore2", "httpx2", "pydantic", "pydantic-core", "zed"]
    assert lock.header_of(text) == "# head"


def test_render_refuses_a_release_with_no_file_and_a_child_its_parent_does_not_pin():
    pins = lock.read_pins("httpx2==1\npydantic==1\n")
    index = {
        ("httpx2", "1"): _release(["d" * 64], ["httpcore2>=1"]),
        ("pydantic", "1"): _release(["f" * 64], ["pydantic-core==9"]),
        ("pydantic-core", "9"): _release([]),
    }

    assert "does not pin httpcore2 exactly" in _raises(lock.render, "#", pins, lambda n, v: index[(n, v)])

    index[("httpx2", "1")] = _release(["d" * 64], ["httpcore2==3"])
    index[("httpcore2", "3")] = _release(["not a digest"])
    assert "no usable file digests for httpcore2==3" in _raises(lock.render, "#", pins, lambda n, v: index[(n, v)])

    index[("httpcore2", "3")] = _release(["e" * 64])
    assert "no usable file digests for pydantic-core==9" in _raises(lock.render, "#", pins, lambda n, v: index[(n, v)])
    assert "pydantic is not pinned" in _raises(lock.render, "#", lock.read_pins("httpx2==1\n"), lambda n, v: index[(n, v)])


def test_read_pins_refuses_a_line_that_is_not_one_exact_version():
    assert lock.read_pins("# only a comment\n\na.b==1\n") == {"a-b": ("a.b", "1")}

    for planted in ("a>=1", "a", "a==1 --hash=sha256:00", "-r other.txt", "a @ https://example.invalid/a.whl"):
        assert "not a `name==version` line" in _raises(lock.read_pins, planted), planted

    assert "pinned twice" in _raises(lock.read_pins, "a_b==1\nA-B==2\n")
