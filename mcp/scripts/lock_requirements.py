"""Write ``mcp/requirements-locked.txt``: every package CI installs, with the digests of its files.

``constraints-dev.txt`` fixes versions. A version is a name, and the file behind it is whatever
the package index serves on the day, so the workflows here install by digest instead: pip is
given this file with ``--require-hashes`` and refuses a file whose SHA-256 is not listed.

Run it by hand after changing ``constraints-dev.txt``::

    python mcp/scripts/lock_requirements.py

It reads each ``name==version`` from ``constraints-dev.txt``, adds the packages that file leaves
to their parents (``PARENT_PINNED``) at the version the parent's own metadata names, and asks
PyPI's JSON API for the SHA-256 of every file of each release. The comment block at the head of
the existing locked file is kept as it is. Read the diff before committing it: a digest that
changes for a version that did not change is a file that was replaced.

Standard library only, and it is never run by a workflow or a test: the one request it makes
is the one a person asked for. ``mcp/tests/test_locked_requirements.py`` checks the written file
against ``constraints-dev.txt`` without the network.
"""

from __future__ import annotations

import json
import pathlib
import re
import sys
import urllib.request
from collections.abc import Callable

_MCP = pathlib.Path(__file__).resolve().parents[1]
CONSTRAINTS = _MCP / "constraints-dev.txt"
LOCKED = _MCP / "requirements-locked.txt"

# (parent, child): constraints-dev.txt does not pin the child, because the parent pins it exactly
# and a second pin only ever disagreed with the first. The locked file needs every package, so
# the child's version is read from the parent's metadata.
PARENT_PINNED = (("httpx2", "httpcore2"), ("pydantic", "pydantic-core"))

_PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([A-Za-z0-9][A-Za-z0-9.!+_-]*)$")

Fetch = Callable[[str, str], dict]


def normal(name: str) -> str:
    """A package name as the index compares names: lower case, runs of ``-_.`` as one ``-``."""
    return re.sub(r"[-_.]+", "-", name).lower()


def read_pins(text: str) -> dict[str, tuple[str, str]]:
    """``{normal name: (name as written, version)}`` for each ``name==version`` line of ``text``."""
    pins: dict[str, tuple[str, str]] = {}

    for line in text.splitlines():
        line = line.split("#")[0].strip()

        if not line:
            continue

        found = _PIN.match(line)

        if not found:
            raise ValueError(f"not a `name==version` line: {line!r}")

        if normal(found.group(1)) in pins:
            raise ValueError(f"pinned twice: {found.group(1)}")

        pins[normal(found.group(1))] = (found.group(1), found.group(2))

    return pins


def fetch_release(name: str, version: str) -> dict:
    """PyPI's record of one release. The host and the scheme are fixed here, not read from input."""
    url = f"https://pypi.org/pypi/{normal(name)}/{version}/json"

    with urllib.request.urlopen(url, timeout=60) as reply:  # noqa: S310 - a fixed https URL
        return json.load(reply)


def child_version(release: dict, child: str) -> str:
    """The exact version of ``child`` that a parent release requires."""
    for requirement in release.get("info", {}).get("requires_dist") or []:
        found = re.match(r"^([A-Za-z0-9._-]+)\s*==\s*([A-Za-z0-9.!+_-]+)\s*(?:;|$)", requirement)

        if found and normal(found.group(1)) == normal(child):
            return found.group(2)

    raise ValueError(f"the parent does not pin {child} exactly; pin it in constraints-dev.txt")


def digests(release: dict, name: str, version: str) -> list[str]:
    """The SHA-256 of every file of a release that has not been withdrawn, sorted."""
    found = sorted(
        {
            item["digests"]["sha256"]
            for item in release.get("urls") or []
            if not item.get("yanked")
        }
    )

    if not found or not all(re.fullmatch(r"[0-9a-f]{64}", digest) for digest in found):
        raise ValueError(f"no usable file digests for {name}=={version}")

    return found


def render(header: str, pins: dict[str, tuple[str, str]], fetch: Fetch) -> str:
    """The locked file's text: ``header``, then each pin with its digests, in name order."""
    pins = dict(pins)

    for parent, child in PARENT_PINNED:
        if normal(child) in pins:
            continue

        if normal(parent) not in pins:
            raise ValueError(f"{parent} is not pinned, so {child} has no version to take")

        (name, version) = pins[normal(parent)]
        pins[normal(child)] = (child, child_version(fetch(name, version), child))

    lines = [header.rstrip("\n"), ""]

    for key in sorted(pins):
        (name, version) = pins[key]
        found = digests(fetch(name, version), name, version)
        lines.append(f"{name}=={version} \\")
        lines.extend(
            f"    --hash=sha256:{digest}" + (" \\" if at < len(found) - 1 else "")
            for (at, digest) in enumerate(found)
        )

    return "\n".join(lines) + "\n"


def read_locked(text: str) -> dict[str, tuple[str, list[str]]]:
    """``{normal name: (version, digests)}`` from a locked file. Anything else in it is an error.

    A locked file holds comments, pins and digests. An option line (another index, a link to
    files, an editable path) would change where pip looks, so none is read past.
    """
    found: dict[str, tuple[str, list[str]]] = {}
    current = None

    for raw in text.splitlines():
        line = raw.strip()

        if not line or line.startswith("#"):
            continue

        digest = re.fullmatch(r"--hash=sha256:([0-9a-f]{64})(?: \\)?", line)
        pin = re.fullmatch(r"([A-Za-z0-9][A-Za-z0-9._-]*)==([A-Za-z0-9][A-Za-z0-9.!+_-]*) \\", line)

        if digest and current is not None:
            found[current][1].append(digest.group(1))
        elif pin and normal(pin.group(1)) not in found:
            current = normal(pin.group(1))
            found[current] = (pin.group(2), [])
        else:
            raise ValueError(f"not a pin or a digest: {line!r}")

    return found


def header_of(text: str) -> str:
    """The comment block at the head of the locked file, which is written by hand and kept."""
    kept = []

    for line in text.splitlines():
        if not line.startswith("#"):
            break

        kept.append(line)

    return "\n".join(kept)


def main() -> int:
    pins = read_pins(CONSTRAINTS.read_text(encoding="utf-8"))
    header = header_of(LOCKED.read_text(encoding="utf-8")) if LOCKED.exists() else "# (no header)"
    text = render(header, pins, fetch_release)
    LOCKED.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {LOCKED.relative_to(_MCP.parent)}: {len(read_locked(text))} packages")
    return 0


if __name__ == "__main__":
    sys.exit(main())
