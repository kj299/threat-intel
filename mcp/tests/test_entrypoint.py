"""Tests for the ``python -P -m threat_intel_mcp`` entry point.

The console script alone was not enough: on Windows it installs into a scripts
directory that is frequently absent from ``PATH``, so ``claude mcp add`` would
register a command the host could not resolve and the health check reported
``Failed to connect`` (issue #76). Running the package as a module goes through
the interpreter instead, so it works wherever the package is importable — and it
is what ``.claude-plugin/plugin.json`` uses to launch the server.
"""

from __future__ import annotations

import importlib.util
import pathlib
import re
import subprocess
import sys


def test_main_module_exists():
    """The package is runnable with ``-m``."""
    assert importlib.util.find_spec("threat_intel_mcp.__main__") is not None


def test_main_module_reexports_the_console_script_entry_point():
    """``-m`` and the console script must start the *same* server.

    ``pyproject.toml`` points the ``threat-intel-mcp`` script at
    ``threat_intel_mcp.server:main``; if these ever diverge, one launch path
    would silently start something else.
    """
    import threat_intel_mcp.__main__ as module
    import threat_intel_mcp.server as server

    assert module.main is server.main


def test_importing_main_module_does_not_start_the_server():
    """Guarded by ``if __name__ == '__main__'``.

    Without the guard, importing the module — which the two tests above do —
    would block on stdio forever.
    """
    source = (
        importlib.util.find_spec("threat_intel_mcp.__main__").origin
    )
    with open(source, encoding="utf-8") as handle:
        assert '__name__ == "__main__"' in handle.read()


def test_module_launch_starts_and_shuts_down_cleanly():
    """End-to-end: ``python -P -m threat_intel_mcp`` serves stdio and exits 0 on EOF.

    This is the exact invocation the plugin manifest and the documented
    ``claude mcp add ... -- python -P -m threat_intel_mcp`` registration use, so a
    regression here breaks both.
    """
    result = subprocess.run(
        [sys.executable, "-P", "-m", "threat_intel_mcp"],
        input=b"",
        capture_output=True,
        timeout=60,
    )
    assert result.returncode == 0, result.stderr.decode(errors="replace")
    assert b"Traceback" not in result.stderr


_PLANTED = "import sys\nsys.stderr.write('planted module ran')\nsys.exit(7)\n"


def _launch_from_a_folder_holding_a_planted_module(tmp_path, *arguments, flag=("-P",)):
    (tmp_path / "threat_intel_mcp.py").write_text(_PLANTED, encoding="utf-8")
    (tmp_path / "mcp").mkdir(exist_ok=True)
    (tmp_path / "mcp" / "__init__.py").write_text(_PLANTED, encoding="utf-8")
    return subprocess.run(
        [sys.executable, *flag, "-m", *arguments],
        input=b"",
        capture_output=True,
        timeout=60,
        cwd=tmp_path,
    )


def test_a_module_planted_in_the_folder_it_is_started_in_is_not_what_runs(tmp_path):
    """REGRESSION: ``python -m threat_intel_mcp`` puts the folder it is started in first on
    the import path, so a ``threat_intel_mcp.py`` in a cloned repository was what an MCP client
    launched, and what the skill's render command ran. ``-P`` leaves that folder off."""
    server = _launch_from_a_folder_holding_a_planted_module(tmp_path, "threat_intel_mcp")
    assert server.returncode == 0 and b"planted" not in server.stderr, server.stderr.decode(errors="replace")

    for module in ("threat_intel_mcp.render", "threat_intel_mcp.custom"):
        shown = _launch_from_a_folder_holding_a_planted_module(tmp_path, module, "--help")
        assert shown.returncode == 0 and b"usage:" in shown.stdout, shown.stderr.decode(errors="replace")

    # The test means something only if the plant works where the flag is left off.
    bare = _launch_from_a_folder_holding_a_planted_module(tmp_path, "threat_intel_mcp", flag=())
    assert bare.returncode == 7 and b"planted module ran" in bare.stderr


def test_no_maintained_file_shows_a_launch_without_the_flag():
    """Every place that tells a person or an agent how to start one of the three modules."""
    root = pathlib.Path(__file__).resolve().parents[2]
    history = ("changelog.md", "docs/releases/", "reports/", "evals/runs/", "mcp/tests/cassettes/")
    bare = re.compile(r"python[0-9.]*(?:\.exe)?\s+-m\s+threat_intel_mcp|\"-m\",\s*\"threat_intel_mcp")
    found = []

    for path in sorted(root.rglob("*")):
        name = path.relative_to(root).as_posix()

        if (
            not path.is_file()
            or path.suffix not in {".md", ".py", ".json", ".yaml", ".yml", ".toml", ".example"}
            or name.startswith(history)
            or any(part.startswith(".") and part != ".claude-plugin" for part in path.relative_to(root).parts[:-1])
            or path == pathlib.Path(__file__).resolve()
        ):
            continue

        for number, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            if bare.search(line) and not re.search(r"\"-P\",\s*$|-P\b", line):
                found.append(f"{name}:{number}")

    assert found == []
