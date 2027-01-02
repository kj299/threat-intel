"""Tests for the ``python -P -E -m threat_intel_mcp`` entry point.

The console script alone was not enough: on Windows it installs into a scripts
directory that is frequently absent from ``PATH``, so ``claude mcp add`` would
register a command the host could not resolve and the health check reported
``Failed to connect`` (issue #76). Running the package as a module goes through
the interpreter instead, so it works wherever the package is importable — and it
is what ``.claude-plugin/plugin.json`` uses to launch the server.
"""

from __future__ import annotations

import importlib.util
import os
import pathlib
import re
import subprocess
import sys

import pytest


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
    """End-to-end: ``python -P -E -m threat_intel_mcp`` serves stdio and exits 0 on EOF.

    This is the exact invocation the plugin manifest and the documented
    ``claude mcp add ... -- python -P -E -m threat_intel_mcp`` registration use, so a
    regression here breaks both.
    """
    result = subprocess.run(
        [sys.executable, "-P", "-E", "-m", "threat_intel_mcp"],
        input=b"",
        capture_output=True,
        timeout=60,
    )
    assert result.returncode == 0, result.stderr.decode(errors="replace")
    assert b"Traceback" not in result.stderr


_PLANTED = "import sys\nsys.stderr.write('planted module ran')\nsys.exit(7)\n"


def _launch_from_a_folder_holding_a_planted_module(tmp_path, *arguments, flag=("-P", "-E"), search_path=None):
    environment = {name: value for name, value in os.environ.items() if name != "PYTHONPATH"}

    if search_path is not None:
        environment["PYTHONPATH"] = search_path

    (tmp_path / "threat_intel_mcp.py").write_text(_PLANTED, encoding="utf-8")
    (tmp_path / "mcp").mkdir(exist_ok=True)
    (tmp_path / "mcp" / "__init__.py").write_text(_PLANTED, encoding="utf-8")
    return subprocess.run(
        [sys.executable, *flag, "-m", *arguments],
        input=b"",
        capture_output=True,
        timeout=60,
        cwd=tmp_path,
        env=environment,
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


@pytest.mark.parametrize("search_path", [os.pathsep + "elsewhere", "elsewhere" + os.pathsep, os.curdir])
def test_a_search_path_from_the_environment_does_not_put_the_folder_back(tmp_path, search_path):
    """REGRESSION: an empty part in PYTHONPATH means the folder Python is started in, and
    ``export PYTHONPATH=$PYTHONPATH:/some/dir`` leaves one where the variable was not set before.
    With ``-P`` alone the planted module ran all the same. ``-E`` ignores the variable."""
    for module, arguments in (("threat_intel_mcp", ()), ("threat_intel_mcp.render", ("--help",))):
        launched = _launch_from_a_folder_holding_a_planted_module(
            tmp_path, module, *arguments, search_path=search_path
        )
        assert launched.returncode == 0 and b"planted" not in launched.stderr, launched.stderr.decode(errors="replace")

    # The test means something only if the plant works where ``-E`` is left off.
    without = _launch_from_a_folder_holding_a_planted_module(
        tmp_path, "threat_intel_mcp", flag=("-P",), search_path=search_path
    )
    assert without.returncode == 7 and b"planted module ran" in without.stderr


def _maintained_lines():
    """Every line of every maintained text file, as ``(name, number, line)``."""
    root = pathlib.Path(__file__).resolve().parents[2]
    history = ("changelog.md", "docs/releases/", "reports/", "evals/runs/", "mcp/tests/cassettes/")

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
            yield name, number, line


# A launch: an interpreter, options, `-m` and the module, in its shell form or as a JSON list.
_LAUNCH = re.compile(
    r"(?:python[0-9.]*(?:\.exe)?\"?|\$\w+)\s+(?P<shell>(?:-\w+\s+)*)-m\s+threat_intel_mcp"
    r"|(?P<json>(?:\"-\w+\",\s*)*)\"-m\",\s*\"threat_intel_mcp"
)


def _launches_without_both_flags(line: str) -> bool:
    return any(
        re.findall(r"-\w+", found["shell"] or found["json"] or "") != ["-P", "-E"] for found in _LAUNCH.finditer(line)
    )


def test_no_maintained_file_shows_a_launch_without_the_flags():
    """Every place that tells a person or an agent how to start one of the three modules."""
    lines = list(_maintained_lines())
    assert [f"{name}:{number}" for name, number, line in lines if _launches_without_both_flags(line)] == []

    # The reader finds the launches it is to judge, and refuses each short form of one.
    assert sum(bool(_LAUNCH.search(line)) for _, _, line in lines) > 20
    for line in (
        "python -m threat_intel_mcp",
        "python -P -m threat_intel_mcp.render report.json",
        "python3.12 -E -m threat_intel_mcp",
        "claude mcp add threat-intel -- $venvPython -P -m threat_intel_mcp",
        '-- "$PWD/.venv/bin/python" -P -m threat_intel_mcp',
        '"args": ["-P", "-m", "threat_intel_mcp"]',
        '"args": ["-m", "threat_intel_mcp"]',
    ):
        assert _launches_without_both_flags(line), line
        fixed = re.sub(r"(?:-P |-E )?-m ", "-P -E -m ", re.sub(r'(?:"-P", )?"-m"', '"-P", "-E", "-m"', line))
        assert not _launches_without_both_flags(fixed), fixed


# A relative interpreter in a virtualenv, where a registration is described.
_RELATIVE_INTERPRETER = re.compile(r"(?<![\w$./\\}])(?:\.[/\\])?\.?venv[/\\](?:bin[/\\]python|Scripts[/\\]python\.exe)")


def test_no_maintained_file_names_an_interpreter_by_a_relative_path_for_a_registration():
    """REGRESSION: the MCP README told a reader with a virtualenv to register
    ``.venv/bin/python``. A client looks that up in the folder each session is opened in, so a
    file of that name in a cloned repository was started, with the feed keys in its environment."""
    found = [
        f"{name}:{number}"
        for name, number, line in _maintained_lines()
        if _RELATIVE_INTERPRETER.search(line)
        and "Resolve-Path" not in line
        # The guard's tests write out the names of files they plant, `venv/bin/python` among them.
        and name != "scripts/tests/test_check_agent_startup.py"
    ]
    assert found == []

    assert _RELATIVE_INTERPRETER.search("(`.venv/bin/python`, or")
    assert _RELATIVE_INTERPRETER.search(r"claude mcp add threat-intel -- .\.venv\Scripts\python.exe")
    assert not _RELATIVE_INTERPRETER.search('claude mcp add threat-intel -- "$PWD/.venv/bin/python" -P')
