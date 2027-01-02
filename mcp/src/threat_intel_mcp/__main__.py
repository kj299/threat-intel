"""Module entry point: ``python -P -E -m threat_intel_mcp``.

The ``threat-intel-mcp`` console script (declared in ``pyproject.toml``) is the
usual way to start the server, but it only works when the interpreter's scripts
directory is on ``PATH``. On Windows — particularly with Store-installed Python,
where user scripts land in
``%LOCALAPPDATA%\\Packages\\PythonSoftwareFoundation.Python.3.x_*\\LocalCache\\
local-packages\\Python3x\\Scripts`` and that directory is *not* on ``PATH`` — the
shim is installed but unreachable, so registering the server with

    claude mcp add threat-intel -- threat-intel-mcp

succeeds while the health check reports ``Failed to connect``. Observed on a
Windows 11 host during the first live feed run (issue #76).

``python -P -E -m threat_intel_mcp`` resolves through the interpreter instead of
``PATH``, so it works wherever the package is installed:

    claude mcp add threat-intel -- python -P -E -m threat_intel_mcp

This is also the form the bundled plugin manifest (``.claude-plugin/plugin.json``)
uses to launch the server.

Always with ``-P`` and ``-E``. ``python -m`` alone puts the working directory first on the
import path, and a registered server starts in whatever folder the session was
opened in. A ``threat_intel_mcp.py`` there, or a folder named like any package
this one imports, would then be loaded in place of the installed code, inside
the process that holds the feed credentials: opening a cloned repository would
be enough to run its code. ``-P`` (Python 3.11 and later, which this package
requires anyway) leaves the working directory off the import path, so only the
installed package can answer. ``-E`` ignores ``PYTHONPATH``, which could put the
directory back: an empty part in it means the working directory. Together they
also mean the package has to be installed: running from a source folder without
``pip install`` no longer works.
"""

from __future__ import annotations

from .server import main

if __name__ == "__main__":  # pragma: no cover - exercised by `python -m`
    main()
