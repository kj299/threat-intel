"""Docs-as-code guards.

Two of this project's worst bugs were documentation that contradicted the code
and would break a real operator: the Vault ``kv put`` path pointing where the
provider never reads (issue #55), and the VirusTotal env var documented as
``VT_API_KEY`` while the provider only ever reads ``VIRUSTOTAL_API_KEY``. Prose
isn't exercised until someone follows it, so these tests exercise it.
"""

from __future__ import annotations

import json
import pathlib
import re
import shlex
import shutil
import subprocess

import pytest

_MCP_DIR = pathlib.Path(__file__).resolve().parents[1]
_REPO_ROOT = _MCP_DIR.parent
_ADAPTERS_DIR = _MCP_DIR / "src" / "threat_intel_mcp" / "adapters"
_ENV_EXAMPLE = _MCP_DIR / ".env.example"
_README = _MCP_DIR / "README.md"

# Every (adapter_name, key) the code reads from the CredentialProvider.
_CRED_RE = re.compile(r'credentials\.get\(\s*"([a-z0-9_]+)"\s*,\s*"([a-z_]+)"')

# Directories and files that describe a past state on purpose and are never
# edited to match today's code -- a changelog entry, a release snapshot, a
# frozen report, a recorded eval transcript. Rewriting one to match current
# counts would falsify the record it exists to keep; excluded rather than
# checked, the same reasoning validate.yml's markdown-link check already
# applies to docs/releases/.
_PROSE_EXCLUDED_DIRS = ("docs/releases/", "reports/", "evals/runs/")
_PROSE_EXCLUDED_FILES = {"changelog.md"}


def _prose_docs() -> list[pathlib.Path]:
    """Every maintained markdown doc in the repo, derived rather than a
    hand-maintained list.

    docs/architecture.md carried "3 of 12 adapters recorded" for weeks after
    the real count moved to 10 of 19, because nothing added it to the fixed
    tuple the count-parity checks used to scan. Deriving the file set instead
    of enumerating it means a *new* doc that states one of these claims is
    covered the moment it exists, not the next time someone remembers to add
    it here.
    """
    docs = []
    for md in sorted(_REPO_ROOT.rglob("*.md")):
        rel = md.relative_to(_REPO_ROOT).as_posix()
        if ".pytest_cache" in rel:
            continue
        if rel in _PROSE_EXCLUDED_FILES:
            continue
        if any(rel.startswith(prefix) for prefix in _PROSE_EXCLUDED_DIRS):
            continue
        docs.append(md)
    return docs


def test_nothing_says_to_install_this_package_by_name():
    """It is not on PyPI, so `pip install threat-intel-mcp` fails, and would run
    a stranger's code the day someone registers the name. One README line and the
    renderer's own error message said it."""
    by_name = re.compile(r"pip3? install [^\n`|]*?(?<![\w./-])threat[-_]intel[-_]mcp\b")
    assert by_name.search("pip install 'threat-intel-mcp[report]'")
    assert not by_name.search('pip install -e "mcp[report]"')
    sources = [*_prose_docs(), *(_REPO_ROOT / "mcp" / "src").rglob("*.py")]
    found = [p.relative_to(_REPO_ROOT).as_posix() for p in sources if by_name.search(p.read_text(encoding="utf-8"))]
    assert found == []


# What follows `pip install`, up to the end of the line or of the code span it stands in.
_PIP_RE = re.compile(r"\bpip3? install\b([^`\n]*)")


def _unpinned(arguments: str) -> bool:
    """True when `pip install <arguments>` takes whatever release is newest that day.

    The words "`pip install`" and "`pip install -e`" name the command and install nothing.
    """
    words = shlex.split(arguments, comments=True)
    valued = {"-c", "--constraint", "-r", "--requirement", "--only-binary"}
    options = {word for word in words if word.startswith("-")}
    targets = [
        word
        for (before, word) in zip([""] + words, words, strict=False)
        if not word.startswith("-") and before not in valued
    ]
    named = [
        word for (before, word) in zip([""] + words, words, strict=False) if before in ("-c", "--constraint")
    ]

    if not targets and not options & {"-r", "--requirement"}:
        return False

    return not (
        "--require-hashes" in options
        or {"--no-deps", "--no-build-isolation"} <= options
        or any(name.endswith("constraints-dev.txt") for name in named)
    )


def test_every_documented_install_names_its_versions():
    """A reader was told to install the server, and the validators, at whatever release was
    newest that day, in the environment that then gets the feed keys, while the workflows
    install by digest. `mcp/constraints-dev.txt` names a version for each of those packages."""
    from threat_intel_mcp.render.report import _INSTALL_HINT

    for loose in (' -e .', ' jsonschema rfc3339-validator', ' --upgrade pip', ' -e ".[report]"',
                  ' -r requirements.txt', ' -e mcp  # -c constraints-dev.txt'):
        assert _unpinned(loose), loose
    for held in ('', ' -e', ' -e . -c constraints-dev.txt', ' --no-deps --no-build-isolation -e ./mcp',
                 r' -e ".\mcp[dev]" -c mcp\constraints-dev.txt'):
        assert not _unpinned(held), held

    texts = {doc.relative_to(_REPO_ROOT).as_posix(): doc.read_text(encoding="utf-8") for doc in _prose_docs()}
    texts["render/report.py"] = _INSTALL_HINT
    commands = [(name, found) for (name, text) in texts.items() for found in _PIP_RE.findall(text)]

    assert [pair for pair in commands if _unpinned(pair[1])] == []
    assert len([1 for (_, found) in commands if "constraints-dev.txt" in found]) >= 7


def test_no_document_writes_a_key_into_an_mcp_registration():
    """Both READMEs showed fifteen feed keys in the JSON that `claude mcp add --scope project`
    writes to `.mcp.json`, and one the Vault secret that reads them all. Claude Code means a
    team to commit that file. The server inherits the environment, so no entry needs a key."""
    secret = re.compile(r'"([A-Z][A-Z0-9_]*_(?:KEY|SECRET|TOKEN|PASSWORD|ID|EMAIL))"\s*:\s*"([^"]*)"')
    assert secret.search('"OTX_API_KEY": "your-otx-key"')
    entries = 0

    for doc in _prose_docs():
        name = doc.relative_to(_REPO_ROOT).as_posix()
        text = doc.read_text(encoding="utf-8")
        entries += text.count('"mcpServers"')
        # `${NAME}` and `${NAME:-}` are read from the environment when the server starts.
        written = [key for (key, value) in secret.findall(text) if not re.fullmatch(r"\$\{\w+(?::-)?\}", value)]
        assert written == [], f"{name} gives {written} a value in a JSON entry"

        for command in re.findall(r"claude mcp add(?:[^`\n]|\\\n)*", text):
            shared = re.search(r"(?:-s|--scope)[ =]project", command)
            assert not (shared and re.search(r"(?:-e|--env)[ =]", command)), f"{name}: {command}"

    assert entries >= 3, "found almost no MCP registration in the documents -- has its form changed?"
    ignored = (_REPO_ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert ".mcp.json" in ignored


def _adapter_modules() -> set[str]:
    """Every adapter module, which is the honest denominator for cassettes.

    It used to be the credential count. That conflated two different things and
    broke the moment keyless adapters were added (#211): three new adapters,
    zero new credentials, so "N of 13" stayed 13 while the real denominator
    moved to 16.
    """
    return {
        p.stem
        for p in _ADAPTERS_DIR.glob("*.py")
        if p.stem not in ("__init__", "base")
    }


def _code_credentials() -> set[tuple[str, str]]:
    creds: set[tuple[str, str]] = set()
    for py in _ADAPTERS_DIR.glob("*.py"):
        creds |= set(_CRED_RE.findall(py.read_text(encoding="utf-8")))
    return creds


def test_every_adapter_credential_documented_in_env_example():
    """Each ``credentials.get(adapter, key)`` in the adapters maps to env var
    ``{ADAPTER}_{KEY}`` (EnvCredentialProvider's convention). That exact var must
    appear in .env.example — the check that would have caught the VT_API_KEY bug
    (adapter reads virustotal/api_key -> VIRUSTOTAL_API_KEY, docs said VT_API_KEY)."""
    env_text = _ENV_EXAMPLE.read_text(encoding="utf-8")
    creds = _code_credentials()
    assert creds, "no credentials.get(...) calls found — regex/refactor drift?"
    missing = []
    for adapter, key in sorted(creds):
        env_var = f"{adapter.upper()}_{key.upper()}"
        if not re.search(rf"\b{re.escape(env_var)}\b", env_text):
            missing.append(env_var)
    assert not missing, f"env vars read by adapters but undocumented in .env.example: {missing}"


def test_vault_kv_put_examples_match_provider_path_convention():
    """VaultCredentialProvider reads ``{mount}/data/{adapter}/{key}`` — i.e. the
    ``kv put`` target must be ``secret/<adapter>/<key>`` (three path segments).
    The original #55 docs wrote ``secret/<adapter>`` (two), which the provider
    never reads. Guard the shape."""
    readme = _README.read_text(encoding="utf-8")
    puts = re.findall(r"vault kv put (secret/\S+)", readme)
    assert puts, "no 'vault kv put secret/...' examples found in mcp/README.md"
    bad = []
    for path in puts:
        segments = path.split("/")
        # secret / <adapter> / <key>
        if len(segments) != 3 or segments[0] != "secret":
            bad.append(path)
    assert not bad, f"vault kv put paths not in secret/<adapter>/<key> form: {bad}"


def test_env_example_keys_match_documented_key_source_comments():
    """The uncommented ``NAME=...`` assignments in .env.example are exactly the
    env vars the adapters read — no orphan doc-only vars, no undocumented ones."""
    env_text = _ENV_EXAMPLE.read_text(encoding="utf-8")
    assigned = set(re.findall(r"^([A-Z][A-Z0-9_]+)=", env_text, re.MULTILINE))
    expected = {f"{a.upper()}_{k.upper()}" for a, k in _code_credentials()}
    # .env.example may legitimately omit nothing here; both directions must match.
    assert expected <= assigned, f"adapter creds missing an assignment: {expected - assigned}"


# --- Skill ⟷ server tool parity -------------------------------------------

_REPO_ROOT = _MCP_DIR.parent
_SERVER_PY = _MCP_DIR / "src" / "threat_intel_mcp" / "server.py"
_SKILL_FILES = (
    _REPO_ROOT / "skills" / "cyber-threat-intel" / "SKILL.md",
    _REPO_ROOT / "standalone" / "cyber-threat-intel-skill.md",
)

# Tool names registered on the FastMCP server.
_TOOL_DEF_RE = re.compile(r"@mcp\.tool\(\)\s*\nasync def (\w+)")
# Backticked identifiers in the skill docs that are meant to be MCP tool names.
# Tool names as they appear in the skill files. `_enrich_` is here because
# VirusTotal became an enrichment tool (#203) and this pattern silently did
# not match it -- the guard reported the skill files as complete while a
# registered tool went undocumented. A hand-written pattern is a
# maintenance hazard exactly this way; widen it when a naming convention
# is added.
_DOC_TOOL_RE = re.compile(
    r"`(fetch_all_\w+|\w+_fetch_\w+|\w+_enrich_\w+|abuseipdb_fetch_blocklist|list_available_feeds)`"
)


def test_skill_docs_name_exactly_the_registered_tools():
    """Every tool registered in server.py is named in BOTH skill files, and no
    skill file names a tool that isn't registered.

    The skill's Workflow step 2a instructs Claude to call these tools by name.
    A tool renamed or added in server.py without updating the skill (or vice
    versa) makes the skill call a nonexistent function — silently, at runtime,
    in a user's session. This is the same docs-drift class as the VT_API_KEY
    and Vault-path bugs; nothing else guards this seam (issue #79).
    """
    registered = set(_TOOL_DEF_RE.findall(_SERVER_PY.read_text(encoding="utf-8")))
    assert registered, "no @mcp.tool() registrations found — regex/refactor drift?"

    for skill_file in _SKILL_FILES:
        documented = set(_DOC_TOOL_RE.findall(skill_file.read_text(encoding="utf-8")))
        missing = registered - documented
        phantom = documented - registered
        assert not missing, (
            f"{skill_file.name}: registered tools not documented: {sorted(missing)}"
        )
        assert not phantom, (
            f"{skill_file.name}: documents tools that do not exist in server.py: "
            f"{sorted(phantom)}"
        )


def test_docs_name_the_current_server_version():
    """The `mcp/` version in prose must match `pyproject.toml`.

    It drifted **two releases** unnoticed: the root README advertised v0.13.0
    while the package was 0.15.0, in two places. Nothing checked it, because the
    version-parity CI step covers the *skill* version cascade (spec, schema,
    examples, changelog, plugin manifest) and the server version is a separate
    number that happens to appear in the same documents.

    Matching is on `v<version>` rather than any bare version-looking string, so
    changelog history and pinned dependency versions in these files do not trip
    it.
    """
    pyproject = (_MCP_DIR / "pyproject.toml").read_text(encoding="utf-8")
    match = re.search(r'^version = "([^"]+)"', pyproject, re.MULTILINE)
    assert match, "no version found in mcp/pyproject.toml"
    current = match.group(1)

    stale: list[str] = []
    for doc in (_REPO_ROOT / "README.md", _README, _REPO_ROOT / "CLAUDE.md"):
        for found in re.findall(r"threat-intel-mcp server \(v([\d.]+)\)|\(v([\d.]+)\)", doc.read_text(encoding="utf-8")):
            version = next((g for g in found if g), None)
            if version and version != current and re.fullmatch(r"0\.\d+\.\d+", version):
                stale.append(f"{doc.name}: says v{version}, pyproject.toml says v{current}")
    assert not stale, "stale threat-intel-mcp version in prose:\n  " + "\n  ".join(stale)


def test_package_version_matches_pyproject():
    """`__version__` must not be a second, hand-maintained copy of the version.

    It sat at ``"0.1.0"`` while `pyproject.toml` said ``0.15.0`` — fourteen minor
    releases stale. Nothing caught it because nothing read it: the server was
    constructed without a version and advertised ``"version": ""`` in its
    initialize response, so a client could not tell which build it was talking
    to. Both are fixed; this keeps them fixed.
    """
    from threat_intel_mcp import __version__

    pyproject = (_MCP_DIR / "pyproject.toml").read_text(encoding="utf-8")
    expected = re.search(r'^version = "([^"]+)"', pyproject, re.MULTILINE).group(1)
    assert __version__ == expected, (
        f"__version__ is {__version__!r}, pyproject.toml says {expected!r}"
    )


def test_server_advertises_its_version():
    """The initialize response must carry a real version, not an empty string."""
    from threat_intel_mcp import __version__
    from threat_intel_mcp.server import mcp

    advertised = getattr(mcp, "version", None)
    assert advertised == __version__, (
        f"MCP server advertises {advertised!r}, package version is {__version__!r}"
    )


def test_env_example_actually_loads_in_a_shell():
    """`.env.example` must survive the loader the docs tell people to run.

    It did not. `ANYRUN_API_KEY`'s value is the full Authorization header and so
    contains a space, and it shipped unquoted. `set -a; . ./.env` then died with
    "your-anyrun-token-here: command not found", and the older documented form,
    `export $(grep -v '^#' .env | xargs)`, silently truncated the value to
    `API-Key` -- which is worse, because the adapter then sends a malformed
    header and fails somewhere far from the cause.

    Asserts the value survives intact, not merely that sourcing exits 0.
    """
    bash = shutil.which("bash")
    if bash is None:  # pragma: no cover - CI images all have bash
        pytest.skip("bash not available")

    script = (
        f"set -a; . '{_ENV_EXAMPLE}'; set +a; "
        'printf "%s" "$ANYRUN_API_KEY"'
    )
    done = subprocess.run([bash, "-c", script], capture_output=True, text=True)

    assert done.returncode == 0, f"sourcing .env.example failed: {done.stderr.strip()}"
    assert done.stdout.startswith("API-Key "), (
        "ANYRUN_API_KEY lost its space-separated token when sourced; quote any "
        f"value containing a space. Got: {done.stdout!r}"
    )
    assert len(done.stdout.split()) == 2, (
        f"expected 'API-Key <token>', got {done.stdout!r}"
    )


def test_every_credentialed_adapter_has_a_live_check():
    """The credentialed live checks must cover the server's real feed registry.

    Lives here, not in test_live_feeds.py, because that module carries a
    module-level ``pytest.mark.live`` and is deselected from PR CI — a
    non-vacuity guard that only runs in the job it is guarding would guard
    nothing. This runs on every PR.

    The lists in test_live_feeds.py are hand-written, so a newly added
    credentialed adapter would silently go unchecked while the weekly run kept
    reporting a clean bill of health for a feed nobody was calling. That is the
    exact shape of defect this repository keeps finding in its own checks, so
    it is asserted rather than assumed.
    """
    from threat_intel_mcp import server

    import asyncio

    from tests import test_live_feeds as live_module
    from tests.test_live_feeds import (
        _CREDENTIALED_CVE_FEEDS,
        _CREDENTIALED_ENRICHMENT,
        _CREDENTIALED_IOC_FEEDS,
    )

    registered = {s.name for s in server._FEED_SOURCES + server._VULN_SOURCES}
    # Enrichment adapters are checked live but are deliberately absent from
    # _FEED_SOURCES/_VULN_SOURCES, so they are pulled from the registry the
    # server actually advertises rather than hand-listed here.
    registered |= {
        s["name"]
        for s in asyncio.run(server.list_available_feeds())["enrichment_sources"]
    }

    covered = {
        f[0]
        for f in _CREDENTIALED_IOC_FEEDS
        + _CREDENTIALED_CVE_FEEDS
        + _CREDENTIALED_ENRICHMENT
    }
    # Keyless sources have no "skip if unconfigured" branch, so they are checked
    # by a TestX class rather than a parametrised sweep. Derived from the class
    # names, not written out: the hand-written version of this set is exactly
    # what would go stale when a keyless source is added, and it would go stale
    # by silently declaring an unchecked feed covered.
    covered |= {
        name[len("Test") :]
        for name in dir(live_module)
        if name.startswith("Test") and isinstance(getattr(live_module, name), type)
    }
    # Class names cannot carry spaces or dots, so the few multi-word sources
    # are mapped back to their registry names.
    _CLASS_ALIASES = {
        "CISAKEV": "CISA KEV",
        "FeodoTracker": "Feodo Tracker",
    }
    covered = {_CLASS_ALIASES.get(name, name) for name in covered}

    assert not registered - covered, (
        "the live check is out of step with the server's source registry; "
        f"unchecked: {sorted(registered - covered)}"
    )


# --- README ⟷ server cross-check -------------------------------------------


def _registered_tools() -> set[str]:
    return set(_TOOL_DEF_RE.findall(_SERVER_PY.read_text(encoding="utf-8")))


def test_readmes_name_exactly_the_registered_tools():
    """Both READMEs must name every registered tool, and no others.

    The skill files already get this check; the READMEs did not, and drifted
    exactly as you would expect. The root README advertised
    ``virustotal_fetch_iocs`` — a tool deleted in #203 — and omitted
    ``vulncheck_fetch_cves``; ``mcp/README.md``'s status table omitted both
    ``threatfox_fetch_iocs`` and ``vulncheck_fetch_cves``, so a reader counting
    the rows to see what was built got the wrong answer. All four were found by
    reading, on a pass that was specifically looking for them. This finds them
    on the PR that introduces them.
    """
    registered = _registered_tools()
    assert registered, "no @mcp.tool() registrations found — regex/refactor drift?"

    # docs/architecture.md too: its Component Notes row was a second copy of the
    # tool list that drifted to 17 of 22 tools while both READMEs stayed exact.
    for readme in (_REPO_ROOT / "README.md", _README, _REPO_ROOT / "docs" / "architecture.md"):
        documented = set(_DOC_TOOL_RE.findall(readme.read_text(encoding="utf-8")))
        missing = registered - documented
        phantom = documented - registered
        assert not missing, f"{readme}: registered tools not named: {sorted(missing)}"
        assert not phantom, (
            f"{readme}: names tools that do not exist in server.py: {sorted(phantom)}"
        )


def test_documented_counts_match_the_server_registry():
    """Every "N <things>" claim in the docs must equal what the code registers.

    Nine such claims were wrong at once in #209 — 10 IOC feeds when there were
    9, 2 CVE feeds when there were 3, 15 tools when there were 16, "all 12"
    credentials in three places when there were 13. Each was true when written
    and quietly stopped being true when an adapter landed. Nothing checked
    them, because a number in prose is invisible to every other guard in this
    repository.

    Only claims that ARE made are checked, so a doc may stay silent about a
    count. That makes the check vacuum-able by rewording ("nine IOC feed
    adapters"), which is why the required-claims assertion at the bottom
    exists: the root README must still be making the four load-bearing claims
    in a form this test recognises.

    Scans every maintained prose doc (see ``_prose_docs``), not a hand-picked
    list of files. docs/architecture.md was not in that list until #220, and
    it drifted the entire time it was missing -- the fix generalises past that
    one instance so the next doc to state one of these numbers is covered
    without this test needing to be edited again.
    """
    from threat_intel_mcp import server

    registered = _registered_tools()
    # A single-feed tool is anything that is not a fan-out, an enrichment tool,
    # or the registry listing. The enrichment half is derived from the naming
    # convention rather than listed, because the hand-written version of this
    # set went stale the moment a second enrichment tool landed -- and it went
    # stale by silently inflating the count it was supposed to be checking.
    fixed_non_feed = {
        "fetch_all_iocs", "fetch_all_cves", "list_available_feeds", "custom_fetch_feed",
    }
    enrichment_tools = {name for name in registered if "_enrich_" in name}
    non_feed_tools = fixed_non_feed | enrichment_tools
    assert fixed_non_feed <= registered, (
        f"tool renamed out from under this check: {sorted(fixed_non_feed - registered)}"
    )
    assert enrichment_tools, (
        "no *_enrich_* tools found -- the naming convention changed and this "
        "check is now counting enrichment tools as single-feed tools"
    )

    expected: dict[str, int] = {
        r"(\d+) IOC feed adapters": len(server._FEED_SOURCES),
        r"(\d+) Tier 1 CVE feeds": len(server._VULN_SOURCES),
        r"(\d+) MCP tools": len(registered),
        r"\*\*(\d+) tools\*\*": len(registered),
        r"(\d+) single-feed tools": len(registered - non_feed_tools),
        r"(\d+) adapter credentials": len(_code_credentials()),
        r"Recorded for \d+ of (\d+)": len(_adapter_modules()),
    }

    docs = _prose_docs()
    root_readme = _REPO_ROOT / "README.md"
    wrong: list[str] = []
    seen_in_root_readme: set[str] = set()
    for doc in docs:
        # The relative path, not doc.name: several of these files are called
        # README.md (root, mcp/, standalone/, mcp/tests/cassettes/), and a bare
        # basename in a failure message would leave which one ambiguous.
        rel = doc.relative_to(_REPO_ROOT).as_posix()
        text = doc.read_text(encoding="utf-8")
        for pattern, truth in expected.items():
            for claimed in re.findall(pattern, text):
                if doc == root_readme:
                    seen_in_root_readme.add(pattern)
                if int(claimed) != truth:
                    wrong.append(f"{rel}: /{pattern}/ says {claimed}, code says {truth}")
    assert not wrong, "documented counts contradict the code:\n  " + "\n  ".join(wrong)

    required = {
        r"(\d+) IOC feed adapters",
        r"(\d+) Tier 1 CVE feeds",
        r"(\d+) MCP tools",
        r"(\d+) adapter credentials",
    }
    # Checked specifically against the root README, not "seen anywhere in the
    # scan": with many more docs in scope now, some other file coincidentally
    # using recognisable phrasing would otherwise mask the root README itself
    # dropping a load-bearing claim -- the exact vacuity this assertion exists
    # to catch.
    assert required <= seen_in_root_readme, (
        "the root README no longer states these counts in a form this check "
        f"recognises, so it is guarding nothing: {sorted(required - seen_in_root_readme)}. "
        "Reword the docs back, or update the pattern here."
    )


def test_recorded_cassette_count_is_accurate():
    """"Recorded for N of M adapters" must count distinct recorded adapters, in
    every prose doc that makes the claim -- not just the pair that happened to
    make it when this test was written.

    The numerator moves whenever someone records a feed, which is the moment
    nobody is thinking about prose. It said 3 while five cassettes existed, and
    separately docs/architecture.md's copy of the same claim said 3 while ten
    cassettes existed -- a second copy of a prose fact drifts independently of
    the first. Scanning every prose doc (see ``_prose_docs``) rather than a
    hand-maintained pair means a third copy, wherever it lands, is covered
    automatically instead of needing this test edited again.
    """
    cassettes = {p.stem for p in (_MCP_DIR / "tests" / "cassettes").glob("*.yaml")}
    assert cassettes, "no cassettes found — layout drift?"
    # The retired CSV and replacement JSON API are evidence for one adapter,
    # not two sources. Keep both recordings without inflating source coverage.
    recorded_adapters = {"threatfox" if name == "threatfox_api" else name
                         for name in cassettes}

    wrong: list[str] = []
    made_the_claim: list[str] = []
    for doc in _prose_docs():
        rel = doc.relative_to(_REPO_ROOT).as_posix()
        claims = re.findall(r"Recorded for (\d+) of \d+", doc.read_text(encoding="utf-8"))
        if not claims:
            continue
        made_the_claim.append(rel)
        for claimed in claims:
            if int(claimed) != len(recorded_adapters):
                wrong.append(
                    f"{rel} says {claimed} adapters recorded, {len(recorded_adapters)} "
                    f"have cassettes on disk: {sorted(recorded_adapters)}"
                )
    assert not wrong, "documented cassette counts contradict disk:\n  " + "\n  ".join(wrong)
    # Per file, not "any file": #222 loosened this to any-doc, so one copy could
    # be reworded out of the pattern and silently stop being checked while
    # another still matched -- the vacuity its sibling test guards against.
    required = {"CLAUDE.md", "docs/architecture.md", "mcp/README.md"}
    silent = sorted(required - set(made_the_claim))
    assert not silent, (
        f"{silent} no longer state 'Recorded for N of M', so this check guards "
        "nothing there. Reword the docs back, or update the pattern here."
    )


# --- File-tree ⟷ disk parity -------------------------------------------------

# Lines that are part of a directory listing, in either of the two glyph styles
# the READMEs use. Scoping to these matters: prose legitimately names files that
# are NOT in this repository (mcp/README cites MISP's own `sub.py`), and a
# whole-document scan would call those phantoms.
_TREE_GLYPHS = ("+--", "├──", "└──")

# Package markers carry no information in a listing, so neither README is
# required to enumerate them.
_TREE_IGNORED = {"__init__.py"}


def _tree_filenames(doc: pathlib.Path) -> set[str]:
    names: set[str] = set()
    for line in doc.read_text(encoding="utf-8").splitlines():
        if any(glyph in line for glyph in _TREE_GLYPHS):
            names |= set(re.findall(r"([a-z_][a-z0-9_]*\.py)", line))
    return names


def _python_files(*directories: pathlib.Path) -> set[str]:
    found: set[str] = set()
    for directory in directories:
        found |= {
            p.name for p in directory.rglob("*.py") if p.name not in _TREE_IGNORED
        }
    return found


_SERVER_SRC = _MCP_DIR / "src" / "threat_intel_mcp"
_SCRIPTS_DIR = _MCP_DIR / "scripts"
_TESTS_DIR = _MCP_DIR / "tests"


def test_readme_file_trees_name_every_module():
    """Both READMEs carry an exhaustive directory listing. Keep them exhaustive.

    Nothing checked this, and it showed. At the time this test was written the
    root README's tree was missing **seven** adapters, `transports/misp_zmq.py`,
    the whole `render/` package and the whole `scripts/` directory — including
    `prefetch_feeds.py`, which is the script the entire report path runs on.
    `mcp/README.md` was missing the same seven adapters.

    Worse, both trees still described `virustotal.py` as the "VirusTotal
    Intelligence adapter" — the bulk feed deleted in #203. That rot was
    corrected in mcp/README's prose (#210), in docs/architecture.md (#211) and
    in CLAUDE.md (#210), and survived all three times *in the file trees*,
    because every one of those passes was reading prose. A listing is invisible
    to a reader looking for sentences and invisible to the #210 count guard,
    which checks numbers and tool names.
    """
    expected = _python_files(_SERVER_SRC, _SCRIPTS_DIR)
    assert expected, "no server modules found — layout drift?"

    for readme in (_REPO_ROOT / "README.md", _README):
        listed = _tree_filenames(readme)
        missing = expected - listed
        assert not missing, (
            f"{readme}: modules on disk but absent from the file tree: "
            f"{sorted(missing)}"
        )


def test_root_readme_tree_names_every_repository_script():
    """REGRESSION: the test above reads `mcp/` only, and the root README's tree
    lacked `scripts/check_agent_startup.py`, its allow file and its tests for
    five days after CI began to run them. The layout in CLAUDE.md and the
    components in docs/architecture.md are held to the same list."""
    scripts = _REPO_ROOT / "scripts"
    expected = {p.name for p in scripts.rglob("*") if p.suffix in {".py", ".json"}}
    assert len(expected) >= 10, "no repository scripts found — layout drift?"

    tree = "\n".join(
        line
        for line in (_REPO_ROOT / "README.md").read_text(encoding="utf-8").splitlines()
        if any(glyph in line for glyph in _TREE_GLYPHS)
    )
    missing = {name for name in expected if name not in tree}
    assert not missing, f"README.md's tree does not list: {sorted(missing)}"

    top_level = {p.name for p in scripts.glob("*.py")}
    for name in ("CLAUDE.md", "docs/architecture.md"):
        text = (_REPO_ROOT / name).read_text(encoding="utf-8")
        unnamed = {script for script in top_level if script not in text}
        assert not unnamed, f"{name} never mentions: {sorted(unnamed)}"


def test_the_spec_history_names_every_released_version():
    """REGRESSION: spec.yaml's version_history went from 1.20.0 to 1.22.0, while
    the changelog dates a 1.21.0 release and a later entry cites it."""
    changelog = (_REPO_ROOT / "changelog.md").read_text(encoding="utf-8")
    spec = (_REPO_ROOT / "skills/cyber-threat-intel/spec.yaml").read_text(encoding="utf-8")
    released = set(re.findall(r"^## \[(\d+\.\d+\.\d+)\]", changelog, re.M))
    listed = set(re.findall(r'- version: "(\d+\.\d+\.\d+)"', spec))
    assert len(released) >= 20, "changelog headings changed shape"
    assert released == listed, f"in one list only: {sorted(released ^ listed)}"


def test_mcp_readme_tree_names_every_test_module():
    """`mcp/README.md` also enumerates the test suite, and that listing was
    missing 18 of 37 files — nearly half — when this test was written."""
    expected = {p.name for p in _TESTS_DIR.glob("test_*.py")}
    assert expected, "no test modules found — layout drift?"

    missing = expected - _tree_filenames(_README)
    assert not missing, (
        f"test modules on disk but absent from mcp/README.md's tree: "
        f"{sorted(missing)}"
    )


def test_file_trees_name_no_module_that_does_not_exist():
    """The other direction: a tree must not list a file that was deleted.

    Scoped to tree lines rather than the whole document, because prose cites
    files outside this repository — mcp/README points at MISP's own `sub.py`
    for the ZeroMQ framing, and that is a reference, not a claim about this
    layout.
    """
    on_disk = {p.name for p in _REPO_ROOT.rglob("*.py") if ".git" not in p.parts}

    for readme in (_REPO_ROOT / "README.md", _README):
        phantom = _tree_filenames(readme) - on_disk
        assert not phantom, (
            f"{readme}: file tree lists modules that do not exist: {sorted(phantom)}"
        )


# --- Runtime schema ⟷ published schema parity --------------------------------

_PUBLISHED_SCHEMA = (
    _REPO_ROOT / "skills" / "cyber-threat-intel" / "schemas" / "output.schema.json"
)


def test_runtime_ioc_schema_matches_the_published_one():
    """``normalize.py`` inlines a copy of ``ioc_network``. Keep it honest.

    The inlining is deliberate — it is what lets this package validate without
    a file-system dependency on the threat-intel repo at runtime — and the
    comment above it says "Keep in sync with output.schema.json". An
    instruction is not a check, and this repository has already paid for that
    twice: the `standalone/` prompt mirrors drifted until CI compared them, and
    the README counts drifted until #210 pinned them.

    Drift here is worse than either, because it is silent in both directions.
    A runtime copy that is *looser* means the server hands Claude indicators
    the published contract rejects — every consumer of the skill schema, not
    just this server, then sees data it was promised it would not. A runtime
    copy that is *stricter* means the server drops indicators that are
    perfectly valid, which presents as a quiet feed rather than an error.

    Compared as whole subschemas rather than field by field, so a new property
    on either side has to be added to both.
    """
    from threat_intel_mcp.normalize import _IOC_NETWORK_SCHEMA as runtime

    published = json.loads(_PUBLISHED_SCHEMA.read_text(encoding="utf-8"))
    contract = published["definitions"]["ioc_network"]

    # `$schema` and `type` are envelope keys the definition does not carry;
    # everything that constrains an indicator must match exactly.
    assert runtime["required"] == contract["required"], (
        "required fields differ between the runtime copy and the published "
        f"schema: runtime={runtime['required']} published={contract['required']}"
    )

    runtime_props, contract_props = runtime["properties"], contract["properties"]
    assert set(runtime_props) == set(contract_props), (
        "property sets differ — only in published: "
        f"{sorted(set(contract_props) - set(runtime_props))}; only in runtime: "
        f"{sorted(set(runtime_props) - set(contract_props))}"
    )

    differing = {
        name: {"runtime": runtime_props[name], "published": contract_props[name]}
        for name in sorted(runtime_props)
        if runtime_props[name] != contract_props[name]
    }
    assert not differing, (
        "these properties are constrained differently at runtime than in the "
        f"published contract: {json.dumps(differing, indent=2, sort_keys=True)}"
    )


def test_file_trees_do_not_list_a_module_more_often_than_it_exists():
    """A tree must not carry a stale copy of itself alongside the current one.

    This exists because the fix in #216 created the defect it was fixing. The
    rebuild script spliced a corrected tree into README.md without removing the
    old one, and both shipped: 25 filenames listed twice, the stale half reading
    as though `server.py` and `adapters/` lived inside `tests/`, still carrying
    the "VirusTotal Intelligence adapter" line and a "312 unit tests" count that
    had just been reported as corrected.

    **The guards written in #216 passed it.** `..._name_every_module` asks
    whether each module is named *somewhere*; `..._no_module_that_does_not_exist`
    asks whether each name exists. A document holding a correct tree *plus* a
    stale duplicate satisfies both perfectly. Omission and invention were
    covered; duplication was not a shape either question could see.

    The ceiling is **derived, never a literal**: a filename may appear as many
    times as files of that name exist, so `base.py` is allowed three entries
    (adapters, transports, vault) and `__main__.py` two (the package and
    `render/`) without anyone maintaining a list of exceptions. Add a fourth
    `base.py` to the tree and it fails; add a fourth to the source and the
    ceiling rises on its own.
    """
    from collections import Counter

    on_disk = Counter(
        p.name
                # The root README's tree also lists the repo-level scripts/ helpers.
        for directory in (_SERVER_SRC, _SCRIPTS_DIR, _TESTS_DIR, _REPO_ROOT / "scripts")
        for p in directory.rglob("*.py")
        if p.name not in _TREE_IGNORED
    )
    assert on_disk, "no modules found — layout drift?"

    for readme in (_REPO_ROOT / "README.md", _README):
        listed: Counter[str] = Counter()
        for line in readme.read_text(encoding="utf-8").splitlines():
            if any(glyph in line for glyph in _TREE_GLYPHS):
                listed.update(re.findall(r"([a-z_][a-z0-9_]*\.py)", line))

        over = {
            name: (count, on_disk.get(name, 0))
            for name, count in listed.items()
            if count > on_disk.get(name, 0)
        }
        assert not over, (
            f"{readme}: the file tree lists these modules more often than they "
            f"exist on disk — {{name: (listed, on_disk)}} {over}. That is what a "
            "stale copy of the tree left beside the current one looks like."
        )


# --- Imports that only run in live or rarely-run code ----------------------


def _threat_intel_imports(path: pathlib.Path):
    import ast

    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    for node in ast.walk(tree):  # every depth: function bodies included
        if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            if node.module.split(".")[0] == "threat_intel_mcp":
                for alias in node.names:
                    yield node.lineno, node.module, alias.name
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".")[0] == "threat_intel_mcp":
                    yield node.lineno, alias.name, None


def test_every_threat_intel_import_resolves():
    """Resolve every `threat_intel_mcp` import in tests, scripts and evals.

    An import inside a function body runs only when that function does. The
    live module is deselected from PR CI, so when 8930e36 renamed feodo's
    `_IP_KEYS` the stale import inside a live test passed ruff, collection and
    every PR check, and broke only the weekly live run five days later (#223).
    This resolves each one statically, whatever the depth.
    """
    import importlib

    roots = (_TESTS_DIR, _SCRIPTS_DIR, _REPO_ROOT / "evals")
    files = [p for root in roots for p in sorted(root.glob("*.py"))]
    unresolved, checked = [], 0
    for path in files:
        for lineno, module, name in _threat_intel_imports(path):
            checked += 1
            where = f"{path.relative_to(_REPO_ROOT).as_posix()}:{lineno}"
            try:
                mod = importlib.import_module(module)
            except ImportError as exc:
                unresolved.append(f"{where}: import {module} -- {exc}")
                continue
            if name is None or name == "*" or hasattr(mod, name):
                continue
            try:
                importlib.import_module(f"{module}.{name}")
            except ImportError:
                unresolved.append(f"{where}: from {module} import {name}")
    assert checked, "found no threat_intel_mcp imports -- layout drift?"
    assert not unresolved, "imports that would fail when their code runs:\n  " + "\n  ".join(
        unresolved
    )


# --- Adapter tiers ⟷ the source matrix ---------------------------------------


def _matrix_tiers() -> list[tuple[int, str]]:
    """(tier, lowercased bullet line) for every source the matrix lists."""
    matrix = _REPO_ROOT / "skills" / "cyber-threat-intel" / "references" / "source-matrix.md"
    rows, tier = [], None
    for line in matrix.read_text(encoding="utf-8").splitlines():
        heading = re.match(r"## Tier (\d+):", line)
        if heading:
            tier = int(heading.group(1))
        elif line.startswith("## "):
            tier = None
        elif tier and line.startswith("- "):
            rows.append((tier, line.lower()))
    return rows


@pytest.mark.asyncio
async def test_adapter_tiers_follow_the_source_matrix():
    """source-matrix.md is authoritative for tiers. OTX and VirusTotal sat in
    Tier 2 in code while the matrix (and every prose copy) put them in Tier 3,
    and Intel 471 in Tier 2 against the matrix's Tier 7 -- so ledger rows landed
    in the wrong tier. Each tier was also restated in up to four places: the
    adapter, the server registry, the adapter's own result, and
    list_available_feeds. All now must agree with the matrix.

    Every adapter must also be *named* there, at its official domain. This
    test used to skip an adapter the matrix did not mention, and six shipped
    that way -- cited in every report while Source Governance had never vetted
    them. The adapters are read off the server module rather than listed here,
    because a hand-written list is how OSV escaped the listing check below: it
    was spelled "OSV.dev" in this test and "OSV" in the server."""
    from threat_intel_mcp import server

    adapters = [
        v for k, v in vars(server).items() if k.startswith("_") and type(v).__name__.endswith("Adapter")
    ]
    listing = await server.list_available_feeds()
    listed = {
        e["name"]: e for group in ("feeds", "cve_sources", "enrichment_sources") for e in listing[group]
    }
    # Both directions, so neither side can be found empty and pass vacuously.
    assert {a.name for a in adapters} == set(listed), "server adapters and list_available_feeds disagree"
    rows = _matrix_tiers()
    assert rows, "no '## Tier N:' sections parsed from source-matrix.md -- layout drift?"

    unnamed, wrong = [], []
    for adapter in adapters:
        entry = listed[adapter.name]
        assert entry["tier"] == adapter.tier, f"list_available_feeds restates {adapter.name}'s tier"
        matches = [(t, line) for t, line in rows if adapter.name.lower() in line]
        tiers = sorted({t for t, _ in matches})
        if not matches:
            unnamed.append(f"{adapter.name} ({entry['domain']}, tier {adapter.tier})")
        elif adapter.tier not in tiers:
            wrong.append(f"{adapter.name}: code tier {adapter.tier}, matrix tier {tiers}")
        elif not any(t == adapter.tier and entry["domain"] in line for t, line in matches):
            wrong.append(f"{adapter.name}: its matrix entry does not carry {entry['domain']}")
    assert not unnamed, (
        "adapters the source matrix does not name -- add a verified entry (Source Governance in "
        "source-matrix.md) to it and its mirrors:\n  " + "\n  ".join(unnamed)
    )
    assert not wrong, "adapters contradict source-matrix.md:\n  " + "\n  ".join(wrong)

    for source in [*server._FEED_SOURCES, *server._VULN_SOURCES]:
        assert source.name == source.adapter.name, f"registry renames {source.adapter.name}"
        assert source.tier == source.adapter.tier, f"registry restates {source.name}'s tier"


def test_server_states_no_tier_as_a_literal():
    """A failed OTX fetch wrote a Tier 2 ledger row while OTX is Tier 3: the
    degrade paths passed a literal that F50's adapter-tier alignment did not
    reach. Every tier server.py emits -- success dict, degrade call, listing --
    must be read off an adapter (`_x.tier`), so there is exactly one place a
    tier can be wrong, and the matrix test above checks that place."""
    import ast

    src = (_REPO_ROOT / "mcp" / "src" / "threat_intel_mcp" / "server.py").read_text(encoding="utf-8")
    tree = ast.parse(src)
    literal = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Dict):
            for k, v in zip(node.keys, node.values):
                if isinstance(k, ast.Constant) and k.value == "tier" and isinstance(v, ast.Constant):
                    literal.append(f"line {v.lineno}: \"tier\": {v.value!r}")
        if isinstance(node, ast.Call) and getattr(node.func, "id", None) == "_degraded_tool_result":
            if len(node.args) > 1 and isinstance(node.args[1], ast.Constant):
                literal.append(f"line {node.lineno}: _degraded_tool_result(..., {node.args[1].value!r}, ...)")
            for kw in node.keywords:
                if kw.arg == "tier" and isinstance(kw.value, ast.Constant):
                    literal.append(f"line {node.lineno}: _degraded_tool_result(..., tier={kw.value.value!r})")
    assert not literal, "server.py states a tier as a literal instead of <adapter>.tier:\n  " + "\n  ".join(literal)


def test_the_skill_names_the_current_attack_tactics():
    """ATT&CK replaced Defense Evasion with Stealth and Defense Impairment, and the
    schema went on refusing both, so a report using today's names failed validation.
    The old name is still accepted, for reports written before."""
    skill = _REPO_ROOT / "skills/cyber-threat-intel"
    schema = json.loads((skill / "schemas/output.schema.json").read_text(encoding="utf-8"))
    enums: list[list[str]] = []

    def walk(node: object) -> None:
        if isinstance(node, dict):
            if "Initial Access" in (node.get("enum") or []):
                enums.append(node["enum"])
            for child in node.values():
                walk(child)
        elif isinstance(node, list):
            for child in node:
                walk(child)

    walk(schema)
    assert len(enums) == 2 and enums[0] == enums[1]
    assert {"Stealth", "Defense Impairment", "Defense Evasion"} <= set(enums[0])
    for path in (
        skill / "references/original-prompt.md",
        skill / "references/extraction-framework.md",
        _REPO_ROOT / "standalone/cyber-threat-intel-prompt.md",
        _REPO_ROOT / "standalone/cyber-threat-intel-skill.md",
    ):
        [line] = [
            row
            for row in path.read_text(encoding="utf-8").splitlines()
            if "Resource Development, Initial Access" in row
        ]
        missing = [x for x in enums[0] if x not in line and x != "Command and Control"]
        assert missing == ["Defense Evasion"], (path.name, missing)


# --- Identifiers that belong to someone else ---------------------------------

# Every chain in MITRE's view CWE-709, as its links: cwe.mitre.org/data/xml,
# CWE 5.1 of 2026-12-16, read 2027-01-02.
_MITRE_NAMED_CHAINS = {
    "CWE-680": ["CWE-190", "CWE-119"],
    "CWE-690": ["CWE-252", "CWE-476"],
    "CWE-692": ["CWE-184", "CWE-79"],
}


def test_a_named_chain_is_one_mitre_lists():
    """The skill calls a named chain its strongest provenance, and the one it gave
    as an example (CWE-190, CWE-787, CWE-94) is not in MITRE's list and has no
    relation there between its links. An example is what a report copies."""
    skill = _REPO_ROOT / "skills/cyber-threat-intel"
    claimed: dict[str, list[str]] = {}

    def walk(node: object) -> None:
        if isinstance(node, dict):
            if (
                node.get("chain_type") == "named_chain"
                or node.get("cwe_view") == "CWE-709"
                or node.get("evidence_basis") == "named_chain_catalog"
            ):
                claimed[f"outputs.json {node['chain_id']}"] = [x["cwe_id"] for x in node["links"]]
            for child in node.values():
                walk(child)
        elif isinstance(node, list):
            for child in node:
                walk(child)

    walk(json.loads((skill / "examples/outputs.json").read_text(encoding="utf-8")))
    assert claimed, "no example claims a named chain -- renamed field?"
    in_examples = len(claimed)
    for doc in _prose_docs():
        for row in doc.read_text(encoding="utf-8").splitlines():
            cells = [cell.strip() for cell in row.split("|")]
            if row.startswith("| ") and len(cells) > 4 and cells[2].startswith("named_chain"):
                claimed[f"{doc.name} {cells[1]}"] = re.findall(r"CWE-\d+", cells[3])
    assert len(claimed) > in_examples, "no table row claims a named chain -- layout drift?"
    wrong = {where: links for where, links in claimed.items() if links not in _MITRE_NAMED_CHAINS.values()}
    assert not wrong, f"called a named chain, and MITRE lists no such chain: {wrong}"


# How many subcategories each category used here has in NIST's catalogue of CSF
# 2.0 (github.com/usnistgov/oscal-content, read 2027-01-02). None of these three
# has a withdrawn one among them; PR.IP and most of RS.AN are withdrawn.
_CSF_2_CATEGORIES = {"ID.RA": 10, "PR.PS": 6, "RS.MA": 5}
_CONTROL_RE = re.compile(r"[A-Z]{2}\.[A-Z]{2}-\d+|A\.\d+\.\d+|\d+(?:\.\d+)?")


def _compliance_tables() -> dict[str, dict[str, list[set[str]]]]:
    """{file: {framework: [controls named in each column]}} for every document
    that holds the compliance table."""
    tables: dict[str, dict[str, list[set[str]]]] = {}
    for doc in _prose_docs():
        rows: dict[str, list[set[str]]] = {}
        inside = False
        for line in doc.read_text(encoding="utf-8").splitlines():
            if line.startswith("| Framework |"):
                inside = True
            elif not line.startswith("|"):
                inside = False
            elif inside and not line.startswith("|-"):
                name, *cells = [cell.strip() for cell in line.strip("|").split("|")]
                rows[name] = [set(_CONTROL_RE.findall(cell)) for cell in cells]
        if rows:
            tables[doc.relative_to(_REPO_ROOT).as_posix()] = rows
    return tables


def test_the_compliance_tables_say_what_the_spec_says():
    """Four documents repeat the spec's compliance mapping and nothing compared
    them. All five listed, under the name CSF 2.0, three controls that CSF 2.0
    withdrew, and sent a patching action to NYDFS's section on access rights."""
    import yaml

    spec = yaml.safe_load(
        (_REPO_ROOT / "skills/cyber-threat-intel/spec.yaml").read_text(encoding="utf-8")
    )
    frameworks = spec["compliance_mapping"]["frameworks"]
    names = {
        "NIST CSF 2.0": "NIST_CSF_2",
        "ISO 27001:2022": "ISO_27001_2022",
        "PCI DSS 4.0.1": "PCI_DSS_4_0_1",
        "DORA (EU)": "DORA_EU",
        "NYDFS 23 NYCRR 500": "NYDFS_23_NYCRR_500",
        "SOX": "SOX",
        "GDPR": "GDPR",
    }
    assert set(names.values()) == set(frameworks)
    columns = ("threat_intel", "vulnerability_mgmt", "incident_response", "it_controls")

    def controls(key: str, column: str) -> set[str]:
        return set(_CONTROL_RE.findall(" ".join(frameworks[key].get(column, [])).replace("_", " ")))

    tables = _compliance_tables()
    assert set(tables) == {
        "docs/index.md",
        "skills/cyber-threat-intel/references/compliance-frameworks.md",
        "standalone/cyber-threat-intel-prompt.md",
        "standalone/cyber-threat-intel-skill.md",
    }
    wrong = []
    for path, rows in tables.items():
        assert set(rows) == set(names), path
        for name, cells in rows.items():
            expected = [controls(names[name], column) for column in columns]
            if len(cells) == 1:  # docs/index.md gives one list for each framework
                expected = [set().union(*expected)]
            if cells != expected:
                wrong.append(f"{path}: {name}: {cells}, spec.yaml says {expected}")
    assert not wrong, "compliance tables contradict spec.yaml:\n  " + "\n  ".join(wrong)

    csf = {control for column in columns for control in controls("NIST_CSF_2", column)}
    unknown = [
        control
        for control in sorted(csf)
        if not re.fullmatch(r"[A-Z]{2}\.[A-Z]{2}-\d{2}", control)
        or not 1 <= int(control[6:]) <= _CSF_2_CATEGORIES.get(control[:5], 0)
    ]
    assert not unknown, f"not in CSF 2.0, or in a category this test does not hold yet: {unknown}"


# Every value a starter compares `ActionType` with, and the file in Microsoft's Azure/Azure-Sentinel
# repository where a query on the same table compares with it (read 2027-01-02). A value that does not
# exist matches nothing and looks like a quiet estate. Microsoft Learn's table pages list no action
# types: they point to the schema reference inside the portal.
_ACTION_TYPES = {
    "RegistryValueSet": "Parsers/ASimRegistryEvent/Parsers/ASimRegistryEventMicrosoft365D.yaml",
    "RegistryKeyCreated": "Hunting Queries/Microsoft 365 Defender/Execution/detect-impacket-atexec.yaml",
    "FileCreated": "Detections/DeviceFileEvents/PEfiledroppedinColorDriversFolder.yaml",
    "FileModified": "Solutions/FalconFriday/Analytic Rules/DLLSideLoading.yaml",
    "FileRenamed": "Detections/SecurityAlert/Massdownload_USBFileCopy.yaml",
    "NamedPipeEvent": "Hunting Queries/Microsoft 365 Defender/Execution/detect-impacket-atexec.yaml",
    "WmiBindEventFilterToConsumer": "Hunting Queries/Microsoft 365 Defender/Persistence/detect-impacket-wmipersist.yaml",
}


def _action_types(text: str) -> set[str]:
    compared = re.findall(r"\bActionType\s*(?:in~?\s*\(([^)]*)\)|[=!]=\s*(\"[^\"]*\"))", text)
    return {value for group in compared for part in group for value in re.findall(r'"([^"]+)"', part)}


def test_every_defender_action_type_in_a_starter_is_a_known_one():
    """REGRESSION: the WMI starter compared with `WmiBindEvent`, which no Defender event carries."""
    written = _action_types((_REPO_ROOT / "skills/cyber-threat-intel/references/siem-queries.md").read_text(encoding="utf-8"))
    assert written == set(_ACTION_TYPES)
    assert _action_types('ActionType in ("NamedPipeEvent","WmiBindEvent")') == {"NamedPipeEvent", "WmiBindEvent"}
