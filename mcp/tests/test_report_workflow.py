"""Structural guards on ``scheduled-report.yml``'s total-outage rule.

On 2026-10-26 the weekly report produced nothing. ThreatFox's CSV export had
started answering ``410 Gone``, and the ``generate`` job opened with a step that
re-fetched ThreatFox and CISA KEV from its own runner and failed the run if
either was unhealthy. One retired feed aborted the whole report before the agent
ran -- the opposite of what the honesty rules ask for, where a source that cannot
be reached is recorded ``unverified`` and the report goes ahead.

That step had two defects, and each is guarded here:

* It **re-fetched in the agent's job**, which the workflow's own comments
  forbid: the credential-free runner would produce "a strictly worse second
  picture" that can contradict the prefetch's file. The only picture of the feeds
  the agent may use is the one ``prefetch`` wrote.
* It was the **only** thing standing between a total outage and a silent
  no-live-data report, because ``prefetch_feeds.py --require-records`` -- the
  script's own total-outage rule -- was never switched on in the workflow. The
  rule now lives where the data does: ``prefetch`` fails (so ``generate`` never
  starts) when *every* source degraded, and not otherwise.

The workflow is parsed, not grepped, and the shell command is tokenised rather
than searched as text. That matters: inside a ``run: |`` block a ``# --flag``
line is just characters in a YAML string, so a substring check passes whether
the flag is passed or merely mentioned in a comment. (The first draft of this
test did exactly that, and survived the flag being commented out.)
"""

from __future__ import annotations

import pathlib
import re
import shlex

import pytest
import yaml

_WORKFLOW = (
    pathlib.Path(__file__).resolve().parents[2] / ".github" / "workflows" / "scheduled-report.yml"
)


@pytest.fixture(scope="module")
def jobs() -> dict:
    return yaml.safe_load(_WORKFLOW.read_text(encoding="utf-8"))["jobs"]


def _runs(job: dict) -> list[str]:
    return [step["run"] for step in job.get("steps", []) if "run" in step]


def _argv(run: str) -> list[str]:
    """The shell words the script would actually execute: comments dropped,
    ``\\``-continuations joined. Raises on a script shlex cannot read -- for the
    one plain command this is used on, that is itself a finding."""
    return shlex.split(run, comments=True)


def _agent_job(jobs: dict) -> tuple[str, dict]:
    found = [
        (name, job)
        for name, job in jobs.items()
        if any("claude-code-action" in str(step.get("uses", "")) for step in job.get("steps", []))
    ]
    assert len(found) == 1, f"expected exactly one job running the agent, found {[n for n, _ in found]}"
    return found[0]


def test_prefetch_fails_the_run_only_on_a_total_outage(jobs):
    prefetch = [_argv(r) for r in _runs(jobs["prefetch"]) if "prefetch_feeds.py" in r]
    assert len(prefetch) == 1, "expected exactly one step running prefetch_feeds.py"
    assert "--require-records" in prefetch[0], (
        "prefetch_feeds.py is run without --require-records, so a total outage "
        "(every source degraded) would produce a silent no-live-data report"
    )


def test_the_agent_job_never_refetches_feeds(jobs):
    name, job = _agent_job(jobs)

    def code(run: str) -> str:
        # Comments out when the script is plain shell; the raw text when it is
        # not (a heredoc of Python is not shell words) -- over-matching there
        # fails closed, which is the right direction for a guard.
        try:
            return " ".join(_argv(run))
        except ValueError:
            return run

    offenders = [
        run.strip().splitlines()[0]
        for run in _runs(job)
        if any(
            marker in code(run)
            for marker in ("threat_intel_mcp.adapters", ".fetch(", "prefetch_feeds", "fan_out")
        )
    ]
    assert not offenders, (
        f"job {name!r} runs the agent but also fetches feeds itself: {offenders}. "
        "It must read only the file the prefetch job wrote; a re-fetch from a "
        "credential-free runner can contradict that file, and one retired feed "
        "must never be able to abort the report (2026-10-26)."
    )


def test_the_agent_job_depends_on_prefetch(jobs):
    _, job = _agent_job(jobs)
    needs = job.get("needs")
    assert "prefetch" in ([needs] if isinstance(needs, str) else needs or []), (
        "the agent job must declare needs: prefetch, or --require-records "
        "protects nothing: generate would start regardless of the prefetch's verdict"
    )


def test_the_prompt_names_every_section_of_the_prefetched_payload():
    """REGRESSION: the prompt listed what ``feed-data.json`` carries and left out
    both enrichment sections, so the agent was told of a smaller file than the
    one it was handed. The sections are read from ``collect()``'s own source."""
    script = _WORKFLOW.parents[2] / "mcp" / "scripts" / "prefetch_feeds.py"
    source = script.read_text(encoding="utf-8")
    body = source[source.index("async def collect(") :]
    body = body[: body.index("\n    return payload")]
    sections = set(re.findall(r'(?:payload\[|setdefault\()"(\w+)"', body))
    assert sections == {"cve_enrichment", "ioc_enrichment"}, "collect() changed shape"

    workflow = yaml.safe_load(_WORKFLOW.read_text(encoding="utf-8"))
    prompts = [
        step["with"]["prompt"]
        for step in workflow["jobs"]["generate"]["steps"]
        if "prompt" in step.get("with", {})
    ]
    assert len(prompts) == 1
    missing = {name for name in sections if name not in prompts[0]}
    assert not missing, f"the prompt never mentions: {sorted(missing)}"


# ─── Every workflow: what a script may be built from, and how long a job runs ──
#
# Three shapes that were each found in more than one workflow, so they are held
# across all of them (and the example workflow in docs/) rather than where they
# were first seen.

_REPO = _WORKFLOW.parents[2]
_ALL_WORKFLOWS = sorted((_REPO / ".github" / "workflows").glob("*.y*ml")) + sorted(
    (_REPO / "docs" / "examples").glob("*.y*ml")
)


def _scripts(path: pathlib.Path) -> list[tuple[str, str, str]]:
    """(job, step, script) for every ``run:`` block of one workflow."""
    jobs = yaml.safe_load(path.read_text(encoding="utf-8")).get("jobs") or {}
    return [
        (job_name, str(step.get("name") or step.get("id") or "unnamed step"), step["run"])
        for job_name, job in jobs.items()
        for step in job.get("steps", [])
        if "run" in step
    ]


def test_there_are_workflows_to_check():
    """Non-vacuity for the three tests below: a glob that matched nothing would
    pass all of them."""
    assert _WORKFLOW in _ALL_WORKFLOWS
    assert sum(len(_scripts(path)) for path in _ALL_WORKFLOWS) > 10


def test_no_script_has_an_expression_pasted_into_it():
    """``${{ ... }}`` inside ``run:`` is replaced before the shell reads the
    line, so whatever it holds is shell. ``record-cassettes.yml`` and the
    prefetch step here pasted dispatch inputs in that way: a feed name or a time
    range holding ``$(...)`` ran in the step that holds every feed key. A value
    goes in through ``env:`` and is read as ``"$NAME"``."""
    pasted = [
        f"{path.name}: {job} / {step}"
        for path in _ALL_WORKFLOWS
        for job, step, script in _scripts(path)
        if "${{" in script
    ]
    assert pasted == []


def test_every_job_has_a_time_limit():
    """A job with no ``timeout-minutes`` runs for six hours before GitHub stops
    it. Several of these hold every feed key while they run."""
    unlimited = [
        f"{path.name}: {name}"
        for path in _ALL_WORKFLOWS
        for name, job in (yaml.safe_load(path.read_text(encoding="utf-8")).get("jobs") or {}).items()
        if not isinstance(job.get("timeout-minutes"), int)
    ]
    assert unlimited == []


def test_no_alarm_issue_is_looked_up_by_its_title():
    """Anyone can open an issue with any title. The two alarm workflows found
    "their" issue by a title search, then commented on it, and one closed it.
    They find it by a label and by its author now."""
    by_title = [
        f"{path.name}: {job} / {step}"
        for path in _ALL_WORKFLOWS
        for job, step, script in _scripts(path)
        if re.search(r"in:title|--search\b", script)
    ]
    assert by_title == []


# --- the agent's reach, and where its report is judged (2027-01-01) ------------------------


def _agent_step(jobs: dict) -> dict:
    _, job = _agent_job(jobs)
    return next(step for step in job["steps"] if "claude-code-action" in str(step.get("uses", "")))


def _agent_words(jobs: dict) -> list[str]:
    """The agent's command line, in words, with the expression for the runner's folder as one of them."""
    return shlex.split(_agent_step(jobs)["with"]["claude_args"].replace("${{ runner.temp }}", "RUNNER_TEMP"))


def _tool_lists(jobs: dict) -> tuple[list[str], list[str]]:
    """The agent's allowed and denied tool rules, as the command line carries them."""
    words = _agent_words(jobs)
    allowed = words[words.index("--allowedTools") + 1].split(",")
    denied = words[words.index("--disallowedTools") + 1].split(",")
    return allowed, denied


def test_the_agent_has_no_shell_and_no_network_tool(jobs):
    """REGRESSION: the agent was allowed ``Bash``. It reads feed text anyone who can get
    a record into a feed can write, while the model credential sits in its process
    environment; a shell reads ``/proc/<pid>/environ`` and sends it anywhere."""
    allowed, denied = _tool_lists(jobs)

    assert not [rule for rule in allowed if re.match(r"(?i)(bash|webfetch|websearch|task|agent|mcp__)", rule)]
    # A bare name in the deny list takes the tool out of the model's context.
    assert {"Bash", "WebFetch", "WebSearch"} <= set(denied)
    # Both lead to the process's own environment, and a deny rule is applied to Grep and Glob too.
    assert {"Read(//proc/**)", "Read(//dev/**)"} <= set(denied)


def test_the_agent_may_write_under_report_output_only(jobs):
    """REGRESSION: ``Write`` and ``Edit`` were allowed everywhere, so the checkout the
    report was then judged in was the agent's to rewrite. An ``Edit`` rule is the one that
    covers the Write tool; a bare ``Write`` or ``Edit`` would allow every path again."""
    allowed, _ = _tool_lists(jobs)
    writes = [rule for rule in allowed if re.match(r"(?i)(edit|write|multiedit|notebookedit)", rule)]

    assert writes == ["Edit(report-output/**)"]
    assert set(allowed) - set(writes) == {"Read", "Grep", "Glob"}


def test_what_no_rule_covers_is_denied_to_the_agent(jobs):
    """REGRESSION: the two lists were all there was. The action puts a session with a prompt in
    auto mode, where an edit anywhere in the checkout runs without asking and a review decides
    every other call, so the agent could write outside report-output/ and had some thirty tools
    beside the five the workflow names. Seen on 2027-01-02 by running the step's own command line.

    The whole line is held, flag by flag: a mode given twice ends as the last one, and a value
    left off ends as the next flag.
    """
    flags: dict[str, str | None] = {}
    words = _agent_words(jobs)
    for at, word in enumerate(words):
        if word.startswith("--"):
            assert word not in flags, f"{word} is given twice"
            following = words[at + 1] if at + 1 < len(words) else "--"
            flags[word] = None if following.startswith("--") else following

    limits = {flag: value for flag, value in flags.items() if flag not in ("--allowedTools", "--disallowedTools")}
    assert limits == {
        "--restricted": None,
        "--strict-mcp-config": None,
        "--permission-mode": "default",
        "--tools": "Read,Grep,Glob,Write,Edit",
        "--add-dir": "RUNNER_TEMP/feeds",
        "--max-turns": "200",
    }
    # Nothing else on the step may set a mode or hand it settings of its own.
    assert set(_agent_step(jobs)["with"]) == {
        "anthropic_api_key", "claude_code_oauth_token", "anthropic_workspace_id", "github_token",
        "path_to_bun_executable", "path_to_claude_code_executable", "claude_args", "prompt",
    }


def test_the_agent_step_asks_for_nothing_the_runner_lacks(jobs):
    """REGRESSION: the step set CLAUDE_CODE_SUBPROCESS_ENV_SCRUB. Claude Code then stops before it starts unless
    bubblewrap is installed, which GitHub's image does not list and nothing in the job installs."""
    assert "env" not in _agent_step(jobs)
    assert "env" not in _agent_job(jobs)[1]


def test_the_agent_job_installs_no_package_and_does_not_judge_its_own_output(jobs):
    """With no shell the agent runs no Python, so the job that holds the model credential
    installs no package at all and does not run the checks on its own output. What it does
    fetch is held by test_agent_tools.py."""
    _, job = _agent_job(jobs)
    scripts = "\n".join(_runs(job))

    assert "pip" not in scripts and "evals/run.py" not in scripts
    assert not re.search(r"\b(curl|wget|npm|npx|apt-get|bunx?)\b", scripts)
    assert not [step for step in job["steps"] if "setup-python" in str(step.get("uses", ""))]


def test_the_report_is_judged_in_a_job_the_agent_never_touched(jobs):
    """REGRESSION: ``evals/run.py --files`` ran as the last step of the agent's job, in
    the agent's checkout. Steps share a machine and jobs do not."""
    agent_name, _ = _agent_job(jobs)
    judges = [name for name, job in jobs.items() if any("evals/run.py" in run for run in _runs(job))]
    assert judges == ["verify"]

    verify = jobs["verify"]
    assert verify["needs"] == agent_name
    # It must run when the agent's job failed after uploading a report, and an `if:` replaces
    # the wait-for-success that `needs:` implies, so both halves are written out.
    assert verify["if"].startswith("always() && ") and "needs.generate.result != 'skipped'" in verify["if"]
    assert verify.get("permissions") == {"contents": "read"}

    uses = [str(step.get("uses", "")) for step in verify["steps"]]
    assert uses[0].startswith("actions/checkout@"), "verify must start from its own checkout"
    assert not [name for name in uses if "claude-code-action" in name]
    assert [step["with"]["name"] for step in verify["steps"] if "download-artifact" in str(step.get("uses", ""))] == [
        "threat-intel-report"
    ]

    # It holds no credential: nothing in it is read from the secrets context.
    text = yaml.safe_dump(verify)
    assert "secrets" not in text.lower() and "github.token" not in text

    # The invariants are the LAST thing it does, after the report is published.
    names = [step.get("name") for step in verify["steps"]]
    assert names.index("Publish the report to the run summary and job log") < len(names) - 1
    assert "evals/run.py --files" in _runs(verify)[-1]


def test_the_persona_is_one_of_the_skills_personas_and_is_checked_before_the_agent(jobs):
    """REGRESSION: ``persona`` was a free-text input pasted into the agent's prompt."""
    workflow = yaml.safe_load(_WORKFLOW.read_text(encoding="utf-8"))
    # PyYAML reads the key `on` as the boolean True.
    persona = workflow[True]["workflow_dispatch"]["inputs"]["persona"]
    spec = yaml.safe_load(
        (_WORKFLOW.parents[2] / "skills" / "cyber-threat-intel" / "spec.yaml").read_text(encoding="utf-8")
    )

    assert persona["type"] == "choice"
    assert persona["options"] == [key for key in spec["persona_profiles"] if key != "description"]

    _, job = _agent_job(jobs)
    names = [step.get("name") for step in job["steps"]]
    check = job["steps"][names.index("Note the date and check the persona")]
    assert names.index("Note the date and check the persona") < names.index("Generate the report")
    listed = re.search(r'case "\$PERSONA" in\s+([a-z_|]+)\) ;;', check["run"]).group(1).split("|")
    assert listed == persona["options"]
    # The agent has no shell to ask for the date, so the same step hands it over.
    assert "steps.today.outputs.date" in _agent_step(jobs)["with"]["prompt"]


def test_the_counts_the_agent_cannot_make_without_a_shell_are_made_for_it(jobs):
    """The agent has no shell to count with, so the prefetch job counts and hands the counts
    over with the feed file. A step that never ran, or a file that never travelled, would
    leave the prompt pointing at nothing."""
    prefetch = jobs["prefetch"]
    scripts = _runs(prefetch)
    fetch = next(at for at, run in enumerate(scripts) if "prefetch_feeds.py" in run)
    count = next(at for at, run in enumerate(scripts) if "digest_feeds.py" in run)

    assert fetch < count
    assert _argv(scripts[count]) == [
        "python",
        "scripts/digest_feeds.py",
        "$RUNNER_TEMP/feed-data.json",
        "--out",
        "$RUNNER_TEMP/feed-digest.json",
    ]

    uploads = [step["with"] for step in prefetch["steps"] if "upload-artifact" in str(step.get("uses", ""))]
    assert len(uploads) == 1 and uploads[0]["name"] == "feed-data"
    assert [line.rsplit("/", 1)[-1] for line in uploads[0]["path"].splitlines()] == [
        "feed-data.json",
        "feed-digest.json",
    ]

    prompt = _agent_step(jobs)["with"]["prompt"]
    assert "feeds/feed-digest.json" in prompt
    assert "where the two files differ, it is right" in " ".join(prompt.split())


def test_the_agent_is_not_told_to_read_the_whole_feed_file(jobs):
    """REGRESSION: the prompt called the feed file "several megabytes" and said to read it
    first, in pages. In the five scheduled runs from 2026-11-30 to 2026-12-28 it was 94 to
    128 MB, millions of lines, and the step stops at 200 turns. The digest comes first, and
    the feed file is searched."""
    prompt = " ".join(_agent_step(jobs)["with"]["prompt"].split())

    assert prompt.index("feeds/feed-digest.json first") < prompt.index("feeds/feed-data.json")
    assert "Do not read it from end to end. Find things in it with Grep" in prompt
    assert "several megabytes" not in prompt and "Read it first" not in prompt
