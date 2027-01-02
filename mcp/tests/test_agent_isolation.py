"""Tests of ``scripts/check_agent_isolation.py``, the two credential checks of the report path.

The checks ran for months as Python written inside ``validate.yml`` and had no
test: what proved them was that the committed workflow passed. That says
nothing about what they refuse. Each test below hands the check a workflow file
written for one way of getting a feed credential to the report agent, and each
was seen to fail with the line of the script that refuses it taken out.

The workflow files here are written out in full, as someone would commit them.
They are held in a temporary tree with three made-up adapters, so the names a
test expects do not move when a feed is added.

Run twice by ``validate.yml``, under pytest both times. The ``validate`` job
runs this file, ``test_report_workflow.py`` and ``test_agent_tools.py`` in one
step, straight after the two checks: that job is the only check the branch rule
on ``main`` requires (read from GitHub on 2027-01-01), so a test that ran only
elsewhere could fail and the pull request still merge. The ``mcp-tests`` job
runs them with the rest of ``mcp/tests``, on every Python version in its
matrix. PyYAML is in both jobs from ``mcp/requirements-locked.txt``. None of the
three imports the package, so they run in a job that has not installed it.
"""

from __future__ import annotations

import importlib.util
import json
import pathlib
import re
import shlex
import shutil
import subprocess
import sys

import pytest
import yaml

ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "check_agent_isolation.py"
VALIDATE = ROOT / ".github" / "workflows" / "validate.yml"

_spec = importlib.util.spec_from_file_location("check_agent_isolation", SCRIPT)
check = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(check)

# Three made-up adapters: the names they read are SHODAN_API_KEY,
# VIRUSTOTAL_API_KEY and OTX_API_KEY.
ADAPTERS = {
    "shodan.py": 'key = self._credentials.get("shodan", "api_key")\n',
    "two.py": (
        'a = self._credentials.get("virustotal", "api_key")\n'
        'b = self._credentials.get(\n    "otx", "api_key"\n)\n'
    ),
}
FEEDS = ("OTX_API_KEY", "SHODAN_API_KEY", "VIRUSTOTAL_API_KEY")

ACTION = "anthropics/claude-code-action@0000000000000000000000000000000000000000 # v1"

# A report workflow of the shape the real one has: a job that holds the feed
# credentials and a job that runs the agent with a model credential. The
# words in capitals are where a test writes what it is about.
TEMPLATE = """\
name: report
on: workflow_dispatch
TOP
jobs:
  prefetch:
    runs-on: ubuntu-latest
    steps:
      - name: fetch
        run: python mcp/scripts/prefetch_feeds.py
        env:
          OTX_API_KEY: ${{ secrets.OTX_API_KEY || secrets.ALIENVAULT_OTX_API }}
          SHODAN_API_KEY: ${{ secrets.SHODAN_API_KEY || secrets.SHODAN }}
          VIRUSTOTAL_API_KEY: ${{ secrets.VIRUSTOTAL_API_KEY || secrets.VIRUSTOTAL_API }}
  generate:
    needs: prefetch
    runs-on: ubuntu-latest
    JOB
    steps:
      - uses: ACTION
        STEP
        with:
          anthropic_api_key: ${{ secrets.ANTHROPIC_API_KEY }}
          INPUT
      MORE_STEPS
  MORE_JOBS
"""


def workflow(*, top="", job="", step="", action_input="", more_steps="", more_jobs="", action=ACTION) -> str:
    """The template with each place filled in; a place left empty leaves its line out."""
    text = TEMPLATE
    for mark, value in (("TOP", top), ("JOB", job), ("STEP", step), ("INPUT", action_input),
                        ("MORE_STEPS", more_steps), ("MORE_JOBS", more_jobs)):
        line = next(line for line in text.splitlines() if line.strip() == mark)
        indent = line[: len(line) - len(line.lstrip())]
        filled = "\n".join(indent + part if part else part for part in value.splitlines())
        text = text.replace(line + "\n", filled + "\n" if filled else "", 1)
    return text.replace("ACTION", action)


def tree(tmp_path: pathlib.Path, report: str | None, *, adapters=ADAPTERS, **others: str) -> pathlib.Path:
    """A tree holding the adapters and the workflow files given; ``report`` is scheduled-report.yml."""
    folder = tmp_path / check.ADAPTERS
    folder.mkdir(parents=True)
    for name, text in adapters.items():
        (folder / name).write_text(text, encoding="utf-8")
    workflows = tmp_path / check.WORKFLOWS
    workflows.mkdir(parents=True)
    if report is not None:
        (workflows / check.REPORT).write_text(report, encoding="utf-8")
    for name, text in others.items():
        (workflows / name.replace("_", ".")).write_text(text, encoding="utf-8")
    return tmp_path


def isolation(tmp_path, capsys, report, **kwargs) -> tuple[int, str]:
    status = check.check_isolation(tree(tmp_path, report, **kwargs))
    return status, capsys.readouterr().out


def coverage(tmp_path, capsys, report, **kwargs) -> tuple[int, str]:
    status = check.check_coverage(tree(tmp_path, report, **kwargs))
    return status, capsys.readouterr().out


def refused(result: tuple[int, str], line: str) -> None:
    """The check failed, and said exactly this about the workflow."""
    status, out = result
    assert status == 1, out
    assert out.startswith("FAIL: the agent's job may read only the model credentials"), out
    assert f"  {line}\n" in out, out


# --- the fixture itself -------------------------------------------------------


def test_the_template_is_a_workflow_that_passes(tmp_path, capsys):
    """Every test below changes one thing in this file, so it has to pass as it stands."""
    text = workflow()
    assert not re.search(r"\b(TOP|JOB|STEP|INPUT|MORE_STEPS|MORE_JOBS|ACTION)\b", text)
    assert sorted(yaml.safe_load(text)["jobs"]) == ["generate", "prefetch"]
    status, out = isolation(tmp_path, capsys, text)
    assert (status, out) == (0, "OK: none of the 3 feed credentials appear in the agent job(s): generate; "
                                "they read nothing from the secrets context but the model credentials\n")


def test_the_made_up_adapters_are_read_as_the_real_ones_are(tmp_path):
    assert check.adapter_credentials(tree(tmp_path, None)) == set(FEEDS)


# --- what the agent's job may read ---------------------------------------------


@pytest.mark.parametrize("name", ["ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN", "CLAUDEOUATH", "ANTHROPIC_WORKSPACE_ID"])
def test_the_agent_job_may_read_each_model_credential(tmp_path, capsys, name):
    status, out = isolation(tmp_path, capsys, workflow(step=f"env:\n  MODEL: ${{{{ secrets.{name} }}}}"))
    assert status == 0, out


def test_a_model_credential_is_allowed_in_any_letter_case(tmp_path, capsys):
    """Expressions ignore case, so `secrets.anthropic_api_key` is the same secret."""
    status, out = isolation(tmp_path, capsys, workflow(step="env:\n  MODEL: ${{ Secrets.anthropic_api_key }}"))
    assert status == 0, out


@pytest.mark.parametrize("name", ["ANTHROPIC_API_KEY_2", "ANTHROPIC_API_KEY-OLD", "XANTHROPIC_API_KEY"])
def test_a_name_that_only_looks_like_a_model_credential_is_refused(tmp_path, capsys, name):
    """The whole name is compared. A hyphen is part of a name in an expression, so it is read to its end."""
    refused(isolation(tmp_path, capsys, workflow(step=f"env:\n  MODEL: ${{{{ secrets.{name} }}}}")),
            f"scheduled-report.yml: job 'generate' reads secrets.{name}")


def test_the_list_of_model_credentials_is_exactly_what_the_real_agent_job_reads():
    """No name is on the list that the job does not use: an unused one is a secret the job could take unseen."""
    assert check.MODEL_CREDENTIALS == {
        "ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN", "CLAUDEOUATH", "ANTHROPIC_WORKSPACE_ID"
    }
    jobs = yaml.safe_load((ROOT / check.WORKFLOWS / check.REPORT).read_text(encoding="utf-8"))["jobs"]
    read = set(re.findall(r"secrets\.([A-Z_]+)", "\n".join(check.strings(jobs["generate"]))))
    assert read == check.MODEL_CREDENTIALS


def test_the_fetching_job_may_read_feed_credentials(tmp_path, capsys):
    """The rule is about the agent's job. The template's prefetch job reads six feed secrets and passes."""
    status, out = isolation(tmp_path, capsys, workflow())
    assert status == 0, out
    assert "secrets.SHODAN }}" in workflow()


def test_a_comment_that_names_a_credential_is_not_a_use(tmp_path, capsys):
    """The workflow is parsed, so a comment saying what not to add does not fail the check."""
    text = workflow(step="# never add SHODAN_API_KEY: ${{ secrets.SHODAN }} or toJSON(secrets) here")
    assert "toJSON(secrets)" in text
    status, out = isolation(tmp_path, capsys, text)
    assert status == 0, out


def test_the_bare_word_in_a_shell_comment_is_not_a_use(tmp_path, capsys):
    status, out = isolation(tmp_path, capsys, workflow(more_steps="- run: |\n    # holds no secrets\n    echo done"))
    assert status == 0, out


# --- the bypasses the check names, one each -------------------------------------


def test_a_feed_secret_under_its_other_stored_name_is_refused(tmp_path, capsys):
    """`secrets.SHODAN` is no name an adapter reads, which is how the first version of the check missed it."""
    refused(isolation(tmp_path, capsys, workflow(step="env:\n  FOO: ${{ secrets.SHODAN }}")),
            "scheduled-report.yml: job 'generate' reads secrets.SHODAN")


def test_a_feed_secret_behind_a_model_credential_is_refused(tmp_path, capsys):
    text = workflow(step="env:\n  FOO: ${{ secrets.ANTHROPIC_API_KEY || secrets.VIRUSTOTAL_API }}")
    refused(isolation(tmp_path, capsys, text), "scheduled-report.yml: job 'generate' reads secrets.VIRUSTOTAL_API")


@pytest.mark.parametrize("expression", [
    "toJSON(secrets)",
    "toJSON( secrets )",
    "format('{0}', secrets)",
    "contains(secrets, 'x')",
])
def test_the_whole_context_is_refused(tmp_path, capsys, expression):
    refused(isolation(tmp_path, capsys, workflow(step=f"env:\n  ALL: ${{{{ {expression} }}}}")),
            "scheduled-report.yml: job 'generate' reads the whole secrets context (toJSON(secrets) or the like)")


def test_the_whole_context_written_outside_an_expression_is_refused(tmp_path, capsys):
    """A run block that writes `toJSON(secrets)` out as text, with no braces around it, is refused too."""
    refused(isolation(tmp_path, capsys, workflow(more_steps="- run: echo 'toJSON(secrets)'")),
            "scheduled-report.yml: job 'generate' reads the whole secrets context (toJSON(secrets) or the like)")


@pytest.mark.parametrize("expression", [
    "secrets['SHODAN_' + 'API_KEY']",
    "secrets[format('{0}_API_KEY', 'SHODAN')]",
    "secrets ['SHODAN']",
])
def test_a_secret_chosen_by_an_index_is_refused(tmp_path, capsys, expression):
    """No name is written at all here, so only the shape can be refused."""
    refused(isolation(tmp_path, capsys, workflow(step=f"env:\n  FOO: ${{{{ {expression} }}}}")),
            "scheduled-report.yml: job 'generate' reads secrets[...], a secret chosen by an expression")


def test_every_secret_by_a_wildcard_is_refused(tmp_path, capsys):
    refused(isolation(tmp_path, capsys, workflow(step="env:\n  FOO: ${{ join(secrets.*, ',') }}")),
            "scheduled-report.yml: job 'generate' reads secrets.*, every secret")


@pytest.mark.parametrize("expression", ["SECRETS.SHODAN", "Secrets.SHODAN", "secrets . SHODAN", "secrets. SHODAN"])
def test_letter_case_and_blanks_do_not_hide_a_name(tmp_path, capsys, expression):
    refused(isolation(tmp_path, capsys, workflow(step=f"env:\n  FOO: ${{{{ {expression} }}}}")),
            "scheduled-report.yml: job 'generate' reads secrets.SHODAN")


def test_an_expression_written_over_several_lines_is_read(tmp_path, capsys):
    """A block scalar keeps its line breaks, and an expression may run across them."""
    text = workflow(more_steps="- run: |\n    echo ${{ format('{0}',\n      secrets) }}")
    assert yaml.safe_load(text)["jobs"]["generate"]["steps"][1]["run"] == "echo ${{ format('{0}',\n  secrets) }}\n"
    refused(isolation(tmp_path, capsys, text),
            "scheduled-report.yml: job 'generate' reads the whole secrets context (toJSON(secrets) or the like)")


# An expression ends at the first `}}` outside a quoted string: that is where
# the runner ends it. Until 2027-01-01 the check ended it at the first `}}`
# wherever it stood, and read the rest as plain text, where a blank before the
# bracket or the dot, and the bare word, are let through. All three passed.
@pytest.mark.parametrize("expression, found", [
    ("format('}}{0}', secrets ['SHODAN'])", "secrets[...], a secret chosen by an expression"),
    ("format('}}{0}', secrets . SHODAN)", "secrets.SHODAN"),
    ("format('}}{0}', secrets)", "the whole secrets context (toJSON(secrets) or the like)"),
])
def test_closing_braces_inside_a_quoted_string_do_not_end_the_expression(tmp_path, capsys, expression, found):
    refused(isolation(tmp_path, capsys, workflow(action_input=f"settings: ${{{{ {expression} }}}}")),
            f"scheduled-report.yml: job 'generate' reads {found}")


def test_quoted_braces_that_hide_nothing_are_allowed(tmp_path, capsys):
    text = workflow(action_input="settings: ${{ format('}}{0}', secrets.ANTHROPIC_API_KEY) }}")
    status, out = isolation(tmp_path, capsys, text)
    assert status == 0, out


@pytest.mark.parametrize("text, bodies, plain", [
    ("no expression", [], "no expression"),
    ("a ${{ b }} c", [" b "], "a   c"),
    ("${{ a }}${{ b }}", [" a ", " b "], "  "),
    ("${{}}", [""], " "),
    # A quote opens and closes a string; two in a row are an escaped quote and leave it as it was.
    ("${{ 'a}}b' }} c", [" 'a}}b' "], "  c"),
    ("${{ 'it''s }}' }} c", [" 'it''s }}' "], "  c"),
    # A string's own closing brace does not pair with the one after the quote.
    ("${{ 'a}'}} c", [" 'a}'"], "  c"),
    # Quotes outside an expression are text, and do not carry into the next one.
    ("it's ${{ a }} b", [" a "], "it's   b"),
    # Never closed: all of it is read as an expression.
    ("a ${{ secrets ['X']", [" secrets ['X']"], "a "),
    ("a ${{ 'b }} c", [" 'b }} c"], "a "),
    ("a ${{ b }} ${{ c", [" b ", " c"], "a   "),
])
def test_an_expression_is_cut_where_the_runner_cuts_it(text, bodies, plain):
    assert check.split(text) == (bodies, plain)


def test_an_expression_that_is_never_closed_is_read_as_one(tmp_path, capsys):
    """The runner refuses such a file, so nothing is lost by reading it the strict way."""
    refused(isolation(tmp_path, capsys, workflow(action_input="settings: \"${{ secrets ['SHODAN']\"")),
            "scheduled-report.yml: job 'generate' reads secrets[...], a secret chosen by an expression")


@pytest.mark.parametrize("value, found", [
    ("${{ secrets.SHODAN }}", "secrets.SHODAN"),
    ("${{ toJSON(secrets) }}", "the whole secrets context (toJSON(secrets) or the like)"),
    # An env at the top reaches every job, so there even a model credential is refused.
    ("${{ secrets.ANTHROPIC_API_KEY }}", "secrets.ANTHROPIC_API_KEY"),
])
def test_an_env_at_the_top_of_the_file_is_refused(tmp_path, capsys, value, found):
    refused(isolation(tmp_path, capsys, workflow(top=f"env:\n  FOO: {value}")),
            f"scheduled-report.yml: the workflow-level env reads {found}, and that env reaches the agent's job")


def test_an_env_on_the_job_is_refused(tmp_path, capsys):
    refused(isolation(tmp_path, capsys, workflow(job="env:\n  FOO: ${{ secrets.GREYNOISE_API }}")),
            "scheduled-report.yml: job 'generate' reads secrets.GREYNOISE_API")


def test_an_env_on_a_step_is_refused(tmp_path, capsys):
    text = workflow(more_steps="- run: echo\n  env:\n    FOO: ${{ secrets.ABUSEIPDB }}")
    refused(isolation(tmp_path, capsys, text), "scheduled-report.yml: job 'generate' reads secrets.ABUSEIPDB")


def test_an_input_of_the_action_is_refused(tmp_path, capsys):
    """`with:` is not an env block; the whole job is read, not its env blocks."""
    refused(isolation(tmp_path, capsys, workflow(action_input="settings: ${{ secrets.SHODAN }}")),
            "scheduled-report.yml: job 'generate' reads secrets.SHODAN")


def test_an_expression_inside_a_run_block_is_refused(tmp_path, capsys):
    refused(isolation(tmp_path, capsys, workflow(more_steps='- run: echo "${{ secrets.SHODAN }}"')),
            "scheduled-report.yml: job 'generate' reads secrets.SHODAN")


@pytest.mark.parametrize("condition, found", [
    # `if:` is an expression with no braces around it. Read as plain text,
    # none of these three is a shape the check refuses.
    ("format('{0}', secrets) != ''", "the whole secrets context (toJSON(secrets) or the like)"),
    ("secrets . SHODAN != ''", "secrets.SHODAN"),
    ("secrets ['SHODAN'] != ''", "secrets[...], a secret chosen by an expression"),
])
def test_an_if_on_the_job_is_refused(tmp_path, capsys, condition, found):
    refused(isolation(tmp_path, capsys, workflow(job=f"if: {condition}")),
            f"scheduled-report.yml: job 'generate' reads {found}")


def test_an_if_on_a_step_is_refused(tmp_path, capsys):
    refused(isolation(tmp_path, capsys, workflow(step="if: contains(secrets, 'x')")),
            "scheduled-report.yml: job 'generate' reads the whole secrets context (toJSON(secrets) or the like)")


@pytest.mark.parametrize("value", ["inherit", "' inherit '"])
def test_secrets_inherit_on_the_job_is_refused(tmp_path, capsys, value):
    refused(isolation(tmp_path, capsys, workflow(job=f"secrets: {value}")),
            "scheduled-report.yml: job 'generate' uses `secrets: inherit`")


SECOND_JOB = f"""\
triage:
  runs-on: ubuntu-latest
  steps:
    - uses: {ACTION}
      with:
        anthropic_api_key: ${{{{ secrets.ANTHROPIC_API_KEY }}}}
"""


def test_a_second_job_that_runs_the_agent_is_held_to_the_rule(tmp_path, capsys):
    text = workflow(more_jobs=SECOND_JOB + "      env:\n        FOO: ${{ secrets.SHODAN }}\n")
    refused(isolation(tmp_path, capsys, text), "scheduled-report.yml: job 'triage' reads secrets.SHODAN")


def test_a_second_job_that_runs_the_agent_is_named_when_it_passes(tmp_path, capsys):
    status, out = isolation(tmp_path, capsys, workflow(more_jobs=SECOND_JOB))
    assert status == 0, out
    assert "agent job(s): generate, triage;" in out


OTHER_FILE = f"""\
name: other
on: push
jobs:
  helper:
    runs-on: ubuntu-latest
    steps:
      - uses: {ACTION}
"""


@pytest.mark.parametrize("name", ["other_yml", "other_yaml"])
def test_an_agent_in_another_workflow_file_is_held_to_the_rule(tmp_path, capsys, name):
    other = OTHER_FILE + "        env:\n          FOO: ${{ secrets.SHODAN }}\n"
    refused(isolation(tmp_path, capsys, workflow(), **{name: other}),
            f"{name.replace('_', '.')}: job 'helper' reads secrets.SHODAN")


@pytest.mark.parametrize("action", [
    # GitHub reads an owner's and a repository's name without regard to letter
    # case. Until 2027-01-01 the first of these was not seen as an agent.
    "Anthropics/Claude-Code-Action@" + "0" * 40,
    "ANTHROPICS/CLAUDE-CODE-ACTION/base-action@" + "0" * 40,
    # A copy of the action under another owner, or in this repository, runs the same agent.
    "someone/claude-code-action-fork@" + "0" * 40,
    "./.github/actions/claude-code-action",
])
def test_the_action_under_another_spelling_or_owner_is_still_an_agent(tmp_path, capsys, action):
    other = OTHER_FILE.replace(ACTION, action) + "        env:\n          FOO: ${{ secrets.SHODAN }}\n"
    assert action in other
    refused(isolation(tmp_path, capsys, workflow(), other_yml=other), "other.yml: job 'helper' reads secrets.SHODAN")


def test_the_report_workflow_may_spell_the_action_in_any_letter_case(tmp_path, capsys):
    status, out = isolation(tmp_path, capsys, workflow(action="Anthropics/Claude-Code-Action@" + "0" * 40))
    assert status == 0, out
    refused(isolation(tmp_path / "second", capsys, workflow(action="Anthropics/Claude-Code-Action@" + "0" * 40,
                                                           step="env:\n  FOO: ${{ secrets.SHODAN }}")),
            "scheduled-report.yml: job 'generate' reads secrets.SHODAN")


def test_no_job_that_runs_the_agent_is_a_failure(tmp_path, capsys):
    """With the action gone there is nothing to scan, and a check that scans nothing must not pass."""
    status, out = isolation(tmp_path, capsys, workflow(action="actions/checkout@" + "0" * 40))
    assert status == 1
    assert out.startswith("FAIL: found no job using claude-code-action in scheduled-report.yml.")


def test_an_agent_in_another_file_does_not_stand_in_for_the_report_workflow(tmp_path, capsys):
    status, out = isolation(tmp_path, capsys, workflow(action="actions/checkout@" + "0" * 40), other_yml=OTHER_FILE)
    assert status == 1
    assert out.startswith("FAIL: found no job using claude-code-action in scheduled-report.yml.")


@pytest.mark.parametrize("step, name", [
    # Neither reads the secrets context, so only the adapter's name gives it away.
    ("env:\n  SHODAN_API_KEY: placeholder", "SHODAN_API_KEY"),
    ("env:\n  KEY: ${{ vars.VIRUSTOTAL_API_KEY }}", "VIRUSTOTAL_API_KEY"),
])
def test_an_adapter_name_in_the_agent_job_is_refused(tmp_path, capsys, step, name):
    refused(isolation(tmp_path, capsys, workflow(step=step)), f"scheduled-report.yml: job 'generate' names {name}")


def test_a_run_block_that_reads_an_adapter_name_is_refused(tmp_path, capsys):
    refused(isolation(tmp_path, capsys, workflow(more_steps='- run: echo "$OTX_API_KEY"')),
            "scheduled-report.yml: job 'generate' names OTX_API_KEY")


def test_every_finding_is_reported_not_only_the_first(tmp_path, capsys):
    text = workflow(top="env:\n  A: ${{ secrets.SHODAN }}", job="secrets: inherit",
                    step="env:\n  OTX_API_KEY: ${{ toJSON(secrets) }}")
    status, out = isolation(tmp_path, capsys, text)
    assert status == 1
    assert [line.strip() for line in out.splitlines() if line.startswith("  ")] == [
        "scheduled-report.yml: the workflow-level env reads secrets.SHODAN, and that env reaches the agent's job",
        "scheduled-report.yml: job 'generate' reads the whole secrets context (toJSON(secrets) or the like)",
        "scheduled-report.yml: job 'generate' names OTX_API_KEY",
        "scheduled-report.yml: job 'generate' uses `secrets: inherit`",
    ]


def test_adapters_with_no_credential_lookup_are_a_failure(tmp_path, capsys):
    """If the call the names are read from changes shape, both checks would pass for ever on an empty set."""
    status, out = isolation(tmp_path, capsys, workflow(), adapters={"none.py": "# reads no credential\n"})
    assert status == 1
    assert out.startswith("FAIL: found no adapter credential lookups")


# --- the counterpart: every feed credential reaches the fetching job ------------


def test_coverage_passes_when_every_credential_is_passed(tmp_path, capsys):
    assert coverage(tmp_path, capsys, workflow()) == (0, "OK: all 3 feed credentials are passed to the prefetch job\n")


def test_coverage_fails_on_a_credential_the_fetching_job_is_not_passed(tmp_path, capsys):
    text = workflow().replace("          SHODAN_API_KEY: ${{ secrets.SHODAN_API_KEY || secrets.SHODAN }}\n", "")
    status, out = coverage(tmp_path, capsys, text)
    assert status == 1
    assert out.startswith("FAIL: these adapter credentials are never passed to the prefetch job")
    assert [line.strip() for line in out.splitlines() if line.startswith("  ")] == ["SHODAN_API_KEY"]


def test_coverage_reads_a_name_as_it_is_written(tmp_path, capsys):
    """The environment of a Linux process tells `shodan_api_key` from `SHODAN_API_KEY`, and the adapter reads the second."""
    text = workflow().replace("          SHODAN_API_KEY: ", "          shodan_api_key: ")
    assert "shodan_api_key" in yaml.safe_load(text)["jobs"]["prefetch"]["steps"][0]["env"]
    status, out = coverage(tmp_path, capsys, text)
    assert status == 1
    assert [line.strip() for line in out.splitlines() if line.startswith("  ")] == ["SHODAN_API_KEY"]


def test_coverage_fails_when_the_fetching_job_is_renamed(tmp_path, capsys):
    text = workflow().replace("  prefetch:\n", "  fetcher:\n").replace("needs: prefetch", "needs: fetcher")
    status, out = coverage(tmp_path, capsys, text)
    assert status == 1
    assert out.startswith("FAIL: scheduled-report.yml has no `prefetch` job.")


def test_coverage_counts_a_step_env_and_not_the_jobs(tmp_path, capsys):
    """The message says to add the name to the fetch step, and a job's env is not where the check looks."""
    text = workflow().replace("        env:\n", "        env:\n          UNRELATED: x\n", 1)
    for name in FEEDS:
        text = re.sub(rf"\n {{10}}{name}: [^\n]*", "", text, count=1)
    text = text.replace("  prefetch:\n    runs-on: ubuntu-latest\n",
                        "  prefetch:\n    runs-on: ubuntu-latest\n    env:\n"
                        + "".join(f"      {name}: ${{{{ secrets.{name} }}}}\n" for name in FEEDS))
    assert sorted(yaml.safe_load(text)["jobs"]["prefetch"]["env"]) == list(FEEDS)
    status, out = coverage(tmp_path, capsys, text)
    assert status == 1
    assert [line.strip() for line in out.splitlines() if line.startswith("  ")] == list(FEEDS)


def test_coverage_fails_on_adapters_with_no_credential_lookup(tmp_path, capsys):
    status, out = coverage(tmp_path, capsys, workflow(), adapters={"none.py": "# reads no credential\n"})
    assert status == 1
    assert out.startswith("FAIL: found no adapter credential lookups")


# --- the script as the workflow starts it ---------------------------------------

STEPS = {
    "Agent credential isolation (scheduled-report.yml)": "python scripts/check_agent_isolation.py isolation",
    "Every feed credential reaches the prefetch job": "python scripts/check_agent_isolation.py coverage",
}


# The step of the `validate` job that runs this file, and with it the tests of the agent's own limits and of
# the programs it runs on.
TESTS_STEP = "Tests of what the report agent can reach and runs on"
TESTS_FILES = ["test_agent_isolation.py", "test_report_workflow.py", "test_agent_tools.py"]
TESTS_LINE = "python -m pytest -q -p no:cacheprovider " + " ".join(f"mcp/tests/{name}" for name in TESTS_FILES)

# The one status check the rule on `main` requires, as GitHub names it: the
# `name:` of the `validate` job. Read on 2027-01-01 with
# `gh api repos/kj299/threat-intel/rules/branches/main`. A job under another
# name reports a check the rule does not know, and the required one never
# arrives.
REQUIRED_CHECK = "JSON, YAML, and schema conformance"


def _validate_workflow() -> dict:
    return yaml.safe_load(VALIDATE.read_text(encoding="utf-8"))


def _validate_steps() -> list[dict]:
    return _validate_workflow()["jobs"]["validate"]["steps"]


@pytest.mark.parametrize("name", sorted(STEPS))
def test_the_validate_job_still_runs_each_check_and_it_passes_on_this_tree(name):
    """The step is there, it is the one line that starts the script, and that line passes here."""
    steps = [step for step in _validate_steps() if step.get("name") == name]
    assert len(steps) == 1, f"validate.yml must have exactly one step named {name!r}"
    assert steps[0].get("run") == STEPS[name]
    assert set(steps[0]) == {"name", "run"}, "no `if:` or `continue-on-error:` may switch the check off"
    command = shlex.split(steps[0]["run"])
    assert command[0] == "python"
    done = subprocess.run([sys.executable, *command[1:]], cwd=ROOT, capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, done.stdout + done.stderr
    assert done.stdout.startswith("OK: ") and done.stdout.count("\n") == 1, done.stdout


def test_the_required_job_runs_this_file():
    """The branch rule requires the `validate` job and no other, so these tests have to run in it.

    The step's line is not run here: it starts this file.
    """
    steps = [step for step in _validate_steps() if step.get("name") == TESTS_STEP]
    assert len(steps) == 1, f"the validate job must have exactly one step named {TESTS_STEP!r}"
    assert steps[0] == {"name": TESTS_STEP, "run": TESTS_LINE}
    assert pathlib.Path(__file__).resolve() == (ROOT / "mcp" / "tests" / TESTS_FILES[0]).resolve()
    assert all((ROOT / "mcp" / "tests" / name).is_file() for name in TESTS_FILES)


def test_the_startup_check_runs_before_anything_of_the_tree():
    """REGRESSION: it was the last step but one. The steps before it start Python at the root, where a
    planted `json.py` ran first, took itself out of the index, and the check found nothing."""
    steps = _validate_steps()
    assert steps[0]["uses"].startswith("actions/checkout@") and set(steps[0]) == {"uses", "with"}
    assert set(steps[1]) == {"name", "run"}
    assert steps[1]["run"] == "python3 -I scripts/check_agent_startup.py"


def test_nothing_above_the_steps_switches_the_checks_off():
    """The job's keys and the workflow's triggers are held to what they are today, whole.

    A job skipped by its own `if:` reports success to a required check, and one
    skipped because a job it `needs` failed may not block a merge either
    (GitHub's page on troubleshooting required status checks, read 2027-01-01;
    neither was tried here). `continue-on-error:` on the job turns a red step
    green. None of these touches a step, so the tests of the steps do not see
    them. A filter on the trigger does the opposite, by the same page: the
    required check stays pending and the pull request cannot merge at all.
    A change to either is made here too, where a reviewer sees it.
    """
    doc = _validate_workflow()
    # PyYAML reads the key `on` as the boolean true, as YAML 1.1 has it.
    triggers = doc[True] if True in doc else doc["on"]
    assert triggers == {"push": {"branches": ["main"]}, "pull_request": None}, (
        "validate.yml must run on every pull request, with no filter on branches, paths or types, "
        "and on every push to main"
    )
    assert "defaults" not in doc, "a workflow-level `defaults:` can change the shell every step runs in"
    job = doc["jobs"]["validate"]
    assert set(job) == {"name", "runs-on", "timeout-minutes", "env", "steps"}, (
        "the validate job holds a key it did not have: `if:`, `needs:` and `continue-on-error:` can each let "
        "a required check pass without its steps passing, and `defaults:` can change the shell they run in"
    )
    # Without it a `yaml.py` at the root is what the steps import, and one that
    # ends the process with 0 turned every failing check of this job green.
    assert job["env"] == {"PYTHONSAFEPATH": "1"}
    assert job["name"] == REQUIRED_CHECK
    assert job["runs-on"] == "ubuntu-latest"


def _run_script(*arguments: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(SCRIPT), *arguments], cwd=ROOT, capture_output=True, text=True, timeout=120)


def test_the_script_ends_with_the_status_of_a_failed_check(tmp_path):
    """The step is red only if the process ends with 1. Every other test calls the checks inside this process."""
    passing = tree(tmp_path / "passing", workflow())
    handed = tree(tmp_path / "handed", workflow(step="env:\n  FOO: ${{ secrets.SHODAN }}"))
    dropped = tree(tmp_path / "dropped", workflow().replace(
        "          SHODAN_API_KEY: ${{ secrets.SHODAN_API_KEY || secrets.SHODAN }}\n", ""))
    expected = {
        # tree, the check named: exit status, how the output starts
        (passing, "isolation"): (0, "OK: none of the 3 feed credentials"),
        (passing, "coverage"): (0, "OK: all 3 feed credentials"),
        (passing, None): (0, "OK: none of the 3 feed credentials"),
        (handed, "isolation"): (1, "FAIL: the agent's job may read only the model credentials"),
        (handed, "coverage"): (0, "OK: all 3 feed credentials"),
        (handed, None): (1, "FAIL: the agent's job may read only the model credentials"),
        (dropped, "isolation"): (0, "OK: none of the 3 feed credentials"),
        (dropped, "coverage"): (1, "FAIL: these adapter credentials are never passed"),
        # With no check named both run, and the second one's failure is the status.
        (dropped, None): (1, "OK: none of the 3 feed credentials"),
    }
    for (root, name), (status, start) in expected.items():
        done = _run_script(*([name] if name else []), "--root", str(root))
        assert (done.returncode, done.stderr) == (status, ""), (root.name, name, done.stdout, done.stderr)
        assert done.stdout.startswith(start), (root.name, name, done.stdout)


def test_the_script_fails_on_a_check_it_does_not_know():
    done = _run_script("isolaton")
    assert done.returncode == 2 and "invalid choice" in done.stderr, done.stdout + done.stderr


def test_the_real_workflows_name_the_agent_job_and_every_real_credential(capsys):
    assert check.main(["--root", str(ROOT)]) == 0
    isolation_line, coverage_line = capsys.readouterr().out.splitlines()
    expected = check.adapter_credentials(ROOT)
    assert len(expected) >= 10, "the real adapters read more than ten credentials; has the lookup pattern stopped matching?"
    assert isolation_line.startswith(f"OK: none of the {len(expected)} feed credentials appear in the agent job(s): generate;")
    assert coverage_line == f"OK: all {len(expected)} feed credentials are passed to the prefetch job"


def test_with_no_check_named_both_run_and_either_failure_fails(tmp_path, capsys):
    root = tree(tmp_path, workflow(step="env:\n  FOO: ${{ secrets.SHODAN }}"))
    assert check.main(["--root", str(root)]) == 1
    out = capsys.readouterr().out
    assert "job 'generate' reads secrets.SHODAN" in out
    assert out.endswith("OK: all 3 feed credentials are passed to the prefetch job\n")
    assert check.main(["coverage", "--root", str(root)]) == 0
    assert check.main(["isolation", "--root", str(root)]) == 1


@pytest.mark.parametrize("planted", ["yaml.py", "argparse.py"])
def test_a_module_planted_beside_the_script_is_not_what_it_imports(tmp_path, planted):
    """`python scripts/x.py` puts scripts/ first on the import path. A `yaml.py` there would be the parser."""
    folder = tmp_path / "scripts"
    folder.mkdir()
    shutil.copy(SCRIPT, folder / SCRIPT.name)
    (folder / planted).write_text('raise SystemExit("the planted module was imported")\n', encoding="utf-8")
    done = subprocess.run([sys.executable, str(folder / SCRIPT.name), "--root", str(ROOT)],
                          cwd=tmp_path, capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, done.stdout + done.stderr
    assert done.stdout.count("OK: ") == 2


# --- what keeps the check from moving back into the workflow --------------------
#
# On 2027-01-01 GitHub held the `validate` run on a pull request as possibly
# malicious, and it ran only once someone with write access approved it. GitHub
# does not say what it read. The commit before it had rewritten the isolation
# check inside validate.yml: a `run:` block of 194 lines that spells out
# expressions on the secrets context in order to refuse them. These three
# rules are what was done about it, stated so that a test can hold them: the
# two steps are their launch lines (above), and the two below.

# The longest `run:` block in validate.yml was 108 lines when this was written.
MAX_RUN_LINES = 120


def test_validate_yml_names_no_credential_at_all():
    """validate.yml holds no credential and reads none, so it has no reason to name the context or a feed key.

    The whole text is read, comments included: a check that has to write such
    names out belongs in a script under scripts/, with tests beside it.
    """
    text = VALIDATE.read_text(encoding="utf-8")
    found = [f"line {number}: {line.strip()[:100]}" for number, line in enumerate(text.splitlines(), 1)
             if re.search(r"(?i)\bsecrets\b", line)
             or any(name in line for name in check.adapter_credentials(ROOT) | check.MODEL_CREDENTIALS)]
    assert not found, (
        "validate.yml names the secrets context or a credential. Put a check that needs to in a script "
        "under scripts/ and start it from the workflow in one line:\n" + "\n".join(found)
    )


def test_no_run_block_of_validate_yml_is_a_long_program():
    """A ratchet: nothing longer than the longest inline block of today may be added to the workflow."""
    jobs = yaml.safe_load(VALIDATE.read_text(encoding="utf-8"))["jobs"]
    long = {
        f"{job}: {step.get('name')}": len(step["run"].splitlines())
        for job, body in jobs.items() for step in body["steps"]
        if "run" in step and len(step["run"].splitlines()) > MAX_RUN_LINES
    }
    assert not long, (
        f"a `run:` block of validate.yml is over {MAX_RUN_LINES} lines: {long}. "
        "Write the check as a script under scripts/ with tests, and start it from the workflow."
    )


# --- what every workflow file is held to ---------------------------------------
#
# Until 2027-01-02 nothing here noticed `actions/checkout@v7` in place of a
# commit, a checkout that leaves its token on disk, `permissions: write-all` or a
# `pull_request_target` trigger: each was tried, one at a time, with every test
# green. The rules are written as what may be there, not as what may not.

EXAMPLE = ROOT / "docs" / "examples" / "private-daily-feeds-prefetch.yml"
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.y*ml"))
USES = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}")
RELEASE = re.compile(r"# v\d+\.\d+\.\d+")

# The rights a file's token may have. Anything else is added here, where a
# reviewer sees it, in the pull request that needs it.
RIGHTS = {
    "live-feed-check.yml": {"contents": "read", "issues": "write"},
    "record-cassettes.yml": {"contents": "write", "pull-requests": "write"},
    "report-delivery.yml": {"contents": "read", "actions": "read"},
    "report-staleness.yml": {"contents": "read", "issues": "write"},
}
READ_ONLY = {"contents": "read"}
TRIGGERS = {"pull_request", "push", "schedule", "workflow_dispatch"}


class _OneOfEachKey(yaml.SafeLoader):
    """PyYAML keeps the last of two equal keys and says nothing; GitHub refuses the file."""

    def construct_mapping(self, node, deep=False):
        keys = [self.construct_object(key, deep=True) for key, _ in node.value]
        twice = sorted({str(key) for key in keys if keys.count(key) > 1})
        if twice:
            raise yaml.constructor.ConstructorError(None, None, f"written twice: {twice}", node.start_mark)
        return super().construct_mapping(node, deep)


def _read(path: pathlib.Path) -> dict:
    return yaml.load(path.read_text(encoding="utf-8"), Loader=_OneOfEachKey)  # noqa: S506 - a SafeLoader


def _jobs(path: pathlib.Path) -> dict:
    return _read(path)["jobs"]


@pytest.mark.parametrize("path", [*WORKFLOWS, EXAMPLE], ids=lambda path: path.name)
def test_every_workflow_is_held_to_the_same_rules(path):
    text = path.read_text(encoding="utf-8")
    doc = _read(path)

    # A tag can be moved to other code; a commit cannot. The release beside it is
    # the whole one, so that a reader can look it up at its source.
    lines = [line.split("uses:", 1)[1].strip() for line in text.splitlines() if re.match(r"\s*(?:-\s+)?uses:", line)]
    assert lines, "no action found -- has the way they are written changed?"
    for line in lines:
        action, _, release = line.partition(" ")
        assert USES.fullmatch(action), f"not pinned to a full commit: {line}"
        assert RELEASE.fullmatch(release.strip()), f"the release is not named as vX.Y.Z: {line}"
    steps = [step for job in doc["jobs"].values() for step in job.get("steps", [])]
    assert len(lines) == sum("uses" in step for step in steps), "an action is written in a form this test does not read"
    assert not any("uses" in job for job in doc["jobs"].values()), "a job that calls another workflow is not read here"

    # Everything that runs after a checkout can read a token it leaves on disk.
    for step in steps:
        if str(step.get("uses", "")).startswith("actions/checkout@"):
            assert step.get("with", {}).get("persist-credentials") is False, step

        # So a step that pushes asks for its login itself, from its own environment.
        push = re.search(r"^\s*git push\b", step.get("run", ""), re.M)
        if push:
            assert re.search(r"^\s*gh auth setup-git$", step["run"][: push.start()], re.M), step["name"]
            assert "GH_TOKEN" in step["env"]

    triggers = doc[True] if True in doc else doc["on"]
    assert set(triggers) <= TRIGGERS, f"a trigger no workflow here has had: {sorted(set(triggers) - TRIGGERS)}"

    allowed = RIGHTS.get(path.name, READ_ONLY)
    assert doc["permissions"] == allowed, "the rights of a workflow are written in RIGHTS too"
    for name, job in doc["jobs"].items():
        assert set(job.get("permissions", {}).items()) <= set(allowed.items()), f"{name} asks for more than the file"


def test_the_rules_for_workflows_read_the_files_there_are():
    assert len(WORKFLOWS) >= 9 and EXAMPLE.is_file()
    assert set(RIGHTS) <= {path.name for path in WORKFLOWS}


def test_a_key_written_twice_is_refused():
    with pytest.raises(yaml.YAMLError, match="written twice"):
        yaml.load("a:\n  with: 1\n  if: x\n  with: 2\n", Loader=_OneOfEachKey)  # noqa: S506 - a SafeLoader


def test_the_example_pins_what_the_real_workflows_pin():
    """Dependabot does not read the example, so a real workflow's update leaves it behind."""
    def pins(path):
        return dict(re.findall(r"uses:\s*([\w./-]+)@([0-9a-f]{40} # v[\d.]+)", path.read_text(encoding="utf-8")))

    real = {name: pin for path in WORKFLOWS for name, pin in pins(path).items()}
    assert pins(EXAMPLE) and pins(EXAMPLE).items() <= real.items()
    for path in WORKFLOWS:
        assert pins(path).items() <= real.items(), f"{path.name} pins an action at another release than the rest"


def test_a_job_that_reads_a_secret_runs_on_main_in_an_environment():
    """A dispatch names any branch, and the run takes the workflow and the scripts of that branch: one
    pushed with a changed `prefetch_feeds.py` ran it with every feed key. The `if:` is the first layer only,
    since a branch can carry a workflow without it. An environment limited to `main` stops that one, and no
    file here can show whether it is (SECURITY.md says what its owner sets). The agent's environment is
    another one than the feeds', so that one edited line cannot hand it a feed key."""
    found = {}
    for path in WORKFLOWS:
        for name, job in _jobs(path).items():
            if re.search(r"\bsecrets\b(?!\.GITHUB_TOKEN\b)", json.dumps(job)):
                assert "github.ref == 'refs/heads/main'" in job.get("if", ""), f"{path.name}: {name}"
                assert "||" not in job["if"] and "always()" not in job["if"], f"{path.name}: {name}"
                found[path.name, name] = job.get("environment")
    agent = {key for key in found if "claude-code-action" in json.dumps(_jobs(WORKFLOWS[0].parent / key[0])[key[1]])}
    assert agent == {("scheduled-report.yml", "generate")}
    assert {key: value for key, value in found.items() if value != ("model" if key in agent else "feeds")} == {}
    assert len(found) == 6


def test_dependabot_watches_every_pinned_package_and_every_copy_of_an_action():
    """REGRESSION: no Python update arrived from August 2026 to January 2027. Five archived pull requests
    filled a limit of five, and no test read this file. What GitHub then does with it no test here can see."""
    entries = _read(ROOT / ".github" / "dependabot.yml")["updates"]
    assert sorted(entry["package-ecosystem"] for entry in entries) == ["github-actions", "pip"]

    for entry in entries:
        assert entry["cooldown"] == {"default-days": 7} and entry["schedule"]["interval"] == "weekly"
        assert "labels" not in entry, "the repository has no such label, and Dependabot then comments on every PR"

    actions, packages = sorted(entries, key=lambda entry: entry["package-ecosystem"])
    assert packages["directory"] == "/mcp" and packages["open-pull-requests-limit"] > 5
    # Every package in one pull request: each one that moves a version needs the locked file written again.
    assert packages["groups"] == {"mcp-dependencies": {"patterns": ["*"]}}
    # The example is held to the workflows' pins above, so the two have to move in one pull request.
    assert actions["directories"] == ["/", "/" + EXAMPLE.parent.relative_to(ROOT).as_posix()]
    assert actions["groups"] == {"github-actions": {"patterns": ["actions/*"]}}
