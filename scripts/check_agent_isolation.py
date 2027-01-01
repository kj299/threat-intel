"""The two checks that keep feed credentials away from the report agent.

``scheduled-report.yml`` runs in three jobs. ``prefetch`` holds every feed
credential and runs a fixed script; ``generate`` runs an LLM agent that reads
what the feeds sent and holds the model credential only. This script is what
the ``validate`` workflow runs to hold the workflow files to that, in two
steps of the ``validate`` job:

``isolation``
    No job that runs the agent may read anything from the secrets context but
    the model credentials, and none may name a credential a feed adapter reads.

``coverage``
    Every credential a feed adapter reads is passed to the ``prefetch`` job.
    Without this half the first is satisfied by passing no credential at all.

Run from any directory::

    python scripts/check_agent_isolation.py             # both checks
    python scripts/check_agent_isolation.py isolation   # one, as the workflow runs it
    python scripts/check_agent_isolation.py coverage

Each check prints one ``OK:`` line and returns 0, or prints ``FAIL:`` with what
it found and returns 1. ``--root`` names another tree to read, which is how the
tests in ``mcp/tests/test_agent_isolation.py`` hand it workflow files written
for the purpose.

Until 2027-01-01 both checks were Python written inside ``validate.yml``.
GitHub held that workflow's run on a pull request as possibly malicious, and
it ran only after someone with write access approved it. GitHub does not say
what it read to decide that; the workflow had just gained some 9,000
characters of inline program that writes out expressions on the secrets
context in order to refuse them. The code now lives here, where it is reviewed
as code and has tests, and the workflow holds only the line that starts it.
Nothing here is written so that a scanner cannot see it: the shapes this check
refuses are spelled out in full, below and in its tests.

The move changed nothing: the inline code and this script gave the same exit
status and the same output on every workflow file they were both run on. Two
ways round the check that the inline code had as well were closed afterwards,
the same day, and on those this script refuses what the inline code passed:
closing braces inside a quoted string (see ``split``), and the action's name
written in other letter case (see ``check_isolation``).

What it does not see. A job is the agent's when one of its steps uses an
action whose name holds ``claude-code-action``. An agent started any other
way -- a ``run:`` line that starts the command-line program, an action under
another name that wraps it, a reusable workflow kept in another repository --
is not recognised, and its job is not held to the rule. In
``scheduled-report.yml`` that fails: the check requires an agent job there.
In another workflow file it passes unseen.

PyYAML is the one import from outside the standard library, and it is meant.
It is an existing dependency of this repository, installed by digest from
``mcp/requirements-locked.txt`` in the job that runs this, and the inline code
used it too. A workflow has to be read by a real YAML parser, not by patterns
over its text: comments are dropped, anchors and block scalars are resolved,
and what is left is what reaches the runner.
"""

import sys

# Run as a script, Python puts this file's folder first on its path, and the
# imports below would take a file of the same name from it: a planted
# `scripts/yaml.py` would be the parser this check reads workflows with. `sys`
# is built into the interpreter and cannot be replaced that way, so the folder
# comes off the path before anything else is imported. With -P or -I it was
# never put there. (The inline code this replaces ran from standard input,
# which puts the working directory, the repository's root, there instead.)
if __name__ == "__main__" and sys.path and not (getattr(sys.flags, "safe_path", False) or sys.flags.isolated):
    del sys.path[0]

import argparse  # noqa: E402
import pathlib  # noqa: E402
import re  # noqa: E402

import yaml  # noqa: E402

ADAPTERS = "mcp/src/threat_intel_mcp/adapters"
WORKFLOWS = ".github/workflows"
REPORT = "scheduled-report.yml"

# What the agent's job may read from the secrets context, and nothing
# else: the three names the model credential is stored under and the
# workspace id one kind of API key needs.
MODEL_CREDENTIALS = frozenset(
    ["ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN", "CLAUDEOUATH", "ANTHROPIC_WORKSPACE_ID"]
)

# The names the adapters read. Derived from the adapters rather than
# hardcoded: EnvCredentialProvider maps (adapter, key) -> {ADAPTER}_{KEY}
# (vault/env.py), so a new credentialed feed is covered automatically.
LOOKUP = re.compile(r'_credentials\.get\(\s*"([a-z0-9_]+)"\s*,\s*"([a-z_]+)"\s*\)')

# The context's name as a word. Expressions ignore case, so this does.
CONTEXT = re.compile(r"(?i)(?<![\w.])secrets(?!\w)")
OPEN = "${{"


def adapter_credentials(root):
    """The environment names the feed adapters under ``root`` read their credentials from."""
    expected = set()
    for src in sorted((root / ADAPTERS).glob("*.py")):
        for adapter_name, key in LOOKUP.findall(src.read_text(encoding="utf-8")):
            expected.add(f"{adapter_name.upper()}_{key.upper()}")
    return expected


def strings(node):
    """Every key and every text value under a parsed YAML node."""
    if isinstance(node, dict):
        for key, value in node.items():
            yield str(key)
            yield from strings(value)
    elif isinstance(node, list):
        for value in node:
            yield from strings(value)
    elif isinstance(node, str):
        yield node


def split(text):
    """The expressions written in `text`, and what is left of it, cut where the runner cuts it.

    An expression runs from `${{` to the first `}}` that is not inside a
    quoted string, and a single quote opens or closes one: that is how the
    Actions runner finds its end (ParseScalar in TemplateReader.cs of
    actions/runner, read on 2027-01-01; it was not tried on a run). Until that
    day this check ended an expression at the first `}}` wherever it stood,
    so in `${{ format('}}{0}', secrets ['SHODAN']) }}` it read what follows
    the quoted braces as plain text, where a blank before the bracket or the
    dot is let through, and the job passed. One that is never closed is read
    as an expression to the end of its text; the runner refuses the file.
    """
    bodies, plain = [], []
    at = 0
    while True:
        start = text.find(OPEN, at)
        if start < 0:
            plain.append(text[at:])
            return bodies, " ".join(plain)
        plain.append(text[at:start])
        end = None
        in_string = False
        for i in range(start + len(OPEN), len(text)):
            if text[i] == "'":
                in_string = not in_string
            elif not in_string and text[i] == "}" and text[i - 1] == "}":
                end = i
                break
        if end is None:
            bodies.append(text[start + len(OPEN):])
            return bodies, " ".join(plain)
        bodies.append(text[start + len(OPEN):end - 1])
        at = end + 1


def uses(text, expression):
    """What `text` takes from the secrets context besides a model credential.

    Inside an expression every mention of the context has to be
    `secrets.<a model credential>`; anything else -- an index, a
    wildcard, the context passed whole to toJSON() or format() -- can
    reach any secret. Outside one, the same shapes are refused where
    they are written out, and the bare word is left alone: a shell
    comment may say "secrets".
    """
    found = []
    for mention in CONTEXT.finditer(text):
        rest = text[mention.end():]
        named = re.match(r"\s*\.\s*([A-Za-z_][\w-]*)" if expression else r"\.([A-Za-z_][\w-]*)", rest)
        if named:
            if named.group(1).upper() not in MODEL_CREDENTIALS:
                found.append(f"secrets.{named.group(1)}")
        elif re.match(r"\s*\[" if expression else r"\[", rest):
            found.append("secrets[...], a secret chosen by an expression")
        elif re.match(r"\s*\.\s*\*" if expression else r"\.\*", rest):
            found.append("secrets.*, every secret")
        elif expression or re.search(r"(?i)toJSON\s*\(\s*$", text[:mention.start()]):
            found.append("the whole secrets context (toJSON(secrets) or the like)")
    return found


def taken(node):
    """Every such use under a parsed YAML node, in its expressions and in its plain text."""
    found = []
    for text in strings(node):
        bodies, plain = split(text)
        for body in bodies:
            found += uses(body, True)
        found += uses(plain, False)
    return found


def conditions(job):
    """`if:` is an expression written without the braces: the job's own, and each step's."""
    found = [job.get("if")] + [step.get("if") for step in job.get("steps") or [] if isinstance(step, dict)]
    return [str(value) for value in found if value is not None]


def check_isolation(root):
    """No feed credential reaches a job that runs the agent. Prints the finding; returns the exit status."""
    # scheduled-report.yml runs an LLM agent whose job is to ingest
    # untrusted content -- threat feeds, vendor blogs, leak-site
    # aggregators, arbitrary web pages -- and publishes what it writes.
    # Any feed credential placed in that step's environment is reachable
    # by the agent and can leave in the published report; masking catches
    # only an exact value, never a transformed one.
    #
    # Narrowing --allowedTools does NOT mitigate this. Claude Code runs a
    # built-in set of read-only Bash commands without consulting the
    # allowlist, and that set includes `echo` and `cat`; it "is not
    # configurable" (docs/en/permissions). So `echo $VIRUSTOTAL_API_KEY`
    # is available under any Bash allow rule, and enumerating deny rules
    # for every way a shell can read its environment is whack-a-mole that
    # would only look like protection.
    #
    # The invariant this check enforces: feed credentials never enter the
    # agent's process environment. Paid feeds belong in a separate job
    # that fetches first and hands the agent a data file -- the shape
    # scheduled-report.yml's prefetch job uses. See docs/report-runbook.md.
    #
    # Model credentials are the one exception, by name: the agent
    # authenticates with them, so its job has to be handed them. They are
    # listed in MODEL_CREDENTIALS, and the list is the whole of what the
    # job may take.
    #
    # An allow-list, not a list of names to refuse. The first version
    # searched the agent's job for the names the adapters read, and
    # five feeds are stored in this repository under other names
    # (`SHODAN`, `ABUSEIPDB`, `VIRUSTOTAL_API`, `ALIENVAULT_OTX_API`,
    # `GREYNOISE_API`; scheduled-report.yml reads both). A job handed
    # `secrets.SHODAN` passed, and so did `toJSON(secrets)`,
    # `secrets['SHODAN_' + 'API_KEY']` and an `env:` at the top of the
    # file, which reaches every job. None of those names a refused name.
    #
    # The names the adapters read are still refused by name as well, so a
    # feed credential written into the job without the secrets context
    # (a literal, a repository variable) is reported too.
    expected = adapter_credentials(root)
    if not expected:
        print("FAIL: found no adapter credential lookups -- has the "
              "CredentialProvider call shape changed? This check would "
              "silently pass forever.")
        return 1

    report = pathlib.Path(WORKFLOWS) / REPORT
    failures = []
    agents = []
    # Every workflow is read, so an agent added to another file is held to
    # the same rule; scheduled-report.yml is the one that must have one.
    for workflow in sorted((root / WORKFLOWS).glob("*.y*ml")):
        # Match against the PARSED workflow, not the raw text. Comments are
        # the difference: the header explains this rule and names
        # credentials as examples of what not to add, which a scan of the
        # file's text would flag. The parser drops comments and keeps what
        # reaches the runner -- env: keys, expressions, run scripts, action
        # inputs.
        doc = yaml.safe_load(workflow.read_text(encoding="utf-8")) or {}

        # Scoped to the AGENT'S JOB, not the whole file (#169): jobs run
        # on separate machines and share no environment, and the feed
        # credentials have to be named somewhere -- in the job that
        # fetches. Which job is the agent's is derived, not hardcoded: any
        # job invoking anthropics/claude-code-action. GitHub reads an
        # owner's and a repository's name without regard to letter case, so
        # the comparison is made in lower case: until 2027-01-01
        # `Anthropics/Claude-Code-Action` in another workflow file was not
        # seen as an agent.
        agent_jobs = {
            name: job
            for name, job in (doc.get("jobs") or {}).items()
            if isinstance(job, dict) and any(
                "claude-code-action" in str(step.get("uses", "")).lower()
                for step in job.get("steps") or [] if isinstance(step, dict)
            )
        }
        if not agent_jobs:
            continue
        agents += [f"{workflow.name}: {name}" for name in sorted(agent_jobs)]

        # An `env:` at the top of the file is set in every job, the
        # agent's included, so in a workflow that runs an agent it may
        # take nothing from the secrets context at all.
        top = sorted(set(taken(doc.get("env")) + [
            f"secrets.{name}" for name in re.findall(r"(?i)(?<![\w.])secrets\s*\.\s*([A-Za-z_][\w-]*)",
                                                      " ".join(strings(doc.get("env"))))
        ]))
        if top:
            failures.append(f"{workflow.name}: the workflow-level env reads {', '.join(top)}, "
                            "and that env reaches the agent's job")

        for name, job in agent_jobs.items():
            found = taken(job)
            for condition in conditions(job):
                found += uses(condition, True)
            if found:
                failures.append(f"{workflow.name}: job {name!r} reads {', '.join(sorted(set(found)))}")
            text = "\n".join(strings(job))
            hits = sorted(cred for cred in expected if cred in text)
            if hits:
                failures.append(f"{workflow.name}: job {name!r} names {', '.join(hits)}")
            # `secrets: inherit` would hand the job everything, and it is
            # a key, not an expression.
            if str(job.get("secrets", "")).strip() == "inherit":
                failures.append(f"{workflow.name}: job {name!r} uses `secrets: inherit`")

    if not any(agent.startswith(report.name + ":") for agent in agents):
        print("FAIL: found no job using claude-code-action in "
              f"{report.name}. Either the agent step moved and this "
              "check now guards nothing, or the workflow changed shape.")
        return 1

    if failures:
        print("FAIL: the agent's job may read only the model credentials "
              f"({', '.join(sorted(MODEL_CREDENTIALS))}):")
        for line in failures:
            print(f"  {line}")
        print()
        print("Anything else would sit in the environment of an agent that reads "
              "untrusted web content and publishes its output. Fetch the feeds "
              "in a SEPARATE JOB and pass the agent a data file instead -- "
              "the shape the `prefetch` job already uses.")
        return 1
    print(f"OK: none of the {len(expected)} feed credentials appear in "
          f"the agent job(s): {', '.join(agent.split(': ', 1)[1] for agent in agents)}; "
          "they read nothing from the secrets context but the model credentials")
    return 0


def check_coverage(root):
    """Every feed credential reaches the prefetch job. Prints the finding; returns the exit status."""
    # The counterpart to the isolation check above, and the half that was
    # missing. That one asserts no credential reaches the AGENT; this one
    # asserts every credential reaches the FETCHER. Without it the pair is
    # trivially satisfiable by passing no credentials at all, and a feed
    # added to the adapters would degrade to `unverified` forever with no
    # signal -- indistinguishable, in the report, from a key nobody has.
    #
    # This is the CI-visible half of the #169 defect. The other half was
    # invisible here by construction: five secrets existed in repository
    # settings under names the workflow never read (ABUSEIPDB rather than
    # ABUSEIPDB_API_KEY, and four more), so five feeds reported
    # CredentialNotFoundError while their keys sat configured. No check
    # can see repository settings, so scheduled-report.yml now reads both
    # the canonical name and the repository's actual one.
    expected = adapter_credentials(root)
    if not expected:
        print("FAIL: found no adapter credential lookups -- has the "
              "CredentialProvider call shape changed? This check would "
              "silently pass forever.")
        return 1

    doc = yaml.safe_load(
        (root / WORKFLOWS / REPORT).read_text(encoding="utf-8")
    )
    job = doc["jobs"].get("prefetch")
    if job is None:
        print("FAIL: scheduled-report.yml has no `prefetch` job. Feed "
              "credentials live there and nowhere else; if it was renamed, "
              "update this check and the isolation check together.")
        return 1

    provided = set()
    for step in job.get("steps", []):
        provided.update((step.get("env") or {}).keys())

    missing = sorted(expected - provided)
    if missing:
        print("FAIL: these adapter credentials are never passed to the "
              "prefetch job, so their feeds can only ever degrade:")
        for name in missing:
            print(f"  {name}")
        print()
        print("Add them to the `env:` block of the fetch step. A feed "
              "whose key is never passed reports CredentialNotFoundError "
              "identically to a feed nobody has a key for.")
        return 1
    print(f"OK: all {len(expected)} feed credentials are passed to the "
          f"prefetch job")
    return 0


CHECKS = {"isolation": check_isolation, "coverage": check_coverage}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("check", nargs="?", choices=sorted(CHECKS),
                        help="the one check to run; both, in the order isolation then coverage, when omitted")
    parser.add_argument("--root", type=pathlib.Path, default=pathlib.Path(__file__).resolve().parents[1],
                        help="the tree to read (default: the repository this script is in)")
    arguments = parser.parse_args(argv)
    names = [arguments.check] if arguments.check else ["isolation", "coverage"]
    # Both run even when the first fails, so one run shows everything wrong.
    return max(CHECKS[name](arguments.root) for name in names)


if __name__ == "__main__":
    sys.exit(main())
