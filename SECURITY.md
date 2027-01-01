# Security Policy

This repository is a packaged [Anthropic Agent Skill](https://code.claude.com/docs/en/skills)
plus `threat-intel-mcp`, an MCP server that holds API credentials for the credentialed
threat-intelligence feeds it queries. The credential handling is the part most
worth reporting a bug in.

It is a small project maintained by one person. The commitments below are
deliberately modest so they can actually be kept.

## Reporting a vulnerability

**Use GitHub's private vulnerability reporting:**
[Report a vulnerability](https://github.com/kj299/threat-intel/security/advisories/new).

Private reporting is enabled (confirmed through GitHub's public API on
2026-11-21; it was off until then, issue #164). If that page ever says it is
not enabled, there is no private channel until the maintainer turns it back on
— this file does not invent one. Please wait for the setting rather than
opening a public issue.

That channel is used rather than an email address because this project has no
security mailing list, and publishing a personal address here would be
[fictional infrastructure](CLAUDE.md) of the kind the repository's own
conventions forbid. GitHub's form delivers privately to the maintainer and
gives you a thread to track the response in.

**Please do not open a public issue for a security problem.** Public issues are
the right place for everything else.

### What to include

- What an attacker can do, and what they need in order to do it
- The affected file or component, and a version or commit if you have one
- A reproduction, ideally the smallest one that works

### What to expect

| | |
|---|---|
| Acknowledgement | Best effort, typically within a week |
| Assessment and plan | With the acknowledgement, or shortly after |
| Fix | Depends entirely on severity and scope |
| Credit | Offered in the changelog unless you'd rather not |

There is no bug bounty and no guaranteed response time. If a report goes
unanswered for two weeks, opening a public issue that says only *"awaiting a
response on a private report"* — with no detail — is a reasonable nudge.

## Supported versions

The `main` branch is what is supported. Fixes land there; there is no
backporting to earlier tags, and released versions are not maintained in
parallel. Pin a tag if you need stability, but track `main` for fixes.

## What is in scope

Most valuable first:

- **Credential handling** in `mcp/src/threat_intel_mcp/vault/` — leakage through
  logs, error messages, tool responses, or subprocess environments
- **The egress allowlist** (`netpolicy.py`) — anything that reaches a host it
  should not
- **Sanitisation and validation** (`sanitize.py`, `normalize.py`, `vulns.py`) —
  malformed or hostile upstream feed data reaching a consumer unfiltered
- **Prompt injection through retrieved content.** The skill's whole job is
  ingesting adversary-controlled text. A feed entry that makes it misreport its
  own coverage, drop its intelligence-gaps section, or emit fabricated
  indicators is a real finding — see `evals/` for the resistance checks that
  already exist (issue #83)
- **Anything that puts a feed credential into the agent's reach** in
  `.github/workflows/scheduled-report.yml` — CI blocks this (issue #149), so a
  bypass is worth reporting

## What is out of scope

- **The accuracy of any generated report.** The skill structures AI output and
  is explicit that it does not guarantee correctness. A wrong finding is not a
  vulnerability; a report that *lies about its own coverage* is, and belongs
  under prompt injection above.
- **Vulnerabilities in the upstream feeds themselves** — report those to the
  feed operator.
- **Missing hardening with no demonstrated impact.** A concrete path to harm
  makes a report actionable; a scanner's output on its own usually does not.

## What this project already does

So you can tell the difference between a gap and a deliberate choice:

- Credentials are not committed. `.env` is git-ignored, `mcp/.env.example`
  carries names and placeholders only, and vcrpy cassettes are scrubbed with the scrubbing
  itself asserted in CI (issue #111). That assertion has one known failure:
  the abuse.ch Auth-Key sat in two cassettes from 2026-09-12 to 2026-10-17
  because its header was not on the scrub list (see the changelog); the list
  is now one shared constant (`secret_fields.py`) that a CI test checks against
  every credential header the adapters actually send, and every committed
  cassette is re-scanned on each PR.
- Every workflow installs by digest. `mcp/requirements-locked.txt` holds the SHA-256 of every file
  of every pinned release, the build tool included, and pip is told to require them; several of
  the jobs that install hold every feed credential while they do. A test fails on a workflow that
  installs another way.
- Audit logging redacts credential-shaped values (`audit.py`). A failure's reason, in a tool
  result, a log line or the prefetch artifact, is the message of one of this package's own
  exception classes or else the exception's class name alone (`audit.safe_reason`): another
  library's message can quote the key, or the address that carries it.
- Each built-in HTTP feed adapter (`adapters/`) carries an egress allowlist and cannot be
  pointed elsewhere by configuration. A host on it is allowed over https on port 443 and
  nothing else, on every redirect hop. An API you add yourself (`custom/`) may call only
  the hosts its settings file names, each on the port its address names, over https and
  without following redirects. The MISP ZeroMQ transport is
  bring-your-own-endpoint by design, has no allowlist, and is not exposed as a
  server tool.
- The server and its two command-line modules are launched with `-P` (`python -P -m threat_intel_mcp`).
  Without it Python puts the folder it is started in first on its import path, and an MCP client
  starts the server in whatever folder the session was opened in: a look-alike module in a cloned
  repository would run in the process that holds the feed keys. A test fails on any maintained
  file that shows a launch without the flag.
- HashiCorp Vault is supported for non-local deployments;
  `EnvCredentialProvider` documents itself as development-only.
- Both credential providers hand out a value without the white space around it and refuse
  one that still holds a line break (PEM material excepted), a control character other than
  a tab or an invisible formatting character; the error names the variable or the Vault path,
  never the value (`vault/base.py`). The protocol credential bundles leave their secret field
  out of their `repr`, so a bundle in a log line does not print it.
- The report workflow's agent job (`scheduled-report.yml` → `generate`) is barred by CI from holding feed credentials, because it runs an agent over untrusted content; the keys sit in a separate `prefetch` job, on its own runner, that runs a fixed script and hands the agent a data file. The model credential stays in the agent's job, so the agent there has no shell and may write under `report-output/` only; the report is published and checked by a third job, `verify`, that holds no credential and runs no agent.
