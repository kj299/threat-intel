# Contributing

Thank you for your interest in contributing to the Cyber Threat Intelligence Skill.

---

## How to Contribute

### Reporting Issues

- Check [existing issues](https://github.com/kj299/threat-intel/issues) first
- Include: what you tried, what you expected, what happened
- Mention which AI assistant you used (Claude, Copilot, ChatGPT, etc.)

### Suggesting Improvements

- Open an issue describing the improvement
- Include example inputs/outputs if applicable
- Note which persona(s) it affects

### Submitting Changes

1. Fork the repository
2. Create a branch (`git checkout -b feature/your-change`)
3. Make your changes
4. **Validate locally** (see [Testing Your Changes Locally](#testing-your-changes-locally) below)
5. Commit with a clear message (see [Commit Message Examples](#commit-message-examples) below)
6. Push and open a Pull Request

### Branch Naming

**One short-lived branch per change**, named for what it does: `feat/`, `fix/`,
`docs/`, `chore/`. GitHub deletes it when the PR merges: "Automatically delete head branches" is
on (confirmed through the public API on 2026-11-21; issue #164). It only acts
on merges, so a branch whose PR you close unmerged is yours to delete
(`git push origin --delete <branch>`). Before the setting existed, 81 dead
branches had accumulated.

This is worth stating because the repository did the opposite for its first
~25 PRs, shipping everything from one long-lived branch. Squash-merge rewrites
history, so every new cycle needed `git checkout -B <branch> origin/main`
followed by `git push --force-with-lease` — routinely overriding a safety
mechanism, which trains exactly the wrong reflex. One mistaken "yes, those
commits really are merged" loses work. A branch per change removes the force
push entirely rather than making it safer (issue #87).

The branch name should still describe its contents at merge time. If it no
longer does, the change grew beyond its branch and probably wants splitting.

### Testing Your Changes Locally

> A GitHub Actions workflow ([`validate`](.github/workflows/validate.yml)) runs the same JSON/YAML/schema-conformance checks on every PR. Catching errors locally is faster, but the server check is the source of truth.

Before submitting a PR, validate your changes. Run the existing CI skill checks
locally with `mcp/.venv/bin/python scripts/validate.py`; this uses the workflow
commands and environment directly, preserves failures, and does not reinstall
dependencies. Run the server suite separately from `mcp/`.

**If you edited YAML:**
```bash
python -c "import yaml; yaml.safe_load(open('skills/cyber-threat-intel/spec.yaml', encoding='utf-8'))"
# No output = success. If error appears, fix it before committing.
```

**If you edited JSON:**
```bash
python -m json.tool skills/cyber-threat-intel/schemas/output.schema.json > /dev/null
python -m json.tool skills/cyber-threat-intel/examples/outputs.json > /dev/null
# If no error output appears, JSON is valid.
```

**If you edited markdown files:**
```bash
# Check for broken links (case-sensitive)
grep -r "\[.*\](.*\.md)" *.md skills/ | grep -i CONTRIBUTING
grep -r "\[.*\](.*\.md)" *.md skills/ | grep -i CHANGELOG
# Both should return lowercase filenames: contributing.md, changelog.md
```

A document that shows how to start the server, the renderer or the custom-feed command shows the launch with `-P` and `-E` (`python -P -E -m threat_intel_mcp`). `mcp/tests/test_entrypoint.py` fails on any maintained file that shows one without both: without `-P` Python puts the folder it is started in first on its import path, and `-E` ignores a `PYTHONPATH` that would put it back.

**If you edited `SKILL.md`:**
- Frontmatter must remain valid YAML between `---` fences with `name: cyber-threat-intel` and a `description` ≤1024 chars
- Body should stay under 500 lines (offload detail to `references/`); CI enforces both
- Every Markdown link (e.g. `[label](relative/path)`) should resolve to a file under `skills/cyber-threat-intel/`

**After editing the prompt or skill file:**
- Read through the full file to ensure changes are reflected consistently
- If you add a source, verify it's tagged `[MUST]` or `[SHOULD]` identically in all three mirrored files CI compares line for line: `skills/cyber-threat-intel/references/source-matrix.md`, `skills/cyber-threat-intel/references/original-prompt.md` and `standalone/cyber-threat-intel-prompt.md`; also add any `[MUST]` source to the condensed list in `standalone/cyber-threat-intel-skill.md`, which promises the same `[MUST]` set and is not CI-compared
- If you modify source coverage rules (R1-R6), update all references in `SKILL.md`, `references/`, `original-prompt.md`, `spec.yaml`, and both `standalone/` distributions

**If you added a file, a skill or an MCP server, or changed the server's launch line:**
`scripts/check_agent_startup.py` refuses anything that `scripts/agent-startup-allow.json` does not list, so change the allow file in the same pull request, where a reviewer sees it. What may stand in each folder is under `folders`; some folders take every file of one kind (`docs/*.md`, `mcp/tests/test_*.py`), and a file there needs no line of its own. Run `python -I scripts/check_agent_startup.py` to see what is missing.

**If you are adding a check to CI, or changing `scheduled-report.yml`'s jobs:**
Write the check as a script under `scripts/` with tests under `mcp/tests/`, and start it from `validate.yml` in one line; `mcp/tests/test_agent_isolation.py` fails on a `run:` block over 120 lines and on any mention of the secrets context or a credential's name in that workflow. The branch rule on `main` requires one check, the first job of `validate.yml` ("JSON, YAML, and schema conformance"); the rule does not name the MCP test legs, so by it a pull request can merge with them red (read from the rule on 2027-01-01, not tried). Tests that must gate a merge therefore need a step in that job as well, as `test_agent_isolation.py`, `test_report_workflow.py` and `test_agent_tools.py` have, and the first of them fails if the job gains an `if:`, a `needs:` or a `continue-on-error:`, or the workflow's triggers change. The two checks that keep feed credentials out of the report agent's job are `scripts/check_agent_isolation.py`; run `python scripts/check_agent_isolation.py` after changing which job reads which secret. On 2027-01-01 GitHub held the `validate` run of a pull request until someone with write access approved it, after one of those checks had been rewritten inside the workflow file; a pull request that changes a workflow file may be held the same way, and only a maintainer can release it.

**If you changed `mcp/constraints-dev.txt`:**
Run `python mcp/scripts/lock_requirements.py` (standard library; it asks PyPI for the digests) and commit `mcp/requirements-locked.txt` with it. Every workflow installs from the locked file by digest, and `mcp/tests/test_locked_requirements.py` fails when the two files disagree. Read the diff first: a digest that changes for a version that did not is a replaced file.

**If you bumped the version:**
The version string lives in six places. CI fails if they disagree. Bump all six together (source of truth: `skills/cyber-threat-intel/spec.yaml` -> `skill.version`):

1. `skills/cyber-threat-intel/spec.yaml` -> `skill.version`
2. `skills/cyber-threat-intel/schemas/output.schema.json` -> `version`
3. `changelog.md` -> add a new `## [X.Y.Z] - YYYY-MM-DD` section above existing entries
4. `skills/cyber-threat-intel/examples/outputs.json` -> every example's `metadata.skill_version`
5. `.claude-plugin/plugin.json` -> `version`
6. `docs/index.md` -> the `**Version:**` stamp

Also update by hand: the `# Version:` comment on line 3 of `spec.yaml`, which nothing checks, and a new `metadata.version_history` entry, which a test asks for.

**If you added or changed a workflow:**
Tests hold every workflow file to four rules. Each job has `timeout-minutes`. No `run:` script holds a `${{ ... }}` expression: the runner pastes it in before bash reads the line, so whatever it holds is shell. A value goes in through `env:`, and a dispatch input is checked before use. An alarm issue is found by a label and the workflow's own account, never by its title, which anyone can type. And the only installs are the two commands at the head of `mcp/requirements-locked.txt`. See `mcp/tests/test_report_workflow.py` and `mcp/tests/test_locked_requirements.py`.


**If you added or removed a persona:**
The set of personas in `skills/cyber-threat-intel/spec.yaml` (`persona_profiles` keys) must match exactly the set of `persona` values across `skills/cyber-threat-intel/examples/outputs.json` examples -- one example per persona, no missing, no extras. CI fails on drift. Also update the `**Personas:**` line in `docs/index.md` (CI-pinned to `spec.yaml`), the `persona` enum in `output.schema.json`, and `skills/cyber-threat-intel/references/personas.md`.

**If you changed `output.schema.json`:**
CI also runs negative fixtures from `tests/invalid/` to prove the schema still rejects malformed input (missing required fields, bad enums, R2 placeholder source values like `"unknown"` / `"general knowledge"` / `"n/a"`, malformed `date-time`, bad `coverage_badge`, type/value mismatches, malformed hashes). Layout: `tests/invalid/<def_name>/<case>.json`, where `<def_name>` matches a key in `output.schema.json` `definitions/` (or `skill_output_metadata` for the metadata block). When loosening a constraint, also remove or update the corresponding fixture; when tightening one, add a fixture for the new rejection.

**If you added a new IOC value:**
Hashes (`MD5`, `SHA1`, `SHA256`, `SHA512`) are length-pinned hex -- placeholders like `"a1b2c3d4...[truncated]"` will fail validation. Use a full-length illustrative value (e.g. 64 hex chars for SHA256). For network IOCs, defanged forms (`update-service[.]cloud`, `185[.]220[.]101[.]50`) and `xxx`-redacted IPs are accepted; pure type/value mismatches (e.g. `IPv4` carrying `"example.com"`, `Domain` carrying `"12345"`) are rejected. URL pattern enforcement is out of scope -- defanged URL forms vary too much to encode reliably.

**If you added, removed, or renamed a source tier:**
Four files describe the nine-tier source matrix and CI requires they stay in sync:
1. `skills/cyber-threat-intel/references/original-prompt.md` -- one `### Tier N: <name>` heading per tier (canonical for tier-name parity check)
2. `skills/cyber-threat-intel/references/source-matrix.md` -- mirrored source list with `## Tier N: <name>` headings
3. `skills/cyber-threat-intel/spec.yaml` -- `source_coverage_protocol.tier_minimums` keys (`tier_<N>_<name>`, e.g. `tier_1_vulnerability_dbs`) and `source_tiers` keys (`tier_<N>`, each with a `name:`)
4. `skills/cyber-threat-intel/schemas/output.schema.json` -- the `coverage_ledger.items.properties.tier` `minimum`/`maximum` range

Two more places are pinned by other CI checks: `standalone/cyber-threat-intel-prompt.md` must carry the same tier headings and entries (source-list parity), and the tier table in `docs/index.md` must have one row per tier.


CI fails if the set of tier numbers disagrees across these sources, or if a prompt heading and the corresponding `source_tiers.<name>` share no significant word. The name-overlap check is intentionally lenient (token intersection, not string equality) so different abbreviations of the same domain across files are fine.

**If you edited an example's `coverage_ledger` or coverage metadata:**
CI cross-checks each example with coverage data. If any of `coverage_ledger`, `metadata.sources_referenced`, or `metadata.coverage_badge` is present, all three must be, and the following must hold:
- `sources_referenced` equals the sum of `len(entry.consulted)` across the ledger
- `coverage_badge` matches the badge derived from that total against `skills/cyber-threat-intel/spec.yaml` (`must_minimum_total` for FULL, half of it for PARTIAL/MINIMAL)
- Each ledger entry's `required_min` matches the YAML `tier_minimums` value for that tier (with `best-effort`/`best_effort` treated as equivalent)
- For numeric `required_min`, `met` equals `len(consulted) >= required_min`
- Every numeric tier defined in YAML appears in the ledger

### Commit Message Examples

**Bad commit messages:**
```
update
fix stuff
changes
```

**Good commit messages:**
```
feat: add Tor Project to Tier 3 search engines

Adds Tor Project directory as SHOULD-source for anonymous infrastructure reconnaissance.
Aligns with existing coverage tier requirements and improves search engine diversity.

feat: add KQL detection rule for Cobalt Strike beacon patterns

Adds new detection rule for identifying Cobalt Strike beacon C2 communication.
Includes behavioral IOC for beacon metadata structure.
Applies to enterprise_soc and red_team personas.

fix: correct NIST CSF mapping for incident response section

Updates compliance mapping reference from ID.RA-01 to RS.MA-02 per NIST CSF 2.0 specification.

docs: clarify source coverage protocol in README

Expands explanation of the R1-R6 source-coverage guidance with examples.
Adds note about preferred (MUST) vs optional (SHOULD) source priorities.
```

Format: `<type>: <description>` where type is one of:
- `feat` — new feature, source, or persona
- `fix` — bug fix or correction
- `docs` — documentation improvements
- `refactor` — code structure improvement (rarely needed)
- `chore` — maintenance task

### What Makes a Good Contribution

**Accepted:**
- Adding new intelligence sources (with verification they exist — see the **Source Governance** rules at the top of [`skills/cyber-threat-intel/references/source-matrix.md`](skills/cyber-threat-intel/references/source-matrix.md): inclusion bar, excluded origins, and the mirrored-file discipline)
- Improving persona definitions or output templates
- New detection rule formats or examples
- Documentation corrections and clarity improvements
- Typo fixes
- Expanding compliance framework mappings
- Translations or localization efforts
- New `threat-intel-mcp` feed adapters (verified against the vendor's own API docs/SDK — see the adapter guide and **error taxonomy** in [`mcp/README.md`](mcp/README.md) and `mcp/src/threat_intel_mcp/adapters/base.py`)

**Not Accepted:**
- Changes that weaken the no-fabrication rule (R3) or the honest-reporting framing of the Source Coverage Protocol (R1-R6) — e.g. re-introducing "pad the coverage to hit the number" behavior
- Unsourced IOCs, CVEs, or threat actor attributions presented as confirmed
- Modifications to the source coverage targets without clear justification
- Re-introducing output engineered to flow straight into a downstream tool's execution path (the consuming tool owns input validation/sanitization)
- Removal of established personas or breaking changes to the output schema
- Active exploit code or other content that violates security guidelines (see Security section)

### What We Welcome

- New or updated intelligence source references
- Improved extraction templates and output structures
- New persona profiles or persona refinements
- Better detection rule templates
- Documentation improvements
- Translations

---

## Style Guidelines

### YAML
- 2-space indentation
- `lowercase_snake_case` for keys
- Quote strings containing special characters

### Markdown
- Clear, concise language
- Tables for comparisons
- Code blocks for technical content

### Commit Messages
```
<type>: <description>

Types: feat, fix, docs, refactor, chore
```

---

## Security

**Found a vulnerability? Do not open a public issue.** Use GitHub's
[private vulnerability reporting](https://github.com/kj299/threat-intel/security/advisories/new);
scope, expectations and what this project already does are in
[SECURITY.md](SECURITY.md).

GitHub **secret scanning and push protection** are the backstop here, enabled
by the maintainer on 2026-11-21 (issue #164; their status is visible only to
admins, so it could not be checked independently). The `secret-scan` workflow
(gitleaks) runs on every PR as well. They are a
backstop, not the control: credentials belong in `.env`
(git-ignored) or Vault, never in a commit. If push protection ever blocks a
push of yours, treat it as correct until proven otherwise — rotate the
credential first, argue with the scanner second.

Do not include in contributions:
- API keys, tokens, or credentials
- Internal URLs or PII
- Active exploit code without clear educational context

For security vulnerabilities, use GitHub's private vulnerability reporting — see [SECURITY.md](SECURITY.md).

---

## License

By contributing, you agree that your contributions will be licensed under the MIT License.
