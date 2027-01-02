# Cyber Threat Intelligence Skill

> Integrations are retained when access, credentials, or subscriptions are missing.
> Credential presence does not establish upstream health. ThreatFox now uses the
> authenticated JSON API after the legacy CSV endpoint’s documented HTTP 410.
> Authenticated collection and sanitized JSON cassette playback passed on 2026-11-16 ([run](https://github.com/kj299/threat-intel/actions/runs/43839100355)); historical keyless counts do not apply.
> See [feed operations](docs/feed-operations.md).


An [Anthropic Agent Skill](https://code.claude.com/docs/en/skills) that guides Claude Code (and other Skill-aware AI assistants) to produce professional-grade cyber threat intelligence reports with strong source-coverage guidance, per-IOC source citations, and a strict no-fabrication rule. Source-coverage targets are recommendations, not quotas: when little is retrievable for the requested scope and time range, the report says so plainly rather than padding or inventing data.

The "paste this prompt into another LLM" workflow is also supported -- use the self-contained [standalone/cyber-threat-intel-prompt.md](standalone/cyber-threat-intel-prompt.md) (the long-form canonical prompt also lives at [skills/cyber-threat-intel/references/original-prompt.md](skills/cyber-threat-intel/references/original-prompt.md)).

---

## Install

### Personal install (available across all projects)

**macOS / Linux:**
```bash
mkdir -p ~/.claude/skills
cp -R skills/cyber-threat-intel ~/.claude/skills/
```

**Windows (PowerShell):**
```powershell
New-Item -ItemType Directory -Force -Path "$env:USERPROFILE\.claude\skills" | Out-Null
Copy-Item -Recurse -Force skills\cyber-threat-intel "$env:USERPROFILE\.claude\skills\"
```

Claude Code picks up the skill on next session start (or immediately, if the `~/.claude/skills` directory already existed). Invoke as:

```
/cyber-threat-intel
```

Or just ask Claude something like "What ransomware groups are active right now?" and it will load the skill automatically (description-based discovery).

### Project install

If you want the skill scoped to a single project, copy it under that project's `.claude/skills/`:

**macOS / Linux:**
```bash
mkdir -p .claude/skills
cp -R skills/cyber-threat-intel .claude/skills/
```

**Windows (PowerShell):**
```powershell
New-Item -ItemType Directory -Force -Path .claude\skills | Out-Null
Copy-Item -Recurse -Force skills\cyber-threat-intel .claude\skills\
```

### Updating a copy you installed

A plugin is updated by the plugin manager. A copied or uploaded skill stays as it was on the day you copied it, and nothing tells you when it falls behind: copy or upload it again. Its age is the `version:` line near the top of its `spec.yaml`, to compare with [the one here](skills/cyber-threat-intel/spec.yaml). If a copy starts the renderer without the flags `-P -E`, replace it: that form can run a file from the folder you are in.

### Use as-is from this repo

If you've cloned this repo and want to invoke the skill in-place, the standard Claude Code discovery paths are `~/.claude/skills/` and `<workdir>/.claude/skills/`. A `<repo>/skills/` directory is not on the default search path, but the repo is a plugin: run `claude --plugin-dir .` at the root and invoke `/threat-intel:cyber-threat-intel`. This also starts the bundled MCP server, once its package is installed (`pip install -e mcp -c mcp/constraints-dev.txt`); without it the skill still works, on training data alone. Otherwise, copy the skill into one of the standard locations as shown above.

---

## What the Skill Does

When invoked it produces a structured report with:

- A **Coverage badge** (`FULL` / `PARTIAL` / `MINIMAL`) in the header — an honest self-report of how many preferred sources were actually consulted. `MINIMAL` on a genuinely sparse scope/time range is the correct outcome, not a failure.
- A **Source Coverage Ledger** in Appendix A listing which sources were queried per tier, which were skipped, and why.
- A prioritized threat list with MITRE ATT&CK mappings -- every item carries a `source` field (no unsourced claims).
- (Optional, default on) IOCs (IPs, domains, hashes, behavioral indicators) formatted for SIEM/EDR import, toggled by the `build_iocs_and_queries` input.
- Detection rules in YARA, Sigma, KQL, SPL, and Snort/Suricata formats.
- **SPL/KQL hunting & detection starters** built on normalized schema (Splunk CIM, Sentinel ASIM, Defender XDR) — concrete, runnable queries with placeholders only on environment-specific bits, each paired with a discovery query to confirm datasets and adapt.
- **CWE-chain analysis** for AI-assisted attacks — models weakness-class chains (primary → resultant) with a mandatory defensive break-point per chain, plus an AI-assist factor and time-to-exploit velocity.
- CSV, STIX 2.1, and JSON exports. For any delimited/batch export, the skill emits clean structured rows and leaves input validation/sanitization to the consuming tool.
- Recommended actions matrix with owners, timelines, and success metrics.

Items that cannot be verified are marked `unverified (source inaccessible)` rather than fabricated.

---

## Repository Layout

```
threat-intel/
+-- README.md                                         # this file
+-- LICENSE
+-- CLAUDE.md                                         # AI-assistant project context
+-- .claude-plugin/plugin.json                        # plugin manifest (exposes the skill, bundles the MCP server)
+-- .gitleaks.toml                                    # gitleaks rules used by secret-scan.yml
+-- docs/                                             # ALL prose documentation
|   +-- index.md                                      # the deep reference (protocol, personas, scoring, validation)
|   +-- architecture.md                               # Mermaid data-flow diagram
|   +-- report-runbook.md                             # generating reports; the staleness alarm
|   +-- report-runbook-windows.md                     # the same walkthrough for Windows PowerShell 5.1
|   +-- add-your-own-api.md                           # connect your own paid API with a settings file, no code
|   +-- protocol-adapters.md                          # bring-your-own-endpoint transports (gRPC/MQTT/WS/GraphQL/ZMQ)
|   +-- feed-operations.md                            # per-feed access states, evidence and what still needs verifying
|   +-- daily-briefing-manifest.md                    # the manual all-feed daily handoff: contract, limits, gaps
|   +-- private-feed-handoff.md                       # review draft: private companion-repository handoff for daily feeds
|   +-- examples/private-daily-feeds-prefetch.yml     # inert workflow template for that companion (not an active workflow)
|   +-- releases/                                     # historical release notes (never edited to match today)
+-- changelog.md
+-- contributing.md
+-- SECURITY.md                                       # how to report a vulnerability; what is already asserted in CI
+-- reports/                                          # frozen eval corpus of 11 reports the honesty evals walk; never grows
+-- .github/workflows/validate.yml                    # CI: layout + schema + parity checks
+-- .github/workflows/scheduled-report.yml            # weekly report: prefetch (credentials) -> generate (agent, no shell) -> verify (publishes, checks)
+-- .github/workflows/live-feed-check.yml             # weekly pytest -m live against the real feed endpoints
+-- .github/workflows/report-staleness.yml            # manual-only staleness alarm (see docs/report-runbook.md)
+-- .github/workflows/record-cassettes.yml            # records real feed responses into mcp/tests/cassettes/
+-- .github/workflows/secret-scan.yml                 # gitleaks over each PR's commits and each push to main (.gitleaks.toml rules)
+-- .github/workflows/threatfox-prefetch.yml          # daily 06:40 ET: one bounded ThreatFox collection -> scanned data artifact (no agent)
+-- .github/workflows/daily-feeds-prefetch.yml        # manual-only: all feeds, 24h -> scanned data artifact (no agent)
+-- .github/workflows/report-delivery.yml             # daily: fails unless a recent scheduled-report run left a report artifact
+-- .github/dependabot.yml                            # weekly pip + github-actions updates, 7-day cooldown
+-- .github/CODEOWNERS                                # review routing
+-- scripts/                                          # credential-free repo-level helpers
|   +-- validate.py                                   # runs validate.yml's checks locally
|   +-- check_delivery.py                             # report-delivery.yml's artifact decision
|   +-- consume_threatfox.py                          # validates a ThreatFox data artifact for a daily report
|   +-- refresh_threatfox.py                          # maintainer-side: one dispatch of threatfox-prefetch, returns a pointer
|   +-- consume_daily_feeds.py                        # validates the all-feed daily-feed-data artifact
|   +-- consume_private_daily_feeds.py                # validates a private companion's artifact against independent GitHub metadata
|   +-- daily_source_roster.py                        # emits every matrix source as an unattempted receipt
|   +-- government_coverage.py                        # government-advisory plan + receipt validator
|   +-- agent_tools.py                                # fetches the two programs the report agent runs on, held to their digests
|   +-- agent-tools.json                              # those programs: version, address and SHA-256
|   +-- check_agent_isolation.py                      # the two checks that keep feed credentials out of the report agent's job
|   +-- check_agent_startup.py                        # guard: fails on files that make an agent or editor run something unasked
|   +-- agent-startup-allow.json                      # what that guard lets through: every folder's files, the skill and the MCP server
|   +-- tests/test_check_agent_startup.py             # the guard's own tests
|   +-- tests/test_imports.py                         # fails on a third-party import that is not one of the listed packages
+-- tests/invalid/                                    # negative fixtures (must be rejected)
+-- skills/
    +-- cyber-threat-intel/
        +-- SKILL.md                                  # Agent Skill entrypoint
        +-- spec.yaml                                 # structured spec (personas, scoring, tiers)
        +-- references/
        |   +-- source-matrix.md                      # 150+ named sources across 9 tiers
        |   +-- extraction-framework.md               # IOC/TTP/actor field schemas
        |   +-- cwe-chaining.md                       # CWE-chain analysis (AI-assisted) + break-points
        |   +-- scoring.md                            # scoring formula + priority mapping
        |   +-- personas.md                           # 6 supported personas
        |   +-- output-templates.md                   # per-persona report sections
        |   +-- siem-queries.md                       # SPL/KQL authoring: starter-first, normalized CIM/ASIM (no invented datasets)
        |   +-- compliance-frameworks.md              # NIST/ISO/PCI/DORA/NYDFS/SOX/GDPR
        |   +-- government-advisories.md              # government-advisory discovery receipt (CISA Advisories, CERT-EU)
        |   +-- portable-behaviors.md                 # the sibling repos' portable behavior list: when to point to it, never a source
        |   +-- original-prompt.md                    # long-form prompt for non-Claude assistants
        +-- schemas/
        |   +-- output.schema.json                    # JSON Schema for output validation
        +-- examples/
            +-- outputs.json                          # one example per persona
+-- evals/                                           # skill-output honesty evals (invariants + scenarios)
+-- standalone/                                      # flattened single-file distributions (hand-maintained mirrors)
|   +-- README.md                                   # what the two files are and how to install them
|   +-- cyber-threat-intel-prompt.md                # self-contained prompt (any LLM)
|   +-- cyber-threat-intel-skill.md                 # self-contained Agent Skill
+-- mcp/                                             # threat-intel-mcp server (v0.15.0)
    +-- pyproject.toml                               # package definition (threat-intel-mcp)
    +-- README.md                                    # server setup, adapters, credentials, tests
    +-- constraints-dev.txt                          # pinned dev dependency set (versions)
    +-- requirements-locked.txt                      # the same set with the digest of every file; what CI installs
    +-- .env.example                                 # every credential env var, with placeholders only
    +-- src/threat_intel_mcp/
    |   +-- server.py                                # MCPServer entry point (24 tools)
    |   +-- __main__.py                              # python -P -E -m threat_intel_mcp entry point
    |   +-- audit.py                                 # structured audit logging + secret redaction
    |   +-- fanout.py                                # fetch_all_iocs: concurrent multi-source IOC merge
    |   +-- vulns.py                                 # fetch_all_cves: CVE-keyed vuln validate/dedup/fan-out
    |   +-- resilience.py                            # circuit breaker + backoff retry (guarded_fetch)
    |   +-- netpolicy.py                             # per-adapter egress allowlist (httpx hook)
    |   +-- sanitize.py                              # feed free-text sanitization (R6 runtime defense)
    |   +-- indicator_values.py                      # semantic validation of indicator values
    |   +-- provenance.py                            # per-source evidence + most-restrictive TLP on merge
    |   +-- secret_fields.py  # Shared credential header inventory
    |   +-- feed_status.py                           # integration_status for list_available_feeds (no upstream probe)
    |   +-- feed_status.json                         # the per-feed status registry it reads
    |   +-- normalize.py                             # finalize_iocs: sanitize -> validate -> dedup
    |   +-- ioc_network.schema.json                  # packaged ioc_network schema the IOC pipeline validates against
    |   +-- stix_patterns.py                         # STIX pattern parsing (ANY.RUN TAXII)
    |   +-- adapters/
    |   |   +-- base.py                              # FetchResult, SourceAdapter protocol, error taxonomy
    |   |   +-- qfeeds.py                            # Q-Feeds HTTP adapter (paginated, 20-min cache)
    |   |   +-- abuseipdb.py                         # AbuseIPDB blacklist adapter (60-min cache)
    |   |   +-- otx.py                               # AlienVault OTX pulses adapter (60-min cache)
    |   |   +-- shodan.py                            # Shodan Malware Hunter adapter (60-min cache)
    |   |   +-- greynoise.py                         # GreyNoise GNQL malicious-scanner adapter (60-min cache)
    |   |   +-- anyrun.py                            # ANY.RUN TAXII 2.1 STIX feed adapter
    |   |   +-- intel471.py                          # Intel 471 Titan indicators-stream adapter
    |   |   +-- censys.py                            # Censys Search v2 hosts adapter
    |   |   +-- urlhaus.py                           # URLhaus malware-URL feed (abuse.ch; Auth-Key required)
    |   |   +-- feodo.py                             # Feodo Tracker botnet C2 IPs (abuse.ch; key optional)
    |   |   +-- pulsedive.py                         # Pulsedive Explore (one request/fetch; 50/day free tier)
    |   |   +-- threatfox.py                         # ThreatFox JSON IOC API (abuse.ch; key required)
    |   |   +-- openphish.py                         # OpenPhish Community phishing URLs (no key)
    |   |   +-- virustotal.py                        # VirusTotal per-indicator ENRICHMENT (not a feed, #203)
    |   |   +-- epss.py                              # EPSS per-CVE exploitation probability (no key)
    |   |   +-- osv.py                               # OSV.dev per-CVE affected packages / fixes (no key)
    |   |   +-- cisa_kev.py                          # CISA KEV catalog adapter (public JSON, no key)
    |   |   +-- nvd.py                               # NIST NVD 2.0 CVE adapter (key optional)
    |   |   +-- vulncheck.py                         # VulnCheck KEV CVE adapter (key required)
    |   +-- custom/                                  # the operator's own APIs, from a settings file (docs/add-your-own-api.md)
    |   |   +-- config.py                            # reads and checks the file; what a file can and cannot do
    |   |   +-- adapter.py                           # calls the API: sign-in, paging, field mapping, lookups
    |   |   +-- __main__.py                          # python -P -E -m threat_intel_mcp.custom example | check | try
    |   |   +-- custom_feeds.schema.json             # the settings file's schema
    |   |   +-- custom_feeds.example.json            # one feed of each kind to start from
    |   +-- transports/
    |   |   +-- base.py                              # ProtocolAdapter: bring-your-own-endpoint base
    |   |   +-- misp_zmq.py                          # MISP ZeroMQ subscriber (first concrete subclass)
    |   +-- render/
    |   |   +-- executive.py                         # enterprise_executive -> self-contained HTML
    |   |   +-- report.py                            # markdown threat-intel report -> self-contained HTML (untrusted input)
    |   |   +-- __main__.py                          # python -P -E -m threat_intel_mcp.render
    |   +-- vault/
    |       +-- base.py                              # CredentialProvider protocol + error types
    |       +-- env.py                               # EnvCredentialProvider (env vars)
    |       +-- hashicorp.py                         # VaultCredentialProvider (AppRole + KV v2)
    |       +-- factory.py                           # credential_provider_from_env() selector
    |       +-- protocols.py                         # gRPC/MQTT/WebSocket/GraphQL credential bundles
    +-- scripts/
    |   +-- prefetch_threatfox.py                    # bounded ThreatFox-only daily data artifact
    |   +-- prefetch_feeds.py                        # the report path's fixed fetcher (holds credentials)
    |   +-- digest_feeds.py                          # counts what the feed file holds, for a report agent with no shell
    |   +-- lock_requirements.py                     # rewrites requirements-locked.txt from constraints-dev.txt (by hand)
    |   +-- prefetch_daily_feeds.py                  # manual-only all-feed 24h collector (daily-feeds-prefetch.yml)
    |   +-- record_cassettes.py                      # records real feed responses for offline replay
    +-- tests/                                       # unit + httpx-mock integration tests (no live network)
```

---

## How it behaves

Three properties are worth knowing before you run it. Each is explained in full in
**[docs/index.md](docs/index.md)** — the deep reference — rather than restated here.

- **Source Coverage Protocol (R1–R6).** Six rules applied as *strong guidance*, not a hard
  gate: per-tier source targets, a citation on every claim, and — the hard line — **no
  fabrication**. An inaccessible source is marked `unverified`, never replaced with an
  invented IP, hash or CVE, and a quiet week is reported as quiet. Every report carries an
  honest `FULL`/`PARTIAL`/`MINIMAL` badge and a per-tier ledger in Appendix A. Source
  content is treated as evidence, never as instruction (prompt-injection defence).
  → [the six rules in full](docs/index.md#source-coverage-protocol) ·
  [the source matrix](skills/cyber-threat-intel/references/source-matrix.md)

- **Six personas.** `enterprise_soc`, `enterprise_executive`, `smb_security`,
  `individual_researcher`, `individual_privacy`, `red_team` — the persona drives section
  list, tone and depth. A single run can also emit an executive overview alongside the
  technical report via the `executive_overview` input.
  → [what each persona gets](docs/index.md#personas) ·
  [personas.md](skills/cyber-threat-intel/references/personas.md) ·
  [`spec.yaml`](skills/cyber-threat-intel/spec.yaml) under `persona_profiles`

- **Threat scoring.** A weighted score over exploitability, impact, relevance and urgency,
  mapped to P1–P5 with response times.
  → [formula and priority bands](docs/index.md#threat-scoring) ·
  [scoring.md](skills/cyber-threat-intel/references/scoring.md)

---

## MCP Server (`mcp/`)

The `mcp/` directory contains `threat-intel-mcp`, an [MCP](https://modelcontextprotocol.io/) server that gives Claude Code live access to threat intelligence feeds. It is the runtime counterpart to the prompt skill — the skill structures the analysis; the MCP server fetches real indicators.

**Current (v0.15.0):** 13 IOC feed adapters — Q-Feeds, AbuseIPDB, AlienVault OTX, Shodan, GreyNoise, ANY.RUN, Intel 471, Censys, URLhaus, Pulsedive, ThreatFox, and two that need **no key**: Feodo Tracker (which uses the abuse.ch key when it is set) and the OpenPhish Community phishing feed. The three abuse.ch adapters — ThreatFox, URLhaus and Feodo Tracker — share **one `ABUSECH_AUTH_KEY`** (required for ThreatFox and URLhaus; provider subscription/usage terms apply); 3 Tier 1 CVE feeds — CISA KEV, NVD and VulnCheck KEV — via a CVE-keyed vulnerability-output path; and 3 **enrichment** sources, which score things you already hold rather than discovering any (so none is part of `fetch_all_iocs`/`fetch_all_cves`): VirusTotal for indicators, plus the keyless EPSS (exploitation probability per CVE) and OSV.dev (which open-source packages a CVE affects, and what fixes it). 24 MCP tools: `fetch_all_iocs` / `fetch_all_cves` concurrent fan-out with per-source circuit breakers, 16 single-feed tools, 3 enrichment tools, two for APIs you add yourself, and `list_available_feeds`.

**Have a paid API of your own?** Connect it with a settings file and no code: see [Add your own API](docs/add-your-own-api.md).

Also: feed-data sanitization and per-adapter egress allowlists; env-var or HashiCorp Vault credentials; protocol credential bundles and a bring-your-own-endpoint adapter base for gRPC/MQTT/WebSocket/GraphQL, whose first concrete subclass is the MISP ZeroMQ subscriber; recorded feed cassettes replayed offline so parsing is tested against bytes the services actually sent; and `python -P -E -m threat_intel_mcp.render`, which turns a report (markdown) or an executive overview (JSON) into one [self-contained HTML page](mcp/README.md#rendering-a-markdown-report).

```bash
cd mcp
pip install -e . -c constraints-dev.txt   # the versions the tests ran on; by digest: mcp/README.md, Quick start
# Set whichever API keys you have:
export QFEEDS_API_KEY=...
export ABUSEIPDB_API_KEY=...
export VIRUSTOTAL_API_KEY=...
export OTX_API_KEY=...
export SHODAN_API_KEY=...
export GREYNOISE_API_KEY=...
export ANYRUN_API_KEY=... INTEL471_EMAIL=... INTEL471_API_KEY=... CENSYS_API_ID=... CENSYS_API_SECRET=...
export NVD_API_KEY=...        # optional — NVD works without a key at a lower rate limit
export VULNCHECK_API_KEY=...  # required for VulnCheck KEV (free community account)
export ABUSECH_AUTH_KEY=...   # required for URLhaus and ThreatFox; optional for Feodo Tracker
export PULSEDIVE_API_KEY=...
# Your own APIs, if you added any (docs/add-your-own-api.md):
# export THREAT_INTEL_CUSTOM_FEEDS=~/threat-intel-feeds.json CUSTOM_<ID>_API_KEY=...
# Several sources need no key at all — see "Nothing here needs a key to start" below
python -P -E -m threat_intel_mcp   # stdio transport; -P and -E keep the folder you are in off the import path
```

Register it with Claude Code (the plugin manifest registers the same server automatically):

```bash
claude mcp add threat-intel -- python -P -E -m threat_intel_mcp
```

This writes the entry below to your own configuration, `~/.claude.json`. It holds no key: the server reads the environment of the `claude` process that starts it, so export your keys in that shell first ([local key setup](mcp/README.md#2-set-your-api-keys)).

```json
{
  "mcpServers": {
    "threat-intel": {
      "command": "python",
      "args": ["-P", "-E", "-m", "threat_intel_mcp"]
    }
  }
}
```

`--scope project` writes the same entry to the project's `.mcp.json`, the file Claude Code means a team to commit. **Never put a key in that file**, by hand or with `-e NAME=value`: both end up in it as plain text.

Tools exposed — IOC feeds: `fetch_all_iocs` (all IOC feeds concurrently, merged + deduplicated), `qfeeds_fetch_iocs`, `abuseipdb_fetch_blocklist`, `otx_fetch_iocs`, `shodan_fetch_iocs`, `greynoise_fetch_iocs`, `anyrun_fetch_iocs`, `intel471_fetch_iocs`, `censys_fetch_iocs`, `threatfox_fetch_iocs`, `openphish_fetch_iocs`, `urlhaus_fetch_iocs`, `feodo_fetch_iocs`, `pulsedive_fetch_iocs`; CVE feeds: `fetch_all_cves` (CISA KEV + NVD + VulnCheck KEV, merged + deduplicated by CVE ID), `cisa_kev_fetch_cves`, `nvd_fetch_cves`, `vulncheck_fetch_cves`; enrichment — these take what you already hold and score it, so none of them discovers anything or joins a fan-out: `virustotal_enrich_iocs` (indicators → verdicts), `epss_enrich_cves` (CVEs → exploitation probability), `osv_enrich_cves` (CVEs → affected packages and fixed versions); [your own APIs](docs/add-your-own-api.md): `custom_fetch_feed` (one of your feeds; the fetch-all tools include them) and `custom_enrich_indicators` (your own lookups); plus `list_available_feeds`.

See [`mcp/README.md`](mcp/README.md) for full setup, Vault credentials, and feed-specific details — including a step-by-step [worked example of implementing a paid-subscription feed adapter](mcp/README.md#implementing-a-paid-subscription-feed-adapter), with a table of subscription sources and their official API-documentation portals.

---

## Setting up credentials

**Nothing here needs a key to start.** The skill itself takes none, and six sources support unauthenticated access: Feodo Tracker and OpenPhish (IOCs), CISA KEV and NVD (CVEs), and the EPSS and OSV.dev CVE enrichments — Feodo Tracker and NVD use a key when one is set. Availability is verified per fetch, not inferred from key requirements. Keys only widen coverage — an adapter with no credential degrades to `unverified` and says so in the report's Coverage Ledger rather than failing.

There are **three kinds of credential**, and they do not go in the same place:

| | What | Where it goes |
|---|---|---|
| **Feed keys** | The 15 adapter credentials (`NVD_API_KEY`, `VULNCHECK_API_KEY`, `ABUSECH_AUTH_KEY`, `PULSEDIVE_API_KEY`, …) | Locally, your environment; in a fork, repository secrets — read by `record-cassettes`, `live-feed-check`, `scheduled-report`'s `prefetch` job, `daily-feeds-prefetch` (manual-only) and, for `ABUSECH_AUTH_KEY` alone, `threatfox-prefetch` |
| **Keys for APIs you add** | `CUSTOM_<ID>_API_KEY` and the like; `python -P -E -m threat_intel_mcp.custom check` names them ([guide](docs/add-your-own-api.md)) | Locally only: your environment or Vault. No workflow reads them |
| **Model credential** | `CLAUDE_CODE_OAUTH_TOKEN` *or* `ANTHROPIC_API_KEY` — only if you run the report workflow | Your fork's secrets for `scheduled-report` |

**Never put a feed key in the agent's job** — CI fails the PR if you do. `scheduled-report.yml` runs an agent whose job is reading untrusted feed content and whose output is published, so any credential in its environment is reachable by a prompt injection and can leave in the published report. That is why the credentials sit in a *separate `prefetch` job* which runs a fixed script and hands the agent a data file: jobs get separate runners, so the agent's machine never holds a key. Same secrets, categorically different blast radius. The model credential cannot be moved out the same way, because the agent's own process needs it: so that agent has no shell and may write under `report-output/` only, and a third job, `verify`, publishes and checks the report on a machine the agent never touched.

### Which context reads which keys

The commonest surprise: **Actions secrets only exist inside a running workflow.** Nothing bridges them into a local shell, and the job that runs the *prompt* (`scheduled-report`'s `generate`) is deliberately not given them.

| How you run it | Reads keys from | Actions secrets used? |
|---|---|---|
| Locally (`/cyber-threat-intel` from a personal or project install, `/threat-intel:cyber-threat-intel` under `claude --plugin-dir .`) | the environment of the `claude` process, inherited by the MCP server it spawns | no |
| `record-cassettes` workflow | `secrets.*`, injected as env vars | **yes** — every feed credential |
| `live-feed-check` workflow (weekly) | `secrets.*`, injected as env vars | **yes** — every feed credential; a feed with no key skips, one whose key fails is a red run (an account-side limit such as a spent quota xfails instead) |
| `scheduled-report` → `prefetch` job | `secrets.*`, injected as env vars | **yes** — every feed credential |
| `daily-feeds-prefetch` workflow (manual dispatch) | `secrets.*`, injected as env vars | **yes** — every feed credential; no agent in the job |
| `threatfox-prefetch` workflow (daily) | `secrets.ABUSECH_AUTH_KEY` | **yes** — that one key only; no agent in the job |
| `scheduled-report` → `generate` job (the agent) | a data file from `prefetch`; model credential only | no, and CI fails the PR if you add them |

**Copying `mcp/.env` is not enough — nothing loads that file for you.** Either register the keys with `claude mcp add -e KEY=...` (your own configuration, never with `--scope project`), or `set -a; . ./mcp/.env; set +a` in the shell you launch `claude` from. Full mechanics, and the `xargs` pitfall that silently truncates the ANY.RUN key: [local key setup](mcp/README.md#2-set-your-api-keys).

**Checking it worked:** read Appendix A of the report. A feed with no credential is reported `unverified` with a reason, never silently skipped.

**Locally:** [`mcp/.env.example`](mcp/.env.example) lists every key with its signup URL and is pinned to the adapter code by a CI test, so the list cannot drift.

**In a fork:** *Settings → Secrets and variables → Actions → New repository secret*. Fork secrets are not inherited from upstream — you create your own, and only the ones you want. Every workflow reads them from `main` only; to hold other branches to that too, keep them in [environments](SECURITY.md#keys-that-only-main-can-use).

Best first four, all free: **AbuseIPDB**, **AlienVault OTX**, **VulnCheck** (a second KEV catalogue, broader than CISA's), and an **NVD key** (which lifts NVD from 5 to 50 requests/30s). Gotchas worth knowing before you debug one: give each secret the env var's exact name — five once differed, and went unread for weeks — ANY.RUN's value includes its `API-Key ` prefix, Censys and Intel 471 are *two* secrets each and fail credential resolution if only half is set, and NVD's key is optional while VulnCheck's is not.

Deeper: [local setup and Vault](mcp/README.md#2-set-your-api-keys) · [why feed keys are isolated](docs/report-runbook.md#feed-credentials-do-not-go-in-this-workflow) · [the model credential](docs/report-runbook.md#how-reports-are-generated)

---

## Output Validation

```bash
pip install jsonschema rfc3339-validator -c mcp/constraints-dev.txt
python - <<'PY'
import json, jsonschema
schema = json.load(open("skills/cyber-threat-intel/schemas/output.schema.json"))
instance = json.load(open("your-output.json"))
# The root schema describes {"skill_input", "skill_output"} and requires neither, so a
# bare output object validates vacuously. Wrap it the way CI does:
if "skill_output" not in instance:
    instance = {"skill_output": instance}
jsonschema.validate(instance, schema, format_checker=jsonschema.FormatChecker())
print("valid")
PY
```

CI runs the same validation plus version, persona, user-input, tier and source-list parity checks across `spec.yaml`, the schema, the examples, the changelog and the mirrored prompt files. See [.github/workflows/validate.yml](.github/workflows/validate.yml).

For the conforming output shape and a table of common validation errors with their fixes, see [docs/index.md](docs/index.md#schema-validation).

---

## Generated Reports (`reports/`)

**A frozen corpus of 11 dated reports, kept as the honesty eval's fixtures — not a growing archive.** `evals/run.py --corpus` walks every one on each PR and checks all 8 hard invariants, which is the entire offline half of #83. CI fails if the count changes, so adding one is a decision rather than a side effect.

Each run produces a full report; it is **published to the run's summary page and job log, and uploaded as the `threat-intel-report` artifact,** instead of committed, because a run is useful while its permanent history is not. Generation runs **weekly** (Mondays 05:23 UTC — removed in #170, restored 2026-09-20 once #169's threshold was met) and can also be dispatched by hand. Each report opens with an honest **coverage badge** (`FULL`/`PARTIAL`/`MINIMAL`), a **methodology notice** stating what retrieval was actually available, and closes with **Appendix A: Source Coverage Ledger** — what was and wasn't consulted. Reports never contain fabricated indicators: a run without live feed access says so and emits no literal IOC values.

How they're generated, how to run one (including wiring the MCP server for live-data reports), and why the staleness alarm stays manual while `reports/` is frozen: see [docs/report-runbook.md](docs/report-runbook.md).

---

## Architecture

See [docs/architecture.md](docs/architecture.md) for a Mermaid flowchart showing the full data flow: User → Skill → MCP Server → CredentialProvider → Adapters (IOC feeds Q-Feeds, AbuseIPDB, AlienVault OTX, Shodan, GreyNoise, ANY.RUN, Intel 471, Censys, ThreatFox, OpenPhish, URLhaus, Feodo Tracker, Pulsedive; CVE feeds CISA KEV, NVD, VulnCheck KEV; enrichment VirusTotal, EPSS, OSV; and [APIs you add](docs/add-your-own-api.md)) → external feed APIs → normalize.py / vulns.py → FetchResult / VulnFetchResult → report output.

---

## Using this skill from an external consumer

The skill is built to be driven programmatically and to feed upstream/downstream cyber-ops
tooling such as a SIEM importer or batch-audit tool. Two things matter most:

- **Feed [`standalone/cyber-threat-intel-prompt.md`](standalone/cyber-threat-intel-prompt.md)**,
  which inlines everything the model needs. Do **not** feed `spec.yaml` alone — it is the CI
  spec: it carries structured flags (`siem_query_rules`, `workflow_modes`) but not the workflow steps, source matrix or SPL/KQL starters the prompt inlines.
- **The consumer owns input validation.** The skill emits raw typed values and never escapes,
  quotes or sanitizes on a tool's behalf, because anything upstream can violate the contract.

Full hand-off contract, the `delimited_batch_export` column mapping, and the importer
limitations that follow from that design: **[docs/index.md](docs/index.md#using-this-skill-from-an-external-consumer)**.
For standing detections to import alongside a report, the sibling repositories publish a
portable behavior list: **[docs/index.md](docs/index.md#portable-detections-from-the-sibling-repositories)**.

---

## Limitations

Without the `threat-intel-mcp` server configured, output reflects the model's training data
only. Validate IOCs against trusted sources before deploying them to detection or blocking
systems, whether they came from training data or a live feed. Detection rules should be
tested in a lab first. This skill structures AI output; it does not guarantee accuracy and
does not replace professional threat intelligence or incident response.

Full list, including the `delimited_batch_export` ingestibility constraints:
**[docs/index.md](docs/index.md#limitations)**.

---

## Contributing

Contributions are welcome. See [contributing.md](contributing.md) for guidelines.

---

## License

MIT License. See [LICENSE](LICENSE) for details.

---

## Links

- [Repository](https://github.com/kj299/threat-intel)
- [Issues](https://github.com/kj299/threat-intel/issues)
- [Changelog](changelog.md)
- [Anthropic Agent Skills documentation](https://code.claude.com/docs/en/skills)
