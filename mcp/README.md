# threat-intel-mcp

> Integrations are retained when access, credentials, or subscriptions are missing.
> Credential presence does not establish upstream health. ThreatFox now uses the
> authenticated JSON API after the legacy CSV endpoint’s documented HTTP 410.
> Authenticated collection and sanitized JSON cassette playback passed on 2026-11-16 ([run](https://github.com/kj299/threat-intel/actions/runs/43839100355)); historical keyless counts do not apply.
> See [feed operations](../docs/feed-operations.md).


MCP server that connects Claude to live threat intelligence feeds, normalising their output to the [threat-intel skill schema](https://github.com/kj299/threat-intel).

Implements the architecture described in [threat-intel issue #1](https://github.com/kj299/threat-intel/issues/1).

## How it fits together

```
Claude Code
  │  skill: cyber-threat-intel  (SKILL.md + output.schema.json)
  │  skill_input.feed_integrations = [{"name": "Q-Feeds", "tier": 2}, ...]
  │
  │  IOC tool calls: fetch_all_iocs            (all IOC feeds at once)
  │                  qfeeds_fetch_iocs         (single feed)
  │                  abuseipdb_fetch_blocklist /
  │                  otx_fetch_iocs / shodan_fetch_iocs / greynoise_fetch_iocs /
  │                  anyrun_fetch_iocs / intel471_fetch_iocs / censys_fetch_iocs /
  │                  threatfox_fetch_iocs / openphish_fetch_iocs /
  │                  urlhaus_fetch_iocs / feodo_fetch_iocs / pulsedive_fetch_iocs
  │  CVE tool calls: fetch_all_cves            (all CVE feeds at once)
  │                  cisa_kev_fetch_cves / nvd_fetch_cves / vulncheck_fetch_cves
  │  Enrichment:     virustotal_enrich_iocs / epss_enrich_cves / osv_enrich_cves
  │  Your own APIs:  custom_fetch_feed / custom_enrich_indicators
  │  Discovery:      list_available_feeds
  ▼
threat-intel-mcp  (this package, stdio MCP server)
  │  reads API keys from CredentialProvider (env vars or HashiCorp Vault)
  │  fetch_all_iocs / fetch_all_cves fan out concurrently, each source behind a breaker
  │  calls upstream feed APIs; IOC feeds → ioc_network[]; CVE feeds → vuln records[]
  │  schema-validates + deduplicates (per-source and across sources) before returning
  │  a failing/unconfigured/open-circuit feed degrades to "unverified", never crashes
  ▼
Claude receives ioc_network[] / vuln records[] + coverage_ledger, cites sources (R2/R5)
```

## Current state

| Feature | Status |
|---|---|
| Q-Feeds REST adapter (malware_ip, malware_domains) | ✅ Phase 1 |
| Env-var credential provider (dev) | ✅ Phase 1 |
| Schema validation + deduplication | ✅ Phase 1 |
| Structured audit logging with redaction | ✅ Phase 1 |
| MCP tool: `qfeeds_fetch_iocs` | ✅ Phase 1 |
| MCP tool: `list_available_feeds` | ✅ Phase 1 |
| pytest suite (no live calls) | ✅ Phase 1 |
| HashiCorp Vault credential provider | ✅ Phase 2 |
| AbuseIPDB blacklist adapter | ✅ Phase 3 |
| VirusTotal per-indicator **enrichment** adapter (IPs + domains) | ✅ #203 |
| AlienVault OTX subscribed-pulses adapter | ✅ Phase 3 |
| MCP tool: `abuseipdb_fetch_blocklist` | ✅ Phase 3 |
| MCP tool: `virustotal_enrich_iocs` (per-indicator lookup; the bulk-feed tool it replaced called an endpoint that never existed, #203) | ✅ |
| MCP tool: `otx_fetch_iocs` | ✅ Phase 3 |
| Shodan Malware Hunter adapter + `shodan_fetch_iocs` | ✅ Phase 2 (deferred item) |
| GreyNoise malicious-scanner adapter + `greynoise_fetch_iocs` | ✅ Phase 2 (deferred item) |
| ThreatFox adapter + `threatfox_fetch_iocs` (abuse.ch authenticated JSON API, key required) | ✅ Phase 2 |
| OpenPhish Community adapter + `openphish_fetch_iocs` (free, no key; non-commercial use only) | ✅ #211 |
| URLhaus adapter + `urlhaus_fetch_iocs` (abuse.ch; **requires** the shared `ABUSECH_AUTH_KEY`) | ✅ #212 |
| Feodo Tracker adapter + `feodo_fetch_iocs` (abuse.ch botnet C2 IPs; same key, optional) | ✅ #212 |
| Pulsedive adapter + `pulsedive_fetch_iocs` (`PULSEDIVE_API_KEY`; one page per fetch — free tier is 50 req/day) | ⚠️ #215 — built, but the first real call returned HTTP 429 on request one of one; Explore may be paid-only |
| ThreatFox moved to the authenticated JSON `get_iocs` API (shared `Auth-Key` required) after the legacy CSV export began answering HTTP 410 (#241) | ✅ #248 |
| Executive HTML renderer (`python -P -E -m threat_intel_mcp.render`) | ✅ #110 |
| Markdown report renderer (same command, needs the `report` extra) | ✅ |
| Time ranges in hours, days, weeks and months, with a note when a feed gives less ([below](#time-ranges)) | ✅ #287, #288 |
| ANY.RUN TAXII/STIX adapter + `anyrun_fetch_iocs` | ✅ Phase 2 (deferred item) |
| Intel 471 indicators adapter + `intel471_fetch_iocs` | ✅ Phase 2 (deferred item) |
| Censys hosts adapter + `censys_fetch_iocs` | ✅ Phase 2 (deferred item) |
| CISA KEV adapter + `cisa_kev_fetch_cves` (public, no key) | ✅ Phase 5 |
| NVD 2.0 adapter + `nvd_fetch_cves` (key optional) | ✅ Phase 5 |
| VulnCheck KEV adapter + `vulncheck_fetch_cves` (key required) | ✅ #198 |
| EPSS CVE enrichment + `epss_enrich_cves` (free, no key — exploitation probability) | ✅ #211 |
| OSV.dev CVE enrichment + `osv_enrich_cves` (free, no key — affected packages, fixed versions) | ✅ #211 |
| Vulnerability-output path (`vulns.py`) + `fetch_all_cves` fan-out | ✅ Phase 5 |
| Concurrent fan-out (`fetch_all_iocs`) | ✅ Phase 4 |
| Circuit breakers + backoff retry per source | ✅ Phase 4 |
| Partial-failure surfacing → Coverage Ledger | ✅ Phase 4 |
| Protocol credential bundles (gRPC/MQTT/WebSocket/GraphQL) | ✅ Phase 3 |
| `ProtocolAdapter` bring-your-own-endpoint base | ✅ Phase 3 |
| Feed-data sanitization (control/zero-width/bidi, length caps) | ✅ Phase 4 |
| Per-adapter egress allowlist | ✅ Phase 4 |
| Your own APIs from a settings file (`custom/`): `custom_fetch_feed`, `custom_enrich_indicators` | ✅ |
| Secrets-rotation playbook | ✅ Phase 4 (docs) |
| MISP ZeroMQ subscriber (`transports/misp_zmq.py`) — first concrete `ProtocolAdapter` | ✅ #162 |
| Empty-parse guard on every adapter (`guard_parsed`; ThreatFox, OSV and your own feeds apply the rule inline) | ✅ #106 |
| Recorded feed cassettes replayed offline — ThreatFox, CISA KEV, NVD, OpenPhish, EPSS, OSV, VulnCheck KEV, VirusTotal, URLhaus, Feodo Tracker, Q-Feeds, AbuseIPDB, AlienVault OTX, Shodan, GreyNoise (Recorded for 15 of 19 adapters historically; ThreatFox includes both historical CSV and authenticated JSON API evidence) | ✅ #105, #199, #208, #211, #249 |
| Cassettes for ANY.RUN, Intel 471, Censys | blocked on feed credentials (#169) |
| Cassette for Pulsedive | blocked on its 429 (account plan or quota) |
| Shodan's feed returns zero matches | `category:malware` (Malware Hunter) is a membership feature; the account's plan gets an empty page, recorded as such |
| Live gRPC / MQTT / WebSocket / GraphQL **feeds** | needs a real named feed per protocol |

## Quick start

### 1. Install

```bash
pip install -e ".[dev]" -c constraints-dev.txt
```

`constraints-dev.txt` pins the exact transitive dependency set (including `ruff`
and `coverage`) so local installs, CI, and every version in the 3.11/3.12/3.13
matrix agree. Omit `-c` if you deliberately want the latest resolvable versions
— just don't be surprised when a new lint release disagrees with the build.

CI goes one step further and installs by digest. A version is a name, and the
file behind it is whatever the index serves that day; `requirements-locked.txt`
holds the SHA-256 of every file of every pinned release, the build tool
included, and each workflow runs:

```bash
python -m pip install --require-hashes --no-deps --only-binary :all: -r requirements-locked.txt
python -m pip install --no-deps --no-build-isolation -e .
```

`--only-binary :all:` makes pip take built files only: the digests of the source
archives are in the file too, and installing from one runs that package's build
script. The same two commands work locally on Linux. After changing
`constraints-dev.txt`, run `python scripts/lock_requirements.py` to rewrite the
locked file (it asks PyPI for the digests) and read the diff: a digest that
changes for a version that did not is a replaced file.
`tests/test_locked_requirements.py` fails when the two files disagree, and on
any workflow that installs another way.
Dependabot proposes bumps weekly; regeneration instructions are in the file's
header.

### 2. Set your API keys

```bash
cp .env.example .env
# Edit .env and set the keys you have:
#   QFEEDS_API_KEY      — https://tip.qfeeds.com (Manage API Keys)
#   ABUSEIPDB_API_KEY   — https://www.abuseipdb.com/account/api
#   VIRUSTOTAL_API_KEY          — https://www.virustotal.com/gui/user/apikey
#   OTX_API_KEY         — https://otx.alienvault.com/settings (API Integration)
#   SHODAN_API_KEY      — https://account.shodan.io (membership plan with query credits)
#   GREYNOISE_API_KEY   — https://viz.greynoise.io/account/ (Enterprise / GNQL plan)
#   ANYRUN_API_KEY      — https://app.any.run (TI subscription; full Authorization value)
#   INTEL471_EMAIL + INTEL471_API_KEY — https://portal.intel471.com/api
#   CENSYS_API_ID + CENSYS_API_SECRET — https://search.censys.io/account/api
#   NVD_API_KEY         — https://nvd.nist.gov/developers/request-an-api-key (OPTIONAL)
#   VULNCHECK_API_KEY   — https://vulncheck.com (free Community account; REQUIRED for VulnCheck KEV)
#   ABUSECH_AUTH_KEY    — https://auth.abuse.ch/ (REQUIRED for URLhaus and ThreatFox, optional for Feodo Tracker; usage terms apply)
#   PULSEDIVE_API_KEY   — https://pulsedive.com/account (free tier: 50 requests/day)

# Load it into your shell. `set -a` exports everything the file defines.
# Do NOT use `export $(grep -v '^#' .env | xargs)`: it splits on whitespace,
# so ANYRUN_API_KEY ("API-Key <token>") is silently truncated to `API-Key`
# and the adapter then sends a malformed Authorization header.
set -a; . ./.env; set +a
```

**Two routes, and why the file alone does nothing.** The credential provider reads `os.environ` of the *MCP server* process ([`vault/env.py`](src/threat_intel_mcp/vault/env.py)), and that process is a child of `claude`. No code here reads `.env` — it is a place to keep keys, not a mechanism. So pick one:

1. **Put them in your own registration.** Most reliable: it does not depend on which shell you launch from. The values are kept as plain text in `~/.claude.json`, and the command line stays in your shell's history. Never add `--scope project` to it: that writes them to the project's `.mcp.json`, which is meant to be committed.

   ```bash
   claude mcp add threat-intel \
     -e ABUSEIPDB_API_KEY=... -e OTX_API_KEY=... -e NVD_API_KEY=... \
     -- python -P -E -m threat_intel_mcp
   ```

2. **Export, then launch Claude Code from that same shell**, so the server inherits them — the `set -a` line above, followed by `claude`.

Whichever you choose, **Actions secrets are not one of them**: they exist only inside a running workflow, and the job that runs the prompt (`scheduled-report.yml`'s `generate`) is deliberately denied feed credentials, with CI enforcing it. See [why feed keys are isolated](../docs/report-runbook.md#feed-credentials-do-not-go-in-this-workflow).

Keys are optional individually — the server starts with whatever keys are configured and marks unconfigured feeds as `unverified` in the Coverage Ledger. **One `ABUSECH_AUTH_KEY` is read by three adapters** (URLhaus and ThreatFox require it; Feodo Tracker sends it when set — abuse.ch's key also covers MalwareBazaar, which has no adapter here) — available via https://auth.abuse.ch/ (provider usage/subscription terms apply). **Six sources need no key**: the IOC feeds Feodo Tracker and OpenPhish, the CVE feeds CISA KEV and NVD, and the CVE enrichments EPSS and OSV.dev. Only successful fetch evidence establishes `consulted` status. Feodo Tracker sends the abuse.ch key when set; **NVD's key is optional** — it works unauthenticated at a lower rate limit (5 vs. 50 requests / 30 s with a key).

**An API of your own** needs two things in the same environment: `THREAT_INTEL_CUSTOM_FEEDS`, naming your settings file by its full path (a relative name is refused), and its key as `CUSTOM_<ID>_API_KEY`. See [Add your own API](../docs/add-your-own-api.md).

### 3. Run the tests

```bash
pytest
```

### 4. Wire into Claude Code

Register the server with Claude Code. The `-e` flags put the keys in the registration itself, in your own `~/.claude.json`, which is the most reliable route because the server is launched as a child process of `claude` and inherits only what that process has:

```bash
claude mcp add threat-intel \
  -e ABUSEIPDB_API_KEY=... -e OTX_API_KEY=... -e NVD_API_KEY=... \
  -- python -P -E -m threat_intel_mcp
```

> **Launch it as a module, not by bare command name.** `pip install` puts the
> `threat-intel-mcp` console script in the interpreter's scripts directory,
> which is often *not* on `PATH` — notably with Windows Store Python, where it
> lands under `%LOCALAPPDATA%\Packages\PythonSoftwareFoundation.Python.3.x_*\
> LocalCache\local-packages\Python3x\Scripts`. Registration then succeeds while
> the host reports **`Failed to connect`** (issue #76). `python -P -E -m
> threat_intel_mcp` resolves through the interpreter, so it works wherever the
> package is installed:
>
> ```bash
> claude mcp add threat-intel -- python -P -E -m threat_intel_mcp
> ```
>
> **Keep the `-P` and the `-E`.** `python -m` alone puts the working directory
> first on the import path, and the server starts in whatever folder the session
> was opened in, so a `threat_intel_mcp.py` or a look-alike package folder in a
> cloned repository would be loaded in place of the installed code, in the
> process that holds your feed keys. `-P` (Python 3.11+) leaves that folder off
> the import path. `-E` makes Python ignore `PYTHONPATH`, which can put it back:
> an empty part in that variable means the working directory, and the common
> profile line `export PYTHONPATH=$PYTHONPATH:/some/dir` leaves one when the
> variable was not set before. Both mean the package must be installed
> (`pip install`): a source folder alone is no longer enough.
>
> If you installed into a virtualenv, name that interpreter by its **full**
> path, so the server starts with the environment the package is actually
> installed in. From `mcp/`, with the virtualenv in `mcp/.venv`:
>
> ```bash
> claude mcp add threat-intel -- "$PWD/.venv/bin/python" -P -E -m threat_intel_mcp
> ```
>
> On Windows, `(Resolve-Path .venv\Scripts\python.exe).Path` gives it. Do not
> register a relative path: it is looked up in the folder each session is opened
> in, so a file of that name in a cloned repository would be started with your
> keys.

The same entry as JSON, for a configuration written by hand:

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

It holds no key, and the server needs none there: it inherits the environment of the `claude` process that starts it. `--scope project` writes the entry to the project's `.mcp.json`, which Claude Code means a team to commit. **Never put a key in that file**, by hand or with `-e`: both end up in it as plain text, and the next commit publishes them.

Leave out keys you don't have — the server runs with however many feeds are configured.

### 5. Use with the threat-intel skill

In Claude Code, after the MCP server is connected (the bare `/cyber-threat-intel` is a personal or project install's name; under `claude --plugin-dir .` it is `/threat-intel:cyber-threat-intel`):

```
/cyber-threat-intel
feed_integrations: [
  {"name": "Q-Feeds",       "tier": 2, "access_level": "premium"},
  {"name": "AbuseIPDB",     "tier": 3, "access_level": "free"},
  {"name": "VirusTotal",    "tier": 3, "access_level": "free"},
  {"name": "AlienVault OTX","tier": 3, "access_level": "free"},
  {"name": "Shodan",        "tier": 3, "access_level": "premium"},
  {"name": "GreyNoise",     "tier": 3, "access_level": "enterprise"},
  {"name": "ANY.RUN",       "tier": 9, "access_level": "enterprise"},
  {"name": "Intel 471",     "tier": 7, "access_level": "enterprise"},
  {"name": "Censys",        "tier": 3, "access_level": "premium"}
]
```

`access_level` is the plan you hold, and the schema accepts only `free`, `premium` or `enterprise`. Claude will call the relevant feed tools (`*_fetch_iocs`, `abuseipdb_fetch_blocklist`) and `virustotal_enrich_iocs` for enrichment, blend live IOCs with its training-data knowledge, and cite each source in the Coverage Ledger (Appendix A). A source the tools report `partial` or `unverified` keeps that status.

### Time ranges

Every feed tool takes `time_range`: a number and `m` (minutes), `h`, `d`, `w` or `mo` (30 days), such as `24h`, `3w` or `6mo`. A window of more than 36,500 days is refused as the caller's mistake: the feeds that turn a window into a start date ran off the calendar with a longer one. Not every feed can look back:

| Feed | What it does with the range |
|---|---|
| AlienVault OTX, Intel 471 | Applies it |
| GreyNoise | Applies it, 24 hours at the least |
| ThreatFox | Applies it, up to 7 days |
| NVD | Applies it in whole days, up to 120 |
| An API you added | Applies it when its settings have a `time` block, up to `max_days` |
| Every other feed | Returns its current list, whatever is asked |

When a feed's own limit, or a page or row limit, gives less than there is, `partial_failure` says so and the source is `partial`. That is the usual state of GreyNoise, AbuseIPDB and URLhaus, and always Pulsedive's. A feed's own tool and `fetch_all_iocs` give the same status for the same fetch.

## Vault Credentials (Phase 2)

To use [HashiCorp Vault](https://www.vaultproject.io/) instead of plain environment variables, set the following three variables before starting the server:

```bash
export VAULT_ADDR=https://vault.example.com:8200
export VAULT_ROLE_ID=<your-approle-role-id>
export VAULT_SECRET_ID=<your-approle-secret-id>
```

When `VAULT_ADDR` is present, `VaultCredentialProvider` is selected automatically; otherwise the server falls back to `EnvCredentialProvider` (env-var mode, dev only).

### Auth method

AppRole is the only supported auth method. Create a role with read-only access to the KV v2 engine and issue a role ID / secret ID pair.

### Secret path structure

Secrets must be stored in KV v2 under:

```
{mount_point}/data/{adapter_name}/{key}
```

The default mount point is `secret`. Examples:

```bash
vault kv put secret/qfeeds/api_key     api_key=<your-qfeeds-key>
vault kv put secret/abuseipdb/api_key  api_key=<your-abuseipdb-key>
vault kv put secret/virustotal/api_key api_key=<your-vt-key>
vault kv put secret/otx/api_key        api_key=<your-otx-key>
vault kv put secret/shodan/api_key     api_key=<your-shodan-key>
vault kv put secret/greynoise/api_key  api_key=<your-greynoise-key>
vault kv put secret/anyrun/api_key     api_key=<your-anyrun-authorization>
vault kv put secret/intel471/email     email=<you@example.com>
vault kv put secret/intel471/api_key   api_key=<your-intel471-key>
vault kv put secret/censys/api_id      api_id=<your-censys-id>
vault kv put secret/censys/api_secret  api_secret=<your-censys-secret>
vault kv put secret/nvd/api_key        api_key=<your-nvd-key>
vault kv put secret/vulncheck/api_key  api_key=<your-vulncheck-token>
vault kv put secret/abusech/auth_key   auth_key=<your-abuse.ch-auth-key>
vault kv put secret/pulsedive/api_key  api_key=<your-pulsedive-key>
# An API you added, by the id in your settings file:
vault kv put secret/custom_<id>/api_key api_key=<its-key>
```

Note the path is `{adapter}/{key}` and the field inside the secret repeats the
key name — the provider reads field `api_key` from the secret at
`secret/data/{adapter}/api_key`.

### Claude Code MCP config (Vault mode)

```json
{
  "mcpServers": {
    "threat-intel": {
      "command": "python",
      "args": ["-P", "-E", "-m", "threat_intel_mcp"],
      "env": {
        "VAULT_ADDR": "https://vault.example.com:8200"
      }
    }
  }
}
```

The role ID and the secret ID read every key the role may read, so they are not in the entry: export them in the shell that starts `claude`, as above. The rule for a project's `.mcp.json` holds for them as it does for a feed key.

## Implementing a paid-subscription feed adapter

> **You may not need one.** An API that signs in with a key, HTTP Basic or OAuth 2 and answers in JSON, CSV, plain lines or STIX can be connected with a settings file and no code: see [Add your own API](../docs/add-your-own-api.md). Write an adapter when that does not fit, or when the feed should ship with this project for everyone.

Most Tier 2–3 sources in the [Source Matrix](../skills/cyber-threat-intel/references/source-matrix.md) are subscription APIs. Adding one is a well-worn path: every *feed* adapter here (e.g. `qfeeds.py`, `abuseipdb.py`, `otx.py`, `shodan.py`) is the same shape, and the fan-out, resilience, sanitization, and Coverage-Ledger plumbing come for free once you conform to the `SourceAdapter` protocol.

> `virustotal.py` is **not** an example to copy for a feed. It is an *enrichment* adapter — `enrich(indicators, …)`, not `fetch(time_range=…)` — because it scores indicators the caller supplies rather than discovering any. It is also this repository's cautionary tale for the warning below: it spent months calling `/api/v3/feeds/{feed_type}`, a path assembled from our own labels rather than VirusTotal's, and returned a 404 the first time anyone made the call for real (#203).

> **Ground your adapter in the vendor's own API docs — never in guesswork.** Each subscription source publishes an authoritative API reference (table below). Copy the real base URL, auth scheme, endpoint path, and response shape from there. This repo's rule is *no fictional infrastructure*: an adapter built against an invented endpoint or a guessed response field is worse than no adapter, because it silently emits wrong IOCs. If you can't read the docs (many are behind a login), you don't yet have enough to build the adapter.

### The contract

A `SourceAdapter` (see `adapters/base.py`) is any object with:

```python
name: str
tier: int
async def fetch(self, *, time_range: str, feed_types: list[str] | None = None) -> FetchResult
```

`FetchResult` carries `iocs` (raw `ioc_network` dicts), `source`, `tier`, `retrieved_at`, `record_count`, `latency_ms`, `feed_types_fetched`, and `partial_failure`. You do **not** validate, sanitize, or deduplicate in the adapter — the tool layer runs `normalize.finalize_iocs` (sanitize → validate → dedup) on your output. (CVE feeds return a `VulnFetchResult` with `vulns` instead of `iocs`, and the tool layer runs `vulns.finalize_vulns`; everything below applies identically.)

### Error taxonomy (which exception to raise)

An adapter signals four different failures with different exception classes, and **the class decides whether a single-feed tool crashes or degrades**. This is the full contract (also stated authoritatively in `adapters/base.py`):

| Situation | Raise | Tool behaviour | Fan-out behaviour |
|---|---|---|---|
| Bad **caller** input (unknown `feed_types`, malformed `time_range`) | `ValueError`; `parse_time_range` raises `CallerInputError`, a subclass whose message the fan-out repeats in each source's row | raised again as `CallerError`, whose message the client is shown | non-retryable config error |
| Missing / unreadable **credential** | `CredentialError` / `KeyError` | degrade → `unverified` | non-retryable, breaker untouched |
| Upstream refuses the **account** (quota spent, plan excludes the endpoint) | `AccountLimitError` (a `RuntimeError` subclass in `base.py`) | degrade → `unverified` | non-retryable; the weekly live check xfails it |
| **Upstream / transient** (HTTP error, **malformed 200 body**, parse failure) | `UpstreamError` or a subclass (`UpstreamFormatError`, `UpstreamStatusError`), an `httpx` error, … (anything else) | degrade → `unverified` | retryable; backoff + breaker engage |

**The trap:** a malformed upstream body (a 200 with an unexpected shape) is the *last* row, **not** the first — never raise `ValueError` for it, or the tool re-raises and crashes instead of degrading. Raise `UpstreamFormatError`, a `RuntimeError` subclass (or let the underlying `httpx`/parse exception propagate). What the failure says is part of the contract too: the fan-out, the tools that ask one source, the prefetch and the logs describe a failure with `audit.safe_reason`, which repeats the message of an exception class defined in this package and, for anything else, gives the class name alone (an HTTP status error: its status code). So write the message from fixed words, a source name, a count or a status code, never from the response or another library's text. See `adapters/cisa_kev.py::_parse_catalog` for the reference pattern; `tests/test_server_smoke.py` has a parametrized guard that every single-feed tool degrades — never raises — when its upstream returns a malformed body.

### Worked example: Q-Feeds (a real paid feed already in this repo)

`adapters/qfeeds.py` is the reference subscription-feed adapter: a Tier 2 commercial CTI service, HTTP Basic auth, two feed types, paginated plain-text responses. It is used here rather than VirusTotal because VirusTotal is no longer a feed at all — see the note above. Distilled to its load-bearing parts:

```python
from ..audit import log_tool_call
from ..netpolicy import egress_event_hooks
from ..vault.base import CredentialProvider
from .base import CappedAsyncClient, FetchResult

_API_BASE = "https://api.qfeeds.com/api"                     # 1. real base URL, from the docs
FEED_TYPES = {"malware_ip": "ip", "malware_domains": "domain"}

class QFeedsAdapter:
    name = "Q-Feeds"
    tier = 2

    def __init__(self, credentials: CredentialProvider) -> None:
        self._credentials = credentials
        self._cache: dict[str, tuple[list[dict], float]] = {}

    def _make_client(self) -> httpx.AsyncClient:
        api_key = self._credentials.get("qfeeds", "api_key")     # 2. key from the provider only
        return CappedAsyncClient(                                #    not httpx's own: reads at most 64 MiB of an answer
            auth=("api_token", api_key),                         #    real auth scheme, from the docs
            timeout=httpx.Timeout(connect=10.0, read=60.0, write=10.0, pool=5.0),
            event_hooks=egress_event_hooks("api.qfeeds.com"),    # 3. egress allowlist: one host
        )

    async def fetch(self, *, time_range="7d", feed_types=None) -> FetchResult:
        requested = feed_types or list(FEED_TYPES)
        unknown = [t for t in requested if t not in FEED_TYPES]
        if unknown:
            raise ValueError(f"Unknown feed_type(s): {unknown}")  # 4. ValueError is for CALLER errors
        failed, truncations, last_exc, iocs = [], [], None, []
        async with self._make_client() as client:                 #    opening it reads the key: an
            for ft in requested:                                  #    unconfigured feed fails fast
                try:
                    got, truncated = await self._fetch_feed(client, ft)
                    iocs.extend(got)
                    if truncated:
                        truncations.append(truncated)             # 5. truncated != failed
                except Exception as exc:
                    failed.append(ft); last_exc = exc             #    per-feed-type partial failure
        if last_exc is not None and len(failed) == len(requested):
            raise last_exc                                        # 6. TOTAL failure propagates
        return FetchResult(iocs=iocs, source="Q-Feeds", tier=2, ...,
                           feed_types_fetched=[t for t in requested if t not in failed],
                           partial_failure=failed + truncations)

def _normalize_line(line, feed_type) -> dict | None:              # 7. map ONE record → ioc_network
    if feed_type == "malware_ip":
        try:
            addr = ipaddress.ip_address(line)                     #    parse, never regex-match: a
        except ValueError:                                        #    regex calls 999.1.1.1 an IPv4
            return None
        ioc_type = "IPv4" if addr.version == 4 else "IPv6"
    elif not _HOSTNAME_RE.match(line):
        return None                                               #    reject what cannot be a
    else:                                                         #    hostname, or an HTML error
        ioc_type = "Domain"                                       #    page parses into "domains"
    return {"type": ioc_type, "value": line, "confidence": "High",
            "source": "Q-Feeds", "action": "block", "tlp": "GREEN"}
```

The seven numbered points are the whole recipe; the rest (pagination, caching, inter-page delay) is feed-specific detail you take from the docs.

Two of them are there because a live call disproved a belief, which is the best reason a line of code can have. Point 5 splits *truncated* from *failed*: the first call with a real key fetched page 1, was rate-limited on page 2, and the exception unwound the whole feed type — several thousand good indicators reported as none (#205). Point 7 rejects unparseable lines instead of defaulting them to `Domain`: an HTML error page used to parse cleanly into thousands of "domains", which also meant the empty-parse guard could never fire on this feed (#106).

### Step-by-step

1. **Store the credential** under a new adapter name. Env mode reads `{ADAPTER}_{KEY}` — `credentials.get("recordedfuture", "api_key")` → `RECORDEDFUTURE_API_KEY`. Vault mode reads `secret/data/recordedfuture/api_key` (see [Secret path structure](#secret-path-structure) above; rotation is covered in the playbook below). Nothing else in the codebase needs the raw key.
2. **Copy the real auth scheme from the vendor docs.** Header (`x-apikey`, `Key`, `X-OTX-API-KEY`), HTTP Basic (`auth=(user, key)`, as Q-Feeds uses), or a `key` **query parameter** (Shodan). If the key rides in the URL, it will otherwise land in httpx's INFO logs — `audit.py` already installs a redaction filter for that case; keep your own logging to endpoint/query-name/exception-*type* only. Make the request with `get_hiding_address` and test its status with `check_status` (both in `adapters/base.py`, as `shodan.py` and `pulsedive.py` do): an `httpx` error keeps the whole address and `raise_for_status()` writes it into its message, so neither may leave the adapter.
3. **Add the host to the egress allowlist**: `event_hooks=egress_event_hooks("api.vendor.com")`. A host name allows that host over https on port 443 and nothing else; an API that listens on another port is passed as a `(host, port)` pair. A compromised or buggy adapter then physically cannot exfiltrate to another host, and a feed that names its own next page cannot have the request, key and all, sent over plain http.
4. **Fail fast on a missing credential** by fetching the key before opening the client (and passing it through `header_credential` from `vault/base.py` when it goes in a header: that refuses a key a header cannot carry as a `CredentialError`, where the HTTP library would raise a `ValueError` and the tool would blame the caller), so an unconfigured feed raises `CredentialError`/`KeyError` cleanly (the tool layer turns that into an `unverified` Coverage-Ledger entry, not a crash). See the Error taxonomy table above.
5. **Return partial failures, raise total ones — with the right exception class.** If some feed types succeed, return them with `partial_failure` populated. If *every* requested feed type fails, `raise` — that lets the fan-out's circuit breaker and backoff retry engage (a swallowed failure disables both). When you `raise` for an upstream problem (including a **malformed response body**), raise `UpstreamError` or a subclass (`UpstreamFormatError` for a body that cannot be read), with a message written from fixed words, or let the `httpx`/parse exception propagate — **never `ValueError`**, which the tool reserves for caller errors and shows to the client as their own mistake instead of degrading. Read a body with `read_json(resp, name)`, never `resp.json()`: that raises a `ValueError` of its own on a page that is not JSON.
6. **Set honest confidence and `action`.** Map the vendor's own score/verdict to `High`/`Medium`/`Low`; use `action: block` only for high-confidence blocklists, `action: alert` for heuristic/crawler detections (as `shodan.py` does). Never invent a confidence the source doesn't support (R3).
7. **Normalize to `ioc_network`** with at least `type`, `value`, `confidence`, `source`. Parse IPs with `ipaddress` (rejects malformed octets), and normalise any naive timestamps to RFC 3339 so runtime date-time validation passes (see `shodan.py::_normalize_timestamp`). Return `None` to skip a record rather than emitting a half-populated one.
8. **Register it.** Add a `{name}_fetch_iocs` tool in `server.py` (copy an existing one — they're identical except for names/tiers), append a `FeedSource(..., CircuitBreaker("Name"), _CONFIG_ERRORS)` to `_FEED_SOURCES` so `fetch_all_iocs` picks it up, and add a `list_available_feeds` entry, and add the feed to `feed_status.json` under the same name (`feed_status.annotate_discovery` looks every listed feed up there and raises `KeyError` otherwise). An adapter is a source too: it needs a source-matrix entry at its tier in the same PR.
9. **Record a cassette.** `pytest-httpx` fixtures encode what you *believe* the
   feed returns; a cassette is bytes it actually sent. ThreatFox shipped a parser that returned 0 IOCs
   from a live 1 MB response while every mock test passed (#100), which is why `mcp/tests/cassettes/`
   exists. Record with the `record-cassettes` workflow (runners have egress the dev sandbox lacks; for a
   credentialed feed set `include_keyed: true` or name it in `feeds`, with its key configured as a
   repository secret) and keep the recording under the 4 MB ceiling `tests/test_vcr_harness.py`
   enforces. A feed whose key is not configured cannot be recorded (#169) — that is a known gap, not
   an exemption.
10. **Test with `pytest-httpx`** — no live calls in CI. Mock the documented response, assert normalization, pagination stop, cache reuse, the total-failure `raise`, and (if the key is in the URL) that it never appears in `caplog`. See `tests/test_shodan.py` for the full set. Your new single-feed tool is covered by the parametrized malformed-body guard in `tests/test_server_smoke.py` once you add it to that file's tool lists, which its registration test forces you to do — that guard is what catches the "raised `ValueError` on a bad body" mistake. If your request carries `time_range`, read it with `parse_time_range` from `adapters/base.py` (`m`, `h`, `d`, `w`, and `mo` as 30 days; anything else is a `ValueError`) and put it in the cache key. Store the entry with `remember` (`adapters/base.py`): a cache keyed by what the caller asked for gained an entry for every new question and never lost one, and `remember` bounds it. When the vendor will not look back that far, or the page limit stops the fetch early, say so in `partial_failure` (`capped_note` words the second). `tests/test_window_cache.py` holds every registered feed that sends a window to the first two.

### API contract for each paid subscription source

Base URL and auth below were read from each vendor's **official SDK source** (GitHub/PyPI) — not from memory — so they are safe to build against. The endpoint paths and response shapes still come from the vendor's own API reference: read it (portal in the last column) and treat any endpoint you can't confirm there as unbuilt.

| Source (tier) | Access | Base URL | Auth (from official SDK) | Provenance |
|---|---|---|---|---|
| Q-Feeds (T2) | subscription | `https://api.qfeeds.com/api` | HTTP Basic (`api_token`:key) | **implemented** — `qfeeds.py` |
| VirusTotal (T3) | public API key (4/min, 500/day); per-indicator enrichment | `https://www.virustotal.com/api/v3` | header `x-apikey` | **implemented** — `virustotal.py`; SDK `VirusTotal/vt-py` |
| Shodan (T3) | membership + query credits | `https://api.shodan.io` | `key` query param | **implemented** — `shodan.py`; SDK `achillean/shodan-python` |
| AbuseIPDB (T3) | free + paid tiers | `https://api.abuseipdb.com/api/v2` | header `Key` | **implemented** — `abuseipdb.py` |
| AlienVault OTX (T3) | free/commercial pulses | `https://otx.alienvault.com` | header `X-OTX-API-KEY` | **implemented** — `otx.py`; SDK `AlienVault-OTX/OTX-Python-SDK` |
| GreyNoise (T3) | Enterprise / GNQL subscription | `https://api.greynoise.io/v3/gnql` | header `key` | **implemented** — `greynoise.py`; SDK `pygreynoise` |
| Censys (T3) | paid Search/Platform tiers | `https://search.censys.io/api/v2/hosts/search` | HTTP Basic (API ID + secret) | **implemented** — `censys.py`. Censys has announced that this Search v2 API will be deprecated and names the Platform API (`api.platform.censys.io/v3`, access token) as its successor; no end date was found (vendor pages read 2027-01-02) |
| ONYPHE (T2) | subscription | `https://www.onyphe.io/api/v2` | `apikey` param | SDK `sebdraven/pyonyphe` |
| Intelligence X (T3) | subscription | `https://2.intelx.io` | header `x-key` | SDK `IntelligenceX/SDK` |
| Intel 471 (T7) | subscription | `https://api.intel471.com/v1/indicators/stream` | HTTP Basic (email + key) | **implemented** — `intel471.py` |
| Any.Run (T9) | subscription | `https://api.any.run/v1/feeds/taxii2/...` | header `Authorization` | **implemented** — `anyrun.py` |
| Hybrid Analysis (T9) | free + paid tiers | `https://www.hybrid-analysis.com/api/v2` | header `api-key` | SDK `PayloadSecurity/VxAPI` |

Sources with **no reachable public SDK** — base URL/auth left blank rather than guessed; read the vendor's docs before building: Recorded Future (`support.recordedfuture.com`), Mandiant / Google TI (`cloud.google.com/security`), CrowdStrike Falcon Intel (`falcon.crowdstrike.com`, OAuth2), SecurityTrails (`docs.securitytrails.com`), and the Tier-7 dark-web feeds Flashpoint / Cybersixgill / DarkOwl / Kela / SOCRadar / ReliaQuest / ZeroFox / Searchlight.

> The base URLs above were verified by cloning each vendor's official SDK and reading the source; the "no reachable public SDK" list is left deliberately blank because asserting an endpoint you haven't confirmed is the exact fabrication this repo forbids.

For **non-REST** subscription sources (a gRPC feed like Chronicle, an MQTT partner broker, a GraphQL intel endpoint), use the protocol credential bundles and `ProtocolAdapter` base instead — see the next section and [`docs/protocol-adapters.md`](../docs/protocol-adapters.md).

## Protocol feeds (gRPC / MQTT / WebSocket / GraphQL)

Beyond the REST adapters, the server ships secure **credential storage** and a
**bring-your-own-endpoint adapter base** for non-REST intel transports. Typed
credential bundles (cert/key/CA for gRPC mTLS, host/port/topic for MQTT,
URL/token for WebSocket, endpoint/token for GraphQL) load through the same
env-var / Vault `CredentialProvider`, and `ProtocolAdapter` standardises
validation, dedup, and `FetchResult` assembly so a concrete feed implements only
`_collect` + `_normalize`.

One concrete protocol feed ships: the MISP ZeroMQ subscriber (see "MISP ZeroMQ"
below), with `pyzmq` as the optional `zmq` extra. No gRPC / MQTT / WebSocket /
GraphQL feed or client library ships, and no endpoint is hardcoded: a concrete
adapter is wired to a **real, operator-supplied endpoint** — inventing one would
violate the repo's no-fabrication rule. See
[`docs/protocol-adapters.md`](../docs/protocol-adapters.md) for the credential
paths and a worked GraphQL example.

## Security notes

- `EnvCredentialProvider` reads API keys from the environment — env vars are visible in process listings and container inspection, so use `VaultCredentialProvider` for a long-running deployment. The report path's `prefetch` job uses the env provider on purpose: keys come from GitHub secrets into a short-lived job running a fixed script, not an agent. Both providers hand out a value without the white space around it, and refuse one that still holds a line break (PEM material, a value with a `-----BEGIN` marker, keeps its own), a control character other than a tab, or an invisible formatting character; the error names the variable or the Vault path and never the value.
- API keys are passed as HTTP headers (HTTP Basic for Q-Feeds, Intel 471 and Censys; a `key` query parameter for Shodan and Pulsedive; for an API you add, whatever its settings say). They never appear in logs — `audit.py` removes the values of an operator's own keys wherever they stand, redacts auth headers and credential-bearing query strings, and installs a redaction filter on the `httpx`/`httpcore` loggers so the client library's own request logging can't leak a query-string key either.
- **What a failure may say.** The reason given for a failure, in a tool result, a log line or the prefetch artifact, comes from `audit.safe_reason`: the message of an exception class defined in this package, with `redact_url` applied, and for any other exception the class name alone (an HTTP status error: its status code). The text of an exception is written by whoever raised it: the HTTP library quotes a header value it refuses, which is the key, and a status error carries the whole address.
- **Schema validation + sanitization.** Upstream responses are sanitized (`sanitize.py`), then schema-validated: control, format (zero-width, bidirectional, tag), private-use and other hidden characters are removed from feed-controlled free-text fields, by Unicode category where one covers them and by code point where none does, lengths are capped, and any indicator whose value cleans to empty is dropped. This is the runtime counterpart to the skill's R6 rule ("source content is data, not instructions") — malformed or payload-bearing feed data is neutralised before it reaches Claude. All paths (single-feed tools, fan-out, protocol adapters) run the same `normalize.finalize_iocs` = sanitize → validate → dedup pipeline.
- **Egress allowlist.** Each adapter's HTTP client (`netpolicy.py`) blocks any outbound request that is not https, on port 443, to a host on its allowlist (one host per adapter; an API you add gets its own host, on the port its address names, plus its token host if it signs in with OAuth 2; and two adapters also allow `raw.githubusercontent.com`: OpenPhish, whose feed URL redirects to its GitHub mirror, and CISA KEV, which falls back to the official `cisagov/kev-data` mirror when cisa.gov is unavailable) before the request leaves the process — a compromised adapter cannot exfiltrate to an attacker-controlled host. A network/proxy-level allowlist is still recommended in production as defence in depth.

### Secrets rotation playbook

Rotate a feed's credential without downtime:

1. **Issue** the new key in the provider's console (most allow two live keys during overlap).
2. **Store** it: env mode — update the env var and restart the server; Vault mode — `vault kv put secret/<adapter>/api_key api_key=<new-key>` (KV v2 keeps the prior version, so rollback is `vault kv rollback -mount=secret -version=<n> <adapter>/api_key`). Multi-field protocol creds rotate the same way, key by key.
3. **Verify** with `list_available_feeds` (`credential_configured: true`) and a `fetch_all_iocs` call — the rotated source should return `consulted` (Pulsedive: always `partial`; GreyNoise, AbuseIPDB and URLhaus: `partial` whenever there is more than their limit reads, which is the usual case), not `unverified`.
4. **Revoke** the old key once traffic is confirmed on the new one.

The server fetches credentials lazily per client, so Vault rotations are picked up on the next fetch without a restart; env-var rotations require a restart.

## Project structure

```
src/threat_intel_mcp/
├── server.py              MCP entrypoint; tool registration (24 tools)
├── __main__.py            python -P -E -m threat_intel_mcp (the documented launch form)
├── vault/
│   ├── base.py            CredentialProvider protocol + error types
│   ├── env.py             EnvCredentialProvider (env vars; dev only)
│   ├── hashicorp.py       VaultCredentialProvider (AppRole + KV v2)
│   ├── factory.py         credential_provider_from_env() selector
│   └── protocols.py       gRPC/MQTT/WebSocket/GraphQL credential bundles
├── transports/
│   ├── base.py            ProtocolAdapter: bring-your-own-endpoint base
│   └── misp_zmq.py        MISP ZeroMQ subscriber (first concrete subclass, #162)
├── render/
│   ├── executive.py       enterprise_executive output -> self-contained HTML
│   ├── report.py          markdown report -> self-contained HTML (needs the `report` extra)
│   └── __main__.py        python -P -E -m threat_intel_mcp.render
├── custom/                The operator's own APIs, from a settings file (docs/add-your-own-api.md)
│   ├── config.py          Reads and checks the file; what a file can and cannot do
│   ├── adapter.py         Calls the API: sign-in, paging, field mapping, lookups
│   ├── __main__.py        python -P -E -m threat_intel_mcp.custom example | check | try
│   ├── custom_feeds.schema.json   The settings file's schema
│   └── custom_feeds.example.json  One feed of each kind to start from
├── adapters/
│   ├── base.py            FetchResult, SourceAdapter protocol, error taxonomy
│   ├── qfeeds.py          Q-Feeds REST adapter (20-min cache)
│   ├── abuseipdb.py       AbuseIPDB blacklist adapter (60-min cache)
│   ├── otx.py             AlienVault OTX subscribed-pulses adapter (60-min cache)
│   ├── shodan.py          Shodan Malware Hunter adapter (60-min cache)
│   ├── greynoise.py       GreyNoise GNQL adapter (60-min cache)
│   ├── anyrun.py          ANY.RUN TAXII 2.1 STIX feed adapter (60-min cache)
│   ├── intel471.py        Intel 471 Titan indicators-stream adapter (60-min cache)
│   ├── censys.py          Censys Search v2 hosts adapter (60-min cache)
│   ├── urlhaus.py         URLhaus malware-URL feed (abuse.ch; Auth-Key REQUIRED)
│   ├── feodo.py           Feodo Tracker botnet C2 IPs (abuse.ch; key optional)
│   ├── pulsedive.py       Pulsedive Explore — ONE request per fetch (50/day free tier)
│   ├── threatfox.py       ThreatFox JSON IOC API (abuse.ch; key required, 15-min cache)
│   ├── openphish.py       OpenPhish Community phishing URLs (no key, 12-hr cache)
│   ├── virustotal.py      VirusTotal per-indicator ENRICHMENT — not a feed (#203)
│   ├── epss.py            EPSS per-CVE exploitation probability (no key, batched 100)
│   ├── osv.py             OSV.dev per-CVE affected packages + fixes (no key)
│   ├── cisa_kev.py        CISA KEV catalog adapter (public JSON, no key, 6-hr cache)
│   ├── nvd.py             NIST NVD 2.0 CVE adapter (key optional, 60-min cache)
│   └── vulncheck.py       VulnCheck KEV CVE adapter (key required)
├── fanout.py              fetch_all_iocs: concurrent multi-source IOC merge + dedup
├── vulns.py               CVE-keyed vuln path: finalize_vulns + fetch_all_cves fan-out
├── resilience.py          CircuitBreaker + retry_with_backoff + guarded_fetch
├── netpolicy.py           Per-adapter egress allowlist (httpx request hook)
├── sanitize.py            Strip control/zero-width/bidi + cap feed free-text
├── indicator_values.py    Semantic indicator validation
├── provenance.py          Source evidence and TLP merging
├── secret_fields.py       Shared credential header inventory
├── feed_status.py         Integration status independent of access
├── feed_status.json       Per-feed status registry (read by the module above)
├── normalize.py           Sanitize + schema validation + dedup (finalize_iocs)
├── ioc_network.schema.json  Packaged ioc_network schema (parity with the published one is tested)
├── stix_patterns.py       STIX pattern parsing (ANY.RUN TAXII objects)
└── audit.py               Structured logging with secret redaction
scripts/
├── prefetch_threatfox.py  Bounded credential-isolated ThreatFox-only producer
├── prefetch_feeds.py      The report path's fixed fetcher — holds every credential,
│                          runs the fan-outs, calls the three enrichments
├── digest_feeds.py        Counts what feed-data.json holds (per source, dates, tags, corroboration)
│                          for the report agent, which has no shell; counts and chooses nothing
├── prefetch_daily_feeds.py  Bounded daily collection-only wrapper
├── lock_requirements.py   Rewrites requirements-locked.txt from constraints-dev.txt; run by hand
└── record_cassettes.py    Records real feed responses for offline replay (#105)
tests/
├── test_qfeeds.py         Q-Feeds adapter tests (pytest-httpx, no live calls)
├── test_abuseipdb.py      AbuseIPDB adapter tests
├── test_virustotal.py     VirusTotal enrichment tests
├── test_otx.py            OTX adapter tests
├── test_shodan.py         Shodan adapter tests (incl. key-never-logged regression)
├── test_greynoise.py      GreyNoise adapter tests
├── test_threatfox.py      ThreatFox adapter tests
├── test_abusech.py        URLhaus / Feodo / ThreatFox: the shared Auth-Key
├── test_openphish.py      OpenPhish adapter tests (incl. the redirect allowlist pin)
├── test_pulsedive.py      Pulsedive adapter tests (incl. the 429 quota diagnosis)
├── test_epss.py           EPSS enrichment tests
├── test_osv.py            OSV enrichment tests (incl. alias-following)
├── test_anyrun.py         ANY.RUN adapter tests
├── test_intel471.py       Intel 471 adapter tests
├── test_censys.py         Censys adapter tests
├── test_cisa_kev.py       CISA KEV adapter tests
├── test_nvd.py            NVD adapter tests (incl. optional-key + provider-outage paths)
├── test_vulncheck.py      VulnCheck KEV adapter tests
├── test_vulns.py          Vuln pipeline: validate / sanitize / dedup / fan-out tests
├── test_custom_feeds.py   The operator's own APIs: settings rules, key safety, paging, mapping, tools, setup command
├── test_window_cache.py   Every feed answers for the time range asked for, or says it did not
├── test_stix_patterns.py  STIX pattern extractor tests
├── test_fanout.py         Fan-out merge / dedup / degrade tests (fake adapters)
├── test_resilience.py     Circuit breaker + backoff retry tests
├── test_integration.py    Real adapter -> fan-out -> guarded_fetch -> breaker (end-to-end)
├── test_server_smoke.py   Server wiring: IOC + CVE tools registered, sources degrade gracefully
├── test_server_success_paths.py  Tool success paths with mocked upstreams
├── test_server_enrichment_degrade.py  Enrichment tools (VirusTotal/EPSS/OSV) degrade + caller-error paths
├── test_government_coverage.py Per-publisher discovery and evidence receipt gates
├── test_daily_threatfox_input.py Daily artifact freshness, provenance and source attribution gates; producer bounds and one-retry rule; refresh helper
├── test_docs_consistency.py  Docs-as-code: env vars, Vault paths, tool parity, counts, file trees
├── test_cassette_playback.py  Adapters replayed against recorded real responses (#105)
├── test_vcr_harness.py    Cassette scrubbing + size-ceiling guards
├── test_empty_parse_guards.py  guard_parsed coverage across every adapter (#106)
├── test_pipeline_duplication.py  #84 trip-wire: IOC/CVE pipelines must not diverge
├── test_prefetch_feeds.py Report-path fetcher: credential refusal, EPSS, OSV + VirusTotal wiring
├── test_daily_feed_handoff.py  Daily artifact provenance, coverage and isolation
├── test_consume_private_daily_feeds.py  Private companion artifact verifier: repository/run binding, visibility, digest, traversal, freshness
├── test_live_feeds.py     Live endpoint checks (pytest -m live; deselected by default)
├── test_misp_zmq.py       MISP ZeroMQ subscriber tests
├── test_executive_render.py  Executive HTML renderer tests
├── test_entrypoint.py     Entry-point tests (the __main__ module); a module planted in the folder
│                          a launch starts in is not what runs, PYTHONPATH set or not; no document shows a
│                          launch without -P and -E, or registers a relative interpreter path
├── test_credential_hygiene.py  A key with stray white space or a line break reaches no result, log or artifact
├── test_upstream_text.py  Text a feed sends never becomes an error message or a note
├── test_enrichment_bounds.py  EPSS, OSV and VirusTotal output is cleaned and bounded; identifiers are checked
├── test_resource_bounds.py  Response size, merge cost, caches, paging and tool deadlines are bounded
├── test_locked_requirements.py  requirements-locked.txt matches constraints-dev.txt; every workflow installs by digest
├── test_agent_tools.py    The report agent's two programs are held to their digests, and the record fits the pinned action
├── test_agent_isolation.py  scripts/check_agent_isolation.py refuses each way of handing the report agent a feed credential
├── test_digest_feeds.py   The digest's counts are exact, and a tally that is cut short says so
├── test_audit.py          Audit logging + secret redaction tests
├── test_sanitize.py       Feed-data sanitization tests
├── test_netpolicy.py      Egress allowlist tests (incl. mock-transport e2e)
├── test_protocol_credentials.py  gRPC/MQTT/WS/GraphQL credential bundle tests
├── test_protocol_adapter.py      ProtocolAdapter base + fan-out integration tests
├── test_review_regressions.py  Cross-cutting retrospective regression tests
├── test_normalize.py      Normaliser / validator tests
├── test_vault.py          Vault provider + factory tests (hvac mocked)
├── test_report_render.py    markdown -> HTML renderer: allowlist safety over parsed output, hostile fixture, frozen corpus
├── test_report_workflow.py  scheduled-report.yml: total-outage rule lives in prefetch; the agent's job never re-fetches
├── vcr_config.py          Cassette recorder/replayer config: credential scrubbing, clock-free request matching
└── cassettes/             Recorded feed responses replayed offline (#105); see its README
```

## Relationship to threat-intel

This package provides the **runtime and live data**. [`kj299/threat-intel`](https://github.com/kj299/threat-intel) provides the **prompt and schema**. The AI assistant uses both together: the skill structures the report; this server supplies current IOCs from subscribed feeds.

Schema contract: `ioc_network` objects from this server validate against the definition in [`skills/cyber-threat-intel/schemas/output.schema.json`](https://github.com/kj299/threat-intel/blob/main/skills/cyber-threat-intel/schemas/output.schema.json); some carry extra keys (`source_evidence`, `port`, and `source_evidence_omitted` when a merged record's evidence stopped at its limit; a merged CVE record carries `cwes_omitted` and `references_omitted` the same way).

## Rendering a markdown report

The skill and the weekly workflow emit a markdown report. To view it as one
self-contained HTML page (needs
`pip install -e ".[report]" -c constraints-dev.txt`, run in `mcp/`):

```bash
python -P -E -m threat_intel_mcp.render 2026-10-28-threat-intel.md -o report.html
```

The report text derives from untrusted feeds, so the renderer treats it as
data: raw HTML is escaped, images are dropped, only `http(s)`, `mailto` and
in-page links survive (each shows its real destination host; a web address with no host is not written as a link), and a CSP forbids
scripts and network access. `--format auto` picks the renderer by suffix
(`.md` here, `.json` below).

## Rendering an executive overview

The skill emits markdown plus structured `risk_dashboard` / `financial_impact` /
`investment_recommendations` data. To render that data as the visual dashboard
the `enterprise_executive` persona advertises (issue #110):

```bash
python -P -E -m threat_intel_mcp.render report.json -o overview.html
```

One self-contained landscape page — no external stylesheet, script, font or
image, so it survives being emailed and opened offline. It carries the same Content-Security-Policy as the report page (nothing from the network, inline styles only) and sends no referrer: every value is escaped on its way in, and the policy is what still holds if one ever is not.

**This is not an MCP tool, deliberately.** The server's tool surface is the
*feed* contract: every tool there is mirrored in both skill files and asserted
by the skill↔server parity test (#79). Rendering is a local transform of data
the caller already holds, so putting it on that surface would widen a contract
that exists to stop the skill calling functions that don't exist.

Three design decisions are enforced by tests, because a dashboard makes
modelled numbers look measured:

- **Sequential single-hue ramp for risk, not red/amber/green.** Status hues are
  non-monotonic in greyscale luminance — `warning` (0.522) is *lighter* than
  both `good` (0.263) and `serious` (0.348) — so a printed traffic-light
  dashboard shows "low" and "high" as near-identical greys. The ramp darkens
  monotonically with severity (0.448 → 0.080), so paper agrees with screen.
- **Never colour alone.** Every score carries its numeral and band word; every
  trend carries an arrow *and* the word. Trend is not colour-coded at all, since
  risk level and direction of travel are separate axes.
- **Provenance at the point of display.** Modelled figures carry a `MODELLED`
  chip inside the tile, not in a footnote; an absent coverage badge renders as
  `COVERAGE NOT REPORTED`; an empty category set renders as an explicit absence
  rather than a reassuring green (R3/R4, the same principle as #106).

## MISP ZeroMQ (first protocol feed)

Issue #162. The first concrete `ProtocolAdapter` — `ProtocolAdapter` previously
had no live subclass, and a base class with no implementation is a design sketch.

```python
from threat_intel_mcp.transports.misp_zmq import MISPZMQAdapter

adapter = MISPZMQAdapter(endpoint="tcp://your-misp-host:50000", window_seconds=5.0)
result = await adapter.fetch(time_range="7d")
```

Install the extra, in `mcp/`: `pip install -e ".[zmq]" -c constraints-dev.txt`.

**This adapter uses no credentials.** MISP's ZeroMQ publisher asks for none unless
a user name is set (`ZeroMQ_username` and `ZeroMQ_password`, in MISP 2.4 and 2.5).
With one set it refuses this adapter, which reads nothing and says so in
`partial_failure`. Those credentials are not sent encrypted, so keep the channel on
a private network either way. The adapter therefore exercises **none** of
the credential bundles in `vault/protocols.py`. A working ZeroMQ adapter is not
evidence that the protocol credential path works; that stays unexercised until a
feed with real auth appears.

Three details worth knowing, each read from MISP's own source rather than assumed:

- **Framing is a single frame**, topic and JSON separated by the *first* space
  (`MISP/tools/misp-zmq/sub.py`). A multipart reader — the natural guess — gets
  nothing. Same class of error as the ThreatFox comma-then-space dialect (#100).
- **`to_ids` is a string** `"1"`/`"0"`, and it is MISP's own flag for "actionable
  for detection". A truthiness check treats `"0"` as True and emits every piece
  of context as a blockable indicator.
- **`misp_json_self` is a keep-alive**, published when MISP has had nothing else to
  publish for ten seconds. It carries no indicators but
  distinguishes "connected, quiet" from "never connected" when
  `window_seconds` is at least 30 (at the default 5 both return nothing) — the transport-level
  form of the empty-parse distinction in #106.

**No endpoint is committed.** MISP's own default is `tcp://127.0.0.1:50000`, but
baking that in would be a guess about someone else's deployment.

**Bounded window, not a background subscriber.** Each `fetch` collects for
`window_seconds` and returns what arrived, so messages published *between* calls
are missed. A background subscriber draining into a buffer would capture
everything at the cost of this server's first long-lived task; that is a
deliberate follow-up, not an oversight.

**Bounded intake.** Nothing proves to the adapter who is at the other end, so whoever is there is the feed, and each limit in `misp_zmq.py` is a limit on what that end can make this process hold: the socket refuses a frame over `MAX_FRAME_BYTES` and holds at most `MAX_QUEUED_FRAMES` for the reader, and a window keeps at most `MAX_RECORDS` records or `MAX_HELD_BYTES` of them. A window that stops at a limit, or whose connection the socket closed and did not reopen, says so in `partial_failure`. An attribute whose value is too long yields no indicator: a clipped value is another indicator (R3).

## Daily ThreatFox producer

The [`threatfox-prefetch` workflow](../.github/workflows/threatfox-prefetch.yml) uses `scripts/prefetch_threatfox.py` for one bounded, credential-isolated collection — at most one retry, on `httpx.RemoteProtocolError` only, after a 0.25–0.5 s backoff, with both attempts inside the same 90-second deadline (`attempt_count` in the packet is metadata, not a coverage upgrade; authentication, HTTP-status and schema failures are not retried) — and a scanned artifact of at most 1 MiB. It has no model or email step and has run on its daily schedule from `main` since #251. The read-only daily consumer contract is described in the [report runbook](../docs/report-runbook.md#durable-read-only-daily-handoff).

## Repository scripts outside this package

Government advisory discovery uses `scripts/government_coverage.py` at the repository root: a credential-free plan and receipt validator, not an MCP adapter or automatic fetcher. It distinguishes CISA Advisories from KEV, requires a separate CERT-EU receipt and scoped high-impact CVE checks, and emits gaps without blocking delivery. See the skill government-advisory reference for caller adoption and freshness limits.

Government receipt window eligibility distinguishes original publication from independently evidenced material updates; `verified_current_items` preserves both timelines and their selected basis.

Government receipt acquisition freshness uses explicit `research_as_of` (legacy default: `window_end`); publication/update eligibility stays in the fixed intelligence window. Output preserves invalid attempts and flags post-window retrieval. ThreatFox gates are unchanged.

## All-feed daily handoff (manual dispatch only)

`mcp/scripts/prefetch_daily_feeds.py` reuses the fixed collectors in the manual-only,
credential-isolated `daily-feeds-prefetch.yml`; `scripts/consume_daily_feeds.py` validates the
`daily-feed-data` artifact and `scripts/daily_source_roster.py` emits every matrix source as an unattempted receipt.
See the [daily briefing manifest](../docs/daily-briefing-manifest.md) for limits, adoption and gaps.
The workflow is on `main` but has no schedule, and it delivers no report.


