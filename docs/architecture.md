# Architecture: Intelligence Feed Data Flow

This diagram shows how the threat-intel skill, the MCP server, and external intelligence
feeds interact to produce a live-sourced threat intelligence report.

```mermaid
flowchart TD
    subgraph CC["Claude Code"]
        User["User\n/cyber-threat-intel"]
        Skill["Skill\nskills/cyber-threat-intel/SKILL.md"]
        Output["Output\nValidated against\noutput.schema.json"]
        Render["render/executive.py + render/report.py\npython -P -E -m threat_intel_mcp.render\nexecutive_overview: attached | separate\nself-contained HTML — NOT an MCP tool"]
    end
    subgraph GHA["GitHub Actions — scheduled-report.yml"]
        Prefetch["scheduled-report.yml : job 1 of 3\nprefetch — HOLDS the feed credentials\nfixed scripts, no agent\nmcp/scripts/prefetch_feeds.py\n+ digest_feeds.py (counts, chooses nothing)\n→ feed-data artifact:\nfeed-data.json + feed-digest.json"]
        Sched["scheduled-report.yml : job 2 of 3\ngenerate — the agent. NO feed credentials,\nno MCP server; five file tools, no shell, no web.\nBun + Claude Code held to recorded digests.\nReads feed-data.json + feed-digest.json\nreport → report-output/ (gitignored)\n→ threat-intel-report artifact (30d) — never reports/"]
        VerifyJob["scheduled-report.yml : job 3 of 3\nverify — no agent, no credential,\nits own checkout. Downloads the artifact\n→ run summary + job log\nthen evals/run.py --files"]
    end
    subgraph Verify["Offline verification (no live network in CI)"]
        Reports["reports/\nFROZEN corpus of 11\n(count pinned by CI)"]
        Evals["evals/\ninvariants.py — R1-R6 over real output\nrun.py --corpus (PR-gated)\nrun.py --scenario (model call)"]
        Cassettes["mcp/tests/cassettes/ (vcrpy)\nbytes the feeds actually sent\nreplayed offline, record_mode=none\nRecorded for 15 of 19 adapters"]
    end

    subgraph MCP["threat-intel-mcp (stdio transport)"]
        Server["MCP Server\nserver.py\nIOC tools: qfeeds_fetch_iocs\n       abuseipdb_fetch_blocklist\n       otx_fetch_iocs\n       shodan_fetch_iocs\n       greynoise_fetch_iocs\n       anyrun_fetch_iocs\n       intel471_fetch_iocs\n       censys_fetch_iocs\n       threatfox_fetch_iocs\n       openphish_fetch_iocs\n       urlhaus_fetch_iocs\n       feodo_fetch_iocs\n       pulsedive_fetch_iocs\n       fetch_all_iocs\nCVE tools: cisa_kev_fetch_cves\n       nvd_fetch_cves\n       vulncheck_fetch_cves\n       fetch_all_cves\nEnrichment: virustotal_enrich_iocs\n       epss_enrich_cves\n       osv_enrich_cves\nYour own APIs: custom_fetch_feed\n       custom_enrich_indicators\nDiscovery: list_available_feeds"]

        FanOut["fetch_all_iocs fan-out\nfanout.py\nasyncio.gather over all sources\nmerge + cross-source dedup"]
        VulnFanOut["fetch_all_cves fan-out\nvulns.py\nfan_out_vulns over CVE sources\nmerge + dedup by CVE ID"]
        Resilience["resilience.py\nguarded_fetch per source\nCircuitBreaker + backoff retry"]

        subgraph Cred["CredentialProvider"]
            EnvCred["Phase 1: EnvCredentialProvider\nreads QFEEDS_API_KEY\nreads ABUSEIPDB_API_KEY\nreads VIRUSTOTAL_API_KEY\nreads OTX_API_KEY\nreads SHODAN_API_KEY\nreads GREYNOISE_API_KEY\nreads ANYRUN_API_KEY\nreads INTEL471_* / CENSYS_*\nreads NVD_API_KEY (optional)\nreads VULNCHECK_API_KEY\nreads ABUSECH_AUTH_KEY (3 adapters)\nreads PULSEDIVE_API_KEY\nreads CUSTOM_* (your own APIs)"]
            VaultCred["Phase 2: VaultCredentialProvider\nreads from HashiCorp Vault"]
        end

        subgraph Adapters["Adapters"]
            QFeeds["QFeedsAdapter\nadapters/qfeeds.py\nHTTP Basic auth\n20-min cache"]
            AbuseIPDB["AbuseIPDBAdapter\nadapters/abuseipdb.py\nHeader Key auth\n60-min cache"]
            VT["VirusTotalAdapter\nadapters/virustotal.py\nENRICHMENT, not a feed\nx-apikey header\n15-min cache\n15s rate limit"]
            OTX["OTXAdapter\nadapters/otx.py\nX-OTX-API-KEY header\n60-min cache"]
            Shodan["ShodanAdapter\nadapters/shodan.py\nkey query param (log-redacted)\n60-min cache"]
            GreyNoise["GreyNoiseAdapter\nadapters/greynoise.py\nkey header\nGNQL classification:malicious\n60-min cache"]
            ThreatFox["ThreatFoxAdapter\nadapters/threatfox.py\nJSON API · Auth-Key required\n15-min cache"]
            URLhaus["URLhausAdapter\nadapters/urlhaus.py\nAuth-Key REQUIRED\n15-min cache"]
            Feodo["FeodoTrackerAdapter\nadapters/feodo.py\nbotnet C2 IPs · Auth-Key optional\n15-min cache"]
            Pulsedive["PulsediveAdapter\nadapters/pulsedive.py\nkey in query param\nONE request/fetch (50/day)\n60-min cache"]
            OpenPhish["OpenPhishAdapter\nadapters/openphish.py\npublic text (no key)\n12-hour cache"]
            EPSS["EPSSAdapter\nadapters/epss.py\nCVE ENRICHMENT, no key\nbatched 100/request\n60-min cache"]
            OSV["OSVAdapter\nadapters/osv.py\nCVE ENRICHMENT, no key\n60-min cache"]
            AnyRun["AnyRunAdapter\nadapters/anyrun.py\nTAXII2 STIX\n60-min cache"]
            Intel471["Intel471Adapter\nadapters/intel471.py\nHTTP Basic\nindicators/stream\n60-min cache"]
            Censys["CensysAdapter\nadapters/censys.py\nHTTP Basic\nhosts/search labels:malware\n60-min cache"]
            MISPZMQ["MISPZMQAdapter\ntransports/misp_zmq.py\nfirst concrete ProtocolAdapter\nzmq.SUB · sends NO credential\nbounded collection window"]
        end
        GuardParsed["adapters/base.py\nguard_parsed\nitems present, none understood\n→ UpstreamFormatError (degrade + retry)\nnothing present → honest 0"]

        subgraph VulnAdapters["CVE Adapters (Tier 1)"]
            CISAKEV["CISAKEVAdapter\nadapters/cisa_kev.py\npublic JSON (no key)\nexploit_status=known_exploited\n6-hr cache"]
            NVD["NVDAdapter\nadapters/nvd.py\napiKey header (OPTIONAL)\nNVD 2.0 lastMod window\n60-min cache"]
            VulnCheck["VulnCheckAdapter\nadapters/vulncheck.py\nBearer token (REQUIRED)\nvulncheck-kev index · paginated\n6-hr cache"]
        end

        Normalize["normalize.py\nfinalize_iocs:\nsanitize + validate + dedupe\nioc_network schema"]
        VulnNormalize["vulns.py\nfinalize_vulns:\nsanitize + validate + dedupe\nCVE-keyed vuln record schema"]
        FetchResult["FetchResult\niocs · source · tier\nrecord_count · retrieved_at\nfeed_types_fetched · partial_failure"]
        VulnFetchResult["VulnFetchResult\nvulns · source · tier\nrecord_count · retrieved_at"]
    end

    subgraph Ext["External Feeds"]
        QFeedsAPI["Q-Feeds API\nhttps://api.qfeeds.com/api\npaginated · malware_ip · malware_domains"]
        AbuseIPDB_API["AbuseIPDB API\nhttps://api.abuseipdb.com/api/v2/blacklist\nsingle request · up to 10,000 IPs"]
        VT_API["VirusTotal API v3\nhttps://www.virustotal.com/api/v3\nGET /ip_addresses/{ip} · /domains/{d}\nper-indicator lookup (the bulk feeds\npath was removed in #203 — it 404d)"]
        OTX_API["AlienVault OTX API\nhttps://otx.alienvault.com/api/v1\nGET /pulses/subscribed · paginated"]
        Shodan_API["Shodan API\nhttps://api.shodan.io\nGET /shodan/host/search · category:malware · paginated"]
        GreyNoise_API["GreyNoise API\nhttps://api.greynoise.io\nGET /v3/gnql · classification:malicious · scroll paginated"]
        ThreatFox_API["ThreatFox feed\nhttps://threatfox-api.abuse.ch/api/v1/\nauthenticated JSON API"]
        URLhaus_API["URLhaus API v1\nhttps://urlhaus-api.abuse.ch/v1\nGET /urls/recent/ · Auth-Key"]
        Feodo_API["Feodo Tracker blocklist\nhttps://feodotracker.abuse.ch\nGET /downloads/ipblocklist.json"]
        Pulsedive_API["Pulsedive Explore\nhttps://pulsedive.com/api\nGET /explore.php?q=..&key=.."]
        OpenPhish_API["OpenPhish Community feed\nhttps://openphish.com/feed.txt\n(redirects to raw.githubusercontent.com)\npublic text · 300 URLs · 12h refresh"]
        EPSS_API["FIRST.org EPSS API\nhttps://api.first.org/data/v1/epss\nGET ?cve=a,b,c · no auth"]
        OSV_API["OSV.dev API\nhttps://api.osv.dev/v1\nGET /vulns/{id} · no auth"]
        AnyRun_API["ANY.RUN API\nhttps://api.any.run/v1\nGET /feeds/taxii2/... · STIX"]
        Intel471_API["Intel 471 API\nhttps://api.intel471.com/v1\nGET /indicators/stream · cursor"]
        Censys_API["Censys API v2 (deprecation announced)\nhttps://search.censys.io/api/v2\nGET /hosts/search · labels:malware"]
        CISAKEV_API["CISA KEV catalog\nhttps://www.cisa.gov/sites/default/files/feeds/\nknown_exploited_vulnerabilities.json\npublic JSON · fallback: cisagov/kev-data\non raw.githubusercontent.com"]
        NVD_API["NIST NVD API 2.0\nhttps://services.nvd.nist.gov/rest/json/cves/2.0\nlastModStartDate/EndDate · paginated"]
        VulnCheck_API["VulnCheck API v3\nhttps://api.vulncheck.com/v3\nGET /index/vulncheck-kev · paginated"]
        MISP_EP["MISP ZeroMQ pub-sub\noperator-supplied tcp:// endpoint\nmisp_json · misp_json_attribute\nmisp_json_self keep-alive (after 10 s idle)"]
    end

    User -->|"invokes skill"| Skill
    Skill -->|"calls MCP tool"| Server
    Server -->|"fetch_all_iocs"| FanOut
    Server -->|"fetch_all_cves"| VulnFanOut
    FanOut -->|"concurrent per-source call"| Resilience
    VulnFanOut -->|"concurrent per-source call"| Resilience
    Resilience -->|"guarded_fetch"| QFeeds
    Resilience -->|"guarded_fetch"| AbuseIPDB
    Server -->|"virustotal_enrich_iocs\n(enrichment, not in the fan-out)"| VT
    Server -->|"epss_enrich_cves"| EPSS
    Server -->|"osv_enrich_cves"| OSV
    Resilience -->|"guarded_fetch"| OTX
    Resilience -->|"guarded_fetch"| Shodan
    Resilience -->|"guarded_fetch"| GreyNoise
    Resilience -->|"guarded_fetch"| ThreatFox
    Resilience -->|"guarded_fetch"| OpenPhish
    Resilience -->|"guarded_fetch"| URLhaus
    Resilience -->|"guarded_fetch"| Feodo
    Resilience -->|"guarded_fetch"| Pulsedive
    Resilience -->|"guarded_fetch"| AnyRun
    Resilience -->|"guarded_fetch"| Intel471
    Resilience -->|"guarded_fetch"| Censys
    Resilience -->|"guarded_fetch"| CISAKEV
    Resilience -->|"guarded_fetch"| NVD
    Resilience -->|"guarded_fetch"| VulnCheck
    FanOut -->|"merged + deduped IOCs\npartial/open-circuit -> coverage_ledger"| Server
    VulnFanOut -->|"merged + deduped CVEs\npartial/open-circuit -> coverage_ledger"| Server
    Server --> EnvCred
    Server -.->|"Phase 2"| VaultCred
    EnvCred -->|"api_key"| QFeeds
    EnvCred -->|"api_key"| AbuseIPDB
    EnvCred -->|"api_key"| VT
    EnvCred -->|"api_key"| OTX
    EnvCred -->|"api_key"| Shodan
    EnvCred -->|"api_key"| GreyNoise
    EnvCred -->|"api_key"| AnyRun
    EnvCred -->|"email + api_key"| Intel471
    EnvCred -->|"api_id + api_secret"| Censys
    EnvCred -.->|"api_key (optional)"| NVD
    EnvCred -->|"api_key"| VulnCheck
    EnvCred -->|"auth_key"| URLhaus
    EnvCred -->|"auth_key"| ThreatFox
    EnvCred -.->|"auth_key (optional)"| Feodo
    EnvCred -->|"api_key"| Pulsedive
    VaultCred -.->|"api_key (Phase 2)"| QFeeds
    VaultCred -.->|"api_key (Phase 2)"| AbuseIPDB
    VaultCred -.->|"api_key (Phase 2)"| VT
    VaultCred -.->|"api_key (Phase 2)"| OTX
    VaultCred -.->|"api_key (Phase 2)"| Shodan
    VaultCred -.->|"api_key (Phase 2)"| GreyNoise
    VaultCred -.->|"api_key (Phase 2)"| AnyRun
    VaultCred -.->|"email + api_key (Phase 2)"| Intel471
    VaultCred -.->|"api_id + api_secret (Phase 2)"| Censys
    VaultCred -.->|"api_key (Phase 2, optional)"| NVD
    VaultCred -.->|"api_key (Phase 2)"| VulnCheck
    VaultCred -.->|"auth_key (Phase 2)"| URLhaus
    VaultCred -.->|"auth_key (Phase 2)"| ThreatFox
    VaultCred -.->|"auth_key (Phase 2, optional)"| Feodo
    VaultCred -.->|"api_key (Phase 2)"| Pulsedive
    QFeeds -->|"GET /api?feed_type=..&page=N"| QFeedsAPI
    QFeedsAPI -->|"plain-text indicators"| QFeeds
    AbuseIPDB -->|"GET /blacklist?confidenceMinimum=90"| AbuseIPDB_API
    AbuseIPDB_API -->|"JSON IP entries"| AbuseIPDB
    VT -->|"GET /ip_addresses/{ip} · /domains/{d}"| VT_API
    VT_API -->|"last_analysis_stats per indicator"| VT
    OTX -->|"GET /pulses/subscribed?modified_since=.."| OTX_API
    OTX_API -->|"JSON pulses + indicators"| OTX
    Shodan -->|"GET /shodan/host/search?query=category:malware"| Shodan_API
    Shodan_API -->|"JSON matches"| Shodan
    GreyNoise -->|"GET /v3/gnql?query=classification:malicious"| GreyNoise_API
    GreyNoise_API -->|"JSON data records"| GreyNoise
    ThreatFox -->|"POST /api/v1/ get_iocs (Auth-Key required)"| ThreatFox_API
    ThreatFox_API -->|"JSON IOC records"| ThreatFox
    OpenPhish -->|"GET /feed.txt (no auth)"| OpenPhish_API
    OpenPhish_API -->|"one URL per line"| OpenPhish
    URLhaus -->|"GET /urls/recent/ (Auth-Key)"| URLhaus_API
    URLhaus_API -->|"JSON urls[]"| URLhaus
    Feodo -->|"GET /downloads/ipblocklist.json"| Feodo_API
    Feodo_API -->|"JSON C2 array"| Feodo
    Pulsedive -->|"GET /explore.php (one page)"| Pulsedive_API
    Pulsedive_API -->|"JSON results[]"| Pulsedive
    EPSS -->|"GET ?cve=... (no auth)"| EPSS_API
    EPSS_API -->|"data[] cve · epss · percentile"| EPSS
    OSV -->|"GET /vulns/{cve} (no auth)"| OSV_API
    OSV_API -->|"OSV record · affected[] · fixed"| OSV
    AnyRun -->|"GET /feeds/taxii2/.../objects"| AnyRun_API
    AnyRun_API -->|"STIX objects"| AnyRun
    Intel471 -->|"GET /indicators/stream"| Intel471_API
    Intel471_API -->|"JSON indicators"| Intel471
    Censys -->|"GET /hosts/search?q=labels: malware or labels: c2"| Censys_API
    Censys_API -->|"JSON result.hits"| Censys
    CISAKEV -->|"GET known_exploited_vulnerabilities.json (no auth)"| CISAKEV_API
    CISAKEV_API -->|"JSON vulnerabilities[]"| CISAKEV
    NVD -->|"GET /cves/2.0?lastModStartDate=..&startIndex=N"| NVD_API
    NVD_API -->|"JSON vulnerabilities[]"| NVD
    VulnCheck -->|"GET /index/vulncheck-kev?page=N (Bearer)"| VulnCheck_API
    VulnCheck_API -->|"JSON data[] · _meta.total_pages"| VulnCheck
    QFeeds -->|"raw ioc_network objects"| FetchResult
    AbuseIPDB -->|"raw ioc_network objects"| FetchResult
    OTX -->|"raw ioc_network objects"| FetchResult
    Shodan -->|"raw ioc_network objects"| FetchResult
    GreyNoise -->|"raw ioc_network objects"| FetchResult
    ThreatFox -->|"raw ioc_network objects"| FetchResult
    OpenPhish -->|"raw ioc_network objects"| FetchResult
    URLhaus -->|"raw ioc_network objects"| FetchResult
    Feodo -->|"raw ioc_network objects"| FetchResult
    Pulsedive -->|"raw ioc_network objects"| FetchResult
    AnyRun -->|"raw ioc_network objects"| FetchResult
    Intel471 -->|"raw ioc_network objects"| FetchResult
    Censys -->|"raw ioc_network objects"| FetchResult
    CISAKEV -->|"raw vuln records"| VulnFetchResult
    NVD -->|"raw vuln records"| VulnFetchResult
    VulnCheck -->|"raw vuln records"| VulnFetchResult
    FetchResult -->|"finalize_iocs, run by the tool or the fan-out"| Normalize
    VulnFetchResult -->|"finalize_vulns, run by the tool or the fan-out"| VulnNormalize
    Normalize -->|"validated + deduped IOCs\n(the tool adds coverage_ledger_entry)"| Server
    VulnNormalize -->|"validated + deduped CVEs\n(the tool adds coverage_ledger_entry)"| Server
    Server -->|"FetchResult / VulnFetchResult dict"| Skill
    Skill -->|"cites each live source by name: IOC feeds · CVE feeds ·\nenrichments (VirusTotal / EPSS / OSV)\nincorporates IOCs + vulnerabilities into report"| Output
    Output -->|"validated JSON"| User
    Resilience -.->|"guarded_fetch, when an operator\nwires it in (not in any registry)"| MISPZMQ
    MISPZMQ -->|"SUBSCRIBE b'' · single frame\ntopic SPACE json"| MISP_EP
    Adapters -.->|"parse routes through\n(ThreatFox, OSV and your own\nfeeds inline the rule)"| GuardParsed
    VulnAdapters -.->|"parse routes through"| GuardParsed
    GuardParsed -->|"understood records"| FetchResult
    GuardParsed -->|"understood records"| VulnFetchResult
    Output -->|"same validated object,\nnever a second document"| Render
    Prefetch -.->|"feed-data.json artifact\n(data only, no credential)"| Sched
    Sched -.->|"invokes the skill\nreading the file, not fetching"| Skill
    Sched -.->|"threat-intel-report artifact\n(the report only)"| VerifyJob
    Ext -.->|"recorded once (record-cassettes workflow)"| Cassettes
    Cassettes -.->|"replayed in mcp/tests"| Adapters
    Output -.->|"11 committed, then frozen"| Reports
    Reports -->|"8 hard invariants, every PR"| Evals
```

## Component Notes

| Component | File | Role |
|-----------|------|------|
| Skill | `skills/cyber-threat-intel/SKILL.md` | Entrypoint; guides analysis workflow and report structure |
| Plugin manifest | `.claude-plugin/plugin.json` | Makes the repo installable as a Claude Code plugin — the only way a clone exposes the skill as a slash command, since a top-level `skills/` directory is not a skill-discovery location. Plugin skills resolve at `<plugin-root>/skills/<name>/SKILL.md`, matching the existing layout. Also declares the bundled `threat-intel` MCP server, launched as `python -P -E -m threat_intel_mcp`. `claude --plugin-dir .` loads it from a clone |
| Module entry point | `mcp/src/threat_intel_mcp/__main__.py` | `python -P -E -m threat_intel_mcp`, re-exporting `server:main`. Resolves through the interpreter rather than `PATH`, so the server starts where the console-script shim is installed but unreachable (Windows Store Python). `-P` keeps the working directory off the import path: without it a file or folder in a cloned repository could be imported in place of the installed package. `-E` ignores a `PYTHONPATH` whose empty part would put that directory back |
| Live feed check | `.github/workflows/live-feed-check.yml` · `mcp/tests/test_live_feeds.py` | Weekly `pytest -m live` against real endpoints — the six that run unconditionally (CISA KEV, NVD, OpenPhish, EPSS, OSV, Feodo Tracker) plus every credentialed adapter whose key is configured — asserting a non-empty parse for the unconditional feeds (the parametrised credentialed sweeps assert the call completes, since a quiet week may be 0; ThreatFox, which skips without `ABUSECH_AUTH_KEY`, still asserts non-empty, and VirusTotal asserts that one known IP resolves) **and** survival through `finalize_iocs`/`finalize_vulns`. Deselected from PR CI by `addopts = -m 'not live'`. Opens/bumps a `Live feed check failing` issue and closes it on recovery, finding it by the `live-feed-alarm` label and the workflow's own account, never by its title, which anyone can type. The issue and the run summary carry each test's id and the type of its error, never the error's message, which can hold the request address and so a key |
| Secret scan | `.github/workflows/secret-scan.yml` · `.gitleaks.toml` | gitleaks (pinned, checksum-verified) over the commits a PR adds and over each push to `main`; a dispatch scans full history. The rule file extends the defaults with the shapes generic rules miss: a recorded header whose value sits on the line below its name, and the abuse.ch, AbuseIPDB, Vault and VulnCheck key formats. Not a replacement for GitHub secret scanning and push protection (#164) |
| Local CI runner | `scripts/validate.py` | Runs the `validate` job's steps on this machine |
| Locked installs | `mcp/requirements-locked.txt` · `mcp/scripts/lock_requirements.py` · `mcp/tests/test_locked_requirements.py` | Every workflow installs with `python -m pip install --require-hashes --no-deps --only-binary :all: -r mcp/requirements-locked.txt` and then `python -m pip install --no-deps --no-build-isolation -e ./mcp`: one version of each package and of the build tool, each held to the SHA-256 of its files, because the jobs that fetch feeds run what they install beside the feed credentials. `lock_requirements.py` (standard library) writes the file from `constraints-dev.txt`; the test holds the two to each other and fails on any other install line in a workflow |
| ThreatFox refresh helper | `scripts/refresh_threatfox.py` | Maintainer-side: dispatches `threatfox-prefetch.yml` once, waits a bounded time and points at the artifact; holds no feed credential |
| Agent credential isolation | `scripts/check_agent_isolation.py` · `mcp/tests/test_agent_isolation.py` | Two `validate` steps, one line each: no job that runs the report agent reads anything from the secrets context but the model credentials or names a credential an adapter reads, and every credential an adapter reads is passed to the `prefetch` job. Reads every workflow file with PyYAML. Written inside `validate.yml` until 2027-01-01, when GitHub held that workflow's run for approval; the tests hand it one workflow file for each way round the rule, and run in the `validate` job itself (the one check the branch rule requires), with the tests of the report workflow and of the agent's programs, as well as in the MCP test legs |
| The agent's own programs | `scripts/agent_tools.py` · `scripts/agent-tools.json` · `mcp/tests/test_agent_tools.py` | The two programs the report agent runs on, Bun and Claude Code, which the pinned action would otherwise download unchecked. `generate` starts `fetch`, which compares each with its SHA-256 before it is put in place, and hands both to the action. `lock` rewrites the record when the action's commit moves, from the lists the two publishers sign; a test fails until it has been run. Standard library; `lock` needs `gpg` |
| Agent startup guard | `scripts/check_agent_startup.py` · `scripts/agent-startup-allow.json` | A `validate` step, with its own tests, that reads every tracked file and fails on one that makes an agent or editor run something unasked (session hooks, folder-open tasks, other agents' rule files, unlisted skills, scripts or MCP servers), and on any file the allow file does not list for its folder. The same script and test as in kj299/siem_fun |
| Private companion handoff | `docs/private-feed-handoff.md` · `docs/examples/private-daily-feeds-prefetch.yml` · `scripts/consume_private_daily_feeds.py` | Review draft of a private repository that collects the daily feeds, a workflow template for it, and the validator for its artifact |
| ThreatFox daily producer | `.github/workflows/threatfox-prefetch.yml` · `mcp/scripts/prefetch_threatfox.py` | Scheduled 06:40 America/New_York and on dispatch. One job, no agent, holding only `ABUSECH_AUTH_KEY`: one 24h collection with a shared 90-second cap, credential scan, 1 MiB ceiling with a labeled partial whole-record prefix on overflow, `threatfox-feed-data` artifact retained one day |
| All-feed daily producer | `.github/workflows/daily-feeds-prefetch.yml` · `mcp/scripts/prefetch_daily_feeds.py` | **Manual dispatch only**, refused off `main`. One job, no agent, holding every feed credential: one `prefetch_feeds.collect` call for 24h (VirusTotal capped at 8), output and logging suppressed so upstream error text stays out of the log, every credential value scanned for, 256 MiB ceiling with no truncated success, `daily-feed-data` artifact retained one day |
| Scheduled report | `.github/workflows/scheduled-report.yml` · `mcp/scripts/prefetch_feeds.py` · `mcp/scripts/digest_feeds.py` | Mondays 05:23 UTC and on dispatch, three jobs on three machines. `prefetch` holds every feed credential and runs fixed scripts only: the fetch, which fails the run only when every source degraded (`--require-records`), and `digest_feeds.py`, which counts what the feed file holds and chooses nothing. `generate` runs the agent with no feed credential and no MCP server; it has five file tools and no others (`--tools`), what no rule covers is denied (`--permission-mode default`), and it writes under `report-output/` only. It uploads the `threat-intel-report` artifact. `verify` holds no credential and runs no agent: from its own checkout it publishes the report to the run summary and the job log, then runs `evals/run.py --files` over it |
| Report delivery monitor | `.github/workflows/report-delivery.yml` · `scripts/check_delivery.py` | Daily 08:17 UTC and on dispatch; read-only, no feed credential. Fails unless a successful `scheduled-report.yml` run in the last ten days carries an unexpired, non-empty `threat-intel-report` artifact. Opens no issue and sends nothing. Proves delivery, not correctness |
| Report staleness alarm | `.github/workflows/report-staleness.yml` | Manual-only legacy alarm keyed on commits to `reports/`, which is a frozen corpus, so its condition is permanently true; superseded in practice by the delivery monitor above |
| MCP Server | `mcp/src/threat_intel_mcp/server.py` | `MCPServer` stdio server (mcp 2.0's successor to FastMCP); exposes IOC tools `qfeeds_fetch_iocs`, `abuseipdb_fetch_blocklist`, `otx_fetch_iocs`, `shodan_fetch_iocs`, `greynoise_fetch_iocs`, `anyrun_fetch_iocs`, `intel471_fetch_iocs`, `censys_fetch_iocs`, `threatfox_fetch_iocs`, `openphish_fetch_iocs`, `urlhaus_fetch_iocs`, `feodo_fetch_iocs`, `pulsedive_fetch_iocs`, `fetch_all_iocs`; CVE tools `cisa_kev_fetch_cves`, `nvd_fetch_cves`, `vulncheck_fetch_cves`, `fetch_all_cves`; enrichment tools `virustotal_enrich_iocs` (per-indicator, key required), `epss_enrich_cves` and `osv_enrich_cves` (per-CVE, both keyless) — none of the three part of a fan-out (#203); `custom_fetch_feed` and `custom_enrich_indicators` for the operator's own APIs, whose feeds do join the fan-outs; and `list_available_feeds`. Every tool that asks one source runs under one overall limit of 300 seconds (`_within`), the same one `guarded_fetch` gives each fan-out source, and a paced lookup gets more by what its pacing needs; past it the tool degrades like any other upstream failure |
| Fan-out | `mcp/src/threat_intel_mcp/fanout.py` | `fetch_all_iocs` backend: runs every registered IOC adapter, and the operator's own IOC feeds, concurrently via `asyncio.gather` (an unconfigured one degrades to `unverified`), validates + dedupes per source, merges into one deduplicated set, surfaces degraded sources to the Coverage Ledger |
| Vuln fan-out + pipeline | `mcp/src/threat_intel_mcp/vulns.py` | `fetch_all_cves` backend: `fan_out_vulns` over the CVE sources (same `CircuitBreaker`/`guarded_fetch` resilience), plus `finalize_vulns` = sanitize → validate against the inline CVE-keyed vuln-record schema → dedupe by CVE ID (keeps highest CVSS, folds in KEV exploit-status/due-date; the merged `cwes` and `references` stop at one row's limit, with the rest counted in `cwes_omitted` and `references_omitted`). Emits vulnerability records, not `ioc_network` |
| Resilience | `mcp/src/threat_intel_mcp/resilience.py` | `CircuitBreaker` (closed/open/half-open) + `retry_with_backoff` (exponential backoff + jitter) wrapped by `guarded_fetch`; isolates one flaky feed from the rest. Whether a failure retries / trips the breaker follows the adapter **error taxonomy** in `adapters/base.py`: `ValueError` = caller error (raised again as `CallerError`, so the client sees the message), `CredentialError`/`KeyError` = config (degrade, no retry), `AccountLimitError` = account refused (degrade, no retry), anything else incl. a malformed body = upstream (degrade, retry) |
| Your own APIs | `mcp/src/threat_intel_mcp/custom/` | Feeds and lookups an operator describes in a JSON settings file named by `THREAT_INTEL_CUSTOM_FEEDS`, which must hold the file's full path: a relative name is refused and reported, because it would be read from the folder the server was started in, and that can be a cloned repository. No code runs from it. `config.py` checks the file (a bad entry is left out and reported, the rest work), `adapter.py` is a `SourceAdapter` that joins both fan-outs beside the built-in registries plus a per-indicator lookup, and `python -P -E -m threat_intel_mcp.custom` checks and tries one. Credentials are read only under `custom_<id>`, so a file cannot reach a built-in feed's key; each client reaches its own hosts only, each on its own port, over https, with no redirects. A feed's name is compared with case ignored and runs of white space read as one, so it cannot stand in for a built-in feed's or another's. Not vetted by Source Governance, and not used by the scheduled workflows. See [add-your-own-api.md](add-your-own-api.md) |
| Protocol credentials | `mcp/src/threat_intel_mcp/vault/protocols.py` | Typed, validated credential bundles for gRPC / MQTT / WebSocket / GraphQL feeds, loaded via the same `CredentialProvider` |
| Protocol adapter base | `mcp/src/threat_intel_mcp/transports/base.py` | `ProtocolAdapter`: abstract bring-your-own-endpoint `SourceAdapter` (impl `_collect` + `_normalize`); ships **no live feed / no hardcoded endpoint**. See [protocol-adapters.md](protocol-adapters.md) |
| MISP ZeroMQ adapter | `mcp/src/threat_intel_mcp/transports/misp_zmq.py` | Issue #162, the first concrete `ProtocolAdapter`. Subscribes `zmq.SUB` for a bounded window and parses MISP's single-frame `topic SPACE json` framing (verified against `MISP/tools/misp-zmq/sub.py`, not assumed — a multipart reader gets nothing). Honours MISP's own `to_ids` flag, which is a **string** `"1"`/`"0"`: a truthiness check would treat `"0"` as True and emit every non-actionable attribute. **Sends no credentials**, so it proves the transport, not the credential path; a MISP set to ask for a user name and password (ZeroMQ PLAIN) refuses it, which `partial_failure` says. Endpoint is operator-supplied; no hostname is committed. What one window takes in is bounded, since nothing proves who is at the other end and whoever is there is the feed: the socket refuses a frame over `MAX_FRAME_BYTES` and queues at most `MAX_QUEUED_FRAMES`, only the fields `_normalize` reads are kept of an attribute, and a window cut short at `MAX_RECORDS` or `MAX_HELD_BYTES`, or by a connection the socket closed and did not reopen, says so in `partial_failure` |
| Executive renderer | `mcp/src/threat_intel_mcp/render/executive.py` | Issues #110 and #168: renders an `enterprise_executive` output as a self-contained landscape HTML page. Driven by the `executive_overview` skill input (`off` | `attached` | `separate`) — `output_format` still names the *primary* deliverable, and this is additive, so one run yields both. The overview is a **projection of the same validated output object**, never a second document, which is what stops the two artifacts disagreeing; five consistency invariants are asserted in `evals/` (`check_paired_artifacts`). The page is self-contained (no external stylesheet, script, font or image) and carries the report page's Content-Security-Policy (`default-src 'none'`, inline style only) with `no-referrer`: every value is escaped on its way in, a trend word the renderer does not know included, and the policy is what still holds if one ever is not. CLI: `python -P -E -m threat_intel_mcp.render in.json -o out.html`. **Deliberately not an MCP tool** — the tool surface is the *feed* contract, mirrored in both skill files and asserted by the skill↔server parity test (#79); rendering is a local transform of data the caller already holds. Risk bands use a sequential single-hue ramp, not red/amber/green: status hues are non-monotonic in lightness (moderate is *lighter* than low and high) and collapse in greyscale. Nothing is encoded by colour alone; modelled figures carry a `MODELLED` chip in the tile; an absent coverage badge renders as `COVERAGE NOT REPORTED` rather than defaulting |
| Report renderer | `mcp/src/threat_intel_mcp/render/report.py` | Renders a **markdown** threat-intel report (what the skill and the weekly workflow emit) as one self-contained HTML page: header block as a card with the coverage badge, contents list, tables wrapped for narrow screens, `P1`-`P5` priority labels as chips (the label text is kept, so nothing is colour-only). **The input is untrusted** -- the text derives from feeds (R6) -- so raw HTML in it is escaped (markdown-it-py with `html=False`), images are disabled outright (an `<img>` to a feed-supplied URL is a beacon), only `http(s)` links that name a host, `mailto` and in-page links survive and every one carries `rel="noopener noreferrer nofollow"` plus a `data-host` showing the real destination (punycode for IDN), and a CSP of `default-src 'none'` forbids scripts and network even if something slipped. Needs the optional `report` extra (`markdown-it-py`); without it the CLI exits 3 with the install command. CLI: `python -P -E -m threat_intel_mcp.render report.md -o report.html` (`--format auto` picks by suffix: `.md` or `.markdown` -> report, anything else including stdin -> executive; `--label` adds a label to the page header). `mcp/tests/test_report_render.py` asserts safety against an allowlist of tags, attributes and URL schemes parsed with `HTMLParser` rather than by grepping for bad strings, and renders every file in the frozen `reports/` corpus. Also **not an MCP tool** |
| Skill-output evals | `evals/` | Issue #83: the honesty half of CI. `invariants.py` asserts R1-R6 properties over a generated report — badge present and not over-claimed, Appendix A present, an explicit no-fabrication claim, no reserved-range/filler indicators, sparse reports stating sparsity in prose. `run.py --corpus` runs offline over every committed report and is PR-gated; `run.py --files PATH...` runs the same invariants over arbitrary reports (`scheduled-report.yml` does this to each fresh one); `run.py --scenario KEY` invokes the skill (model call, on demand); `run.py --list` names the scenarios. Two scenarios give the run a copy of kj299/siem_fun's behavior list with text planted in it: `planted_list.py` builds the copy at run time and listens for a planted command, and `invariants.check_planted_list` holds the report to `portable-behaviors.md`. `evidence.py` is an opt-in grounding check of a skill-output JSON against the prefetch payload. Badge checking is **directional** — over-claiming fails, under-claiming is a style note — and matching is on substance across real phrasings rather than exact labels |
| Pipeline duplication guard | `mcp/tests/test_pipeline_duplication.py` | Issue #84's acceptance criteria, made mechanical. The IOC (`fanout.py`) and CVE (`vulns.py`) pipelines are a **sanctioned pair**; a third copy of the `_SUMMARY_KEYS`/`_degraded`/`_run_source` signature fails the build with the refactor plan. Also guards the risk #84 does not name — the two copies **diverging**, since a fix landing in one and not the other is invisible while both keep passing their own tests. Compared as control-flow shape (identifiers and constants stripped), because text similarity has no usable threshold: the copies sit at 96% and a real four-line drift only reached 91.5% |
| EnvCredentialProvider | `mcp/src/threat_intel_mcp/vault/env.py` | Phase 1: reads `QFEEDS_API_KEY`, `ABUSEIPDB_API_KEY`, `VIRUSTOTAL_API_KEY`, `OTX_API_KEY`, `SHODAN_API_KEY`, `GREYNOISE_API_KEY`, `ANYRUN_API_KEY`, `INTEL471_*`, `CENSYS_*`, `VULNCHECK_API_KEY`, `ABUSECH_AUTH_KEY`, `PULSEDIVE_API_KEY`, (optional) `NVD_API_KEY`, and `CUSTOM_<ID>_*` for an API you added, from environment; a value is handed out without the white space around it (`clean_credential`), and one that still holds a line break (PEM material keeps its own), a control character other than a tab or an invisible formatting character is refused, in a message that names the variable and never the value |
| VaultCredentialProvider | `mcp/src/threat_intel_mcp/vault/` | Phase 2: reads credentials from HashiCorp Vault |
| QFeedsAdapter | `mcp/src/threat_intel_mcp/adapters/qfeeds.py` | Fetches paginated malware IP and domain feeds; 20-min in-process cache |
| AbuseIPDBAdapter | `mcp/src/threat_intel_mcp/adapters/abuseipdb.py` | Fetches IP blacklist (up to 10,000 IPs, confidenceMinimum=90); 60-min in-process cache |
| VirusTotalAdapter | `mcp/src/threat_intel_mcp/adapters/virustotal.py` | **Enrichment, not a feed** (#203): per-indicator lookup (`/ip_addresses/{ip}`, `/domains/{d}`) of indicators the caller supplies; public API key, 4/min and 500/day, hence the 15s inter-request rate limit; 15-min cache. The bulk `/feeds/...` path it once called never existed and 404'd |
| OTXAdapter | `mcp/src/threat_intel_mcp/adapters/otx.py` | Fetches subscribed OTX pulses (IPv4, IPv6, Domain, URL); 60-min in-process cache |
| ShodanAdapter | `mcp/src/threat_intel_mcp/adapters/shodan.py` | Fetches Malware Hunter C2/infrastructure detections (`category:malware`); key rides in the query string and is redacted from all logging; 60-min in-process cache |
| GreyNoiseAdapter | `mcp/src/threat_intel_mcp/adapters/greynoise.py` | Runs GNQL `classification:malicious` (`/v3/gnql`) for confirmed-malicious scanners; header `key` auth; 60-min in-process cache |
| ThreatFoxAdapter | `mcp/src/threat_intel_mcp/adapters/threatfox.py` | Recent malicious network IOCs from the authenticated abuse.ch JSON `get_iocs` API (hashes excluded; `ABUSECH_AUTH_KEY` required); 15-min cache. Provider lookback is 1–7 days by `first_seen`; wider requested windows are capped with a coverage caveat. In-band API failures and unrecognizable responses degrade rather than reporting a confident empty feed. Authenticated collection and sanitized JSON cassette playback passed on 2026-11-16 ([run](https://github.com/kj299/threat-intel/actions/runs/43839100355)) |
| AnyRunAdapter | `mcp/src/threat_intel_mcp/adapters/anyrun.py` | Fetches ANY.RUN TAXII 2.1 STIX feed (ip/domain/url collections), following `next` for up to ten pages of each; STIX patterns parsed via `stix_patterns.py`; 60-min cache |
| Intel471Adapter | `mcp/src/threat_intel_mcp/adapters/intel471.py` | Fetches Titan `indicators/stream` (HTTP Basic, cursor pagination); maps IP + URL indicators; 60-min cache |
| CensysAdapter | `mcp/src/threat_intel_mcp/adapters/censys.py` | Searches v2 hosts `labels:malware/c2` (HTTP Basic id+secret); attack-surface, action=alert; 60-min cache |
| CISAKEVAdapter | `mcp/src/threat_intel_mcp/adapters/cisa_kev.py` | Fetches the **public** CISA KEV catalog JSON (no credential), falling back to the official `cisagov/kev-data` GitHub mirror when cisa.gov is unavailable (validated, and disclosed in the result); every entry `exploit_status: known_exploited` with KEV due-date/required-action/ransomware flag; 6-hr cache |
| VulnCheckAdapter | `mcp/src/threat_intel_mcp/adapters/vulncheck.py` | Fetches the VulnCheck KEV index (Bearer token **required**; paginated `/v3/index/vulncheck-kev`); exploitation evidence beyond CISA KEV; 6-hr cache |
| NVDAdapter | `mcp/src/threat_intel_mcp/adapters/nvd.py` | Fetches NVD 2.0 recently-modified CVEs (lastMod window ≤120d, paginated) with CVSS/CWEs/references; `apiKey` header **optional** (unauthenticated at lower rate limit); 60-min cache |
| URLhausAdapter | `mcp/src/threat_intel_mcp/adapters/urlhaus.py` | abuse.ch recent malware URLs (`/v1/urls/recent/`, `Auth-Key` **required**); online URLs `block`, offline `alert`; 15-min cache |
| FeodoTrackerAdapter | `mcp/src/threat_intel_mcp/adapters/feodo.py` | abuse.ch botnet C2 blocklist (`/downloads/ipblocklist.json`; `Auth-Key` sent when configured, not required); online C2 `block`, offline `alert`; 15-min cache |
| PulsediveAdapter | `mcp/src/threat_intel_mcp/adapters/pulsedive.py` | High-risk indicators from Explore (`/api/explore.php`, key in the query string); exactly one request per fetch because of the free-tier budget; `AccountLimitError` when the account is refused; 60-min cache |
| OpenPhishAdapter | `mcp/src/threat_intel_mcp/adapters/openphish.py` | Community phishing URL feed (`openphish.com/feed.txt`, no key), following its redirect to `raw.githubusercontent.com` (both hosts allowlisted); 12-hr cache |
| EPSSAdapter | `mcp/src/threat_intel_mcp/adapters/epss.py` | **Enrichment**: FIRST EPSS exploitation probability per CVE (`api.first.org/data/v1/epss`, no key), 100 CVEs per request; 60-min cache |
| OSVAdapter | `mcp/src/threat_intel_mcp/adapters/osv.py` | **Enrichment**: OSV.dev affected packages and fixed versions per CVE (`/v1/vulns/{id}`, no key), following up to 3 aliases when the CVE record names no package; raises when every CVE 404s; 60-min cache |
| Feed cassettes | `mcp/tests/cassettes/` · `mcp/tests/vcr_config.py` · `mcp/scripts/record_cassettes.py` | Recorded real feed responses replayed offline (`record_mode="none"`), so adapter parsing is tested against captured bytes rather than authored fixtures. Recorded via the `record-cassettes` workflow (runners have the egress the dev sandbox lacks); credentials are scrubbed by `vcr_config` and the scrubbing is asserted in CI |
| Empty-parse guard | `mcp/src/threat_intel_mcp/adapters/base.py` | `guard_parsed` + `UpstreamFormatError`. Every feed adapter the server registers enforces it -- all but ThreatFox, OSV and the operator's own feeds through `guard_parsed`, those inline -- so a 200 whose body carries no recognisable records raises (degrade + retry) instead of reporting a confident `0 records`. Genuinely empty feeds and understood-but-filtered batches still return `0` |
| Response cap | `mcp/src/threat_intel_mcp/adapters/base.py` | `CappedAsyncClient` + `read_capped`. Every built-in adapter makes its client from it: an answer is read in pieces and refused with `ResponseTooLargeError` (degrade + retry) once the decoded body passes 64 MiB, and the body of a redirect is not read at all. `httpx` alone reads and decompresses a whole body before an adapter sees any of it; 398 kB of gzip from a feed became 800 MB in the process. The operator's own feeds read their answers with `read_capped` too |
| normalize.py | `mcp/src/threat_intel_mcp/normalize.py` | `finalize_iocs` = sanitize → validate against the packaged `ioc_network.schema.json` (kept in parity with the published schema by test) plus a semantic value check (`indicator_values.py`) → deduplicate by `(type, value)`, corroboration-preserving, with per-source evidence and the most restrictive TLP kept via `provenance.py`, which bounds the evidence and the tags of a merged record (`MAX_EVIDENCE`, `MAX_EVIDENCE_PER_SOURCE`, `MAX_TAGS`) and counts the evidence it leaves out in `source_evidence_omitted`; the single pipeline used by every IOC tool, the fan-out, and protocol adapters |
| Feed status | `mcp/src/threat_intel_mcp/feed_status.py` · `feed_status.json` | `annotate_discovery()` adds an `integration_status` block (verification status, last-verified date, known limitation) to every entry `list_available_feeds` returns, from the packaged JSON. Never probes an upstream; a feed missing from the JSON raises `KeyError` |
| Audit and redaction | `mcp/src/threat_intel_mcp/audit.py` · `secret_fields.py` | One structured audit entry per completed fetch; credential redaction on the HTTP-client loggers. `safe_reason` decides what a failure may say in a tool result, a log line or the prefetch artifact: the message of an exception class defined in this package, an HTTP status error's status code, and for anything else the class name alone, because a library's message quotes the key, the address or the feed's text. `secret_fields.py` is the single `SECRET_HEADERS` list shared with the cassette scrubber and recorder |
| Credential provider selection | `mcp/src/threat_intel_mcp/vault/factory.py` | `credential_provider_from_env()`: `VaultCredentialProvider` when `VAULT_ADDR` is set, otherwise `EnvCredentialProvider`; used by the server at startup |
| vulns.py | `mcp/src/threat_intel_mcp/vulns.py` | CVE-keyed vulnerability-output path: `finalize_vulns` (sanitize → validate against inline vuln-record schema → dedupe by CVE ID) + `fan_out_vulns` (resilient concurrent fan-out); the vuln counterpart to `normalize.py`/`fanout.py`. Reuses `sanitize.py` helpers |
| sanitize.py | `mcp/src/threat_intel_mcp/sanitize.py` | Strips hidden characters by Unicode category (controls, format characters such as zero-width, bidi and tag characters, private use, lone surrogates, line and paragraph separators) and the invisible ones those categories miss, named by code point, and caps lengths on feed-controlled free-text; leaves out a `corroborated-by:` tag that a feed wrote in its own row, since that tag is the server's statement that a second feed agreed; drops IOCs whose value cleans to empty (runtime R6 defence). Its `_clean_str`/`_strip_chars` helpers are reused by `vulns.py` |
| netpolicy.py | `mcp/src/threat_intel_mcp/netpolicy.py` | Per-adapter egress allowlist enforced as an httpx request hook, on every redirect hop — blocks a request before it leaves the process unless it is https and goes to an allowlisted host on that host's port (443 for a plain host name; an operator's own API on another port is allowed as a host and port pair) |
| FetchResult | `mcp/src/threat_intel_mcp/adapters/base.py` | Dataclass: `iocs`, `source`, `tier`, `record_count`, `retrieved_at`, `latency_ms`, `feed_types_fetched`, `partial_failure` (why the fetch is incomplete: failed feed types or a cap) |
| VulnFetchResult | `mcp/src/threat_intel_mcp/vulns.py` | Dataclass: `vulns`, `source`, `tier`, `record_count`, `retrieved_at`, `latency_ms`, `feed_types_fetched`, `partial_failure` (the vuln counterpart to `FetchResult`) |
| Output schema | `skills/cyber-threat-intel/schemas/output.schema.json` | JSON Schema the final report is validated against |

The credential-free daily consumer helper, [`scripts/consume_threatfox.py`](../scripts/consume_threatfox.py), validates a scanned Actions feed artifact against externally retrieved run metadata and preserves ThreatFox-specific first_seen evidence. It bounds acquisition time and reports partial or unverified coverage without changing workflows or report schedules; see the [report runbook](report-runbook.md#durable-read-only-daily-handoff).

The source-only producer [`prefetch_threatfox.py`](../mcp/scripts/prefetch_threatfox.py) keeps the existing abuse.ch key in a fixed Actions step, caps the 24h collection at 90 seconds — at most one retry, on `httpx.RemoteProtocolError` only, after a 0.25–0.5 s backoff, with both attempts inside the same 90-second deadline (`attempt_count` in the packet is metadata, not a coverage upgrade; authentication, HTTP-status and schema failures are not retried) — scans the output for credential material, and publishes `threatfox-feed-data` with source acquisition bounds. Its [schedule](../.github/workflows/threatfox-prefetch.yml) is 06:40 America/New_York and has been active on `main` since #251; it has no model or email step. A green run is not upstream success: the packet's source status is.

Government advisory discovery uses `scripts/government_coverage.py` at the repository root: a credential-free plan and receipt validator, not an MCP adapter or automatic fetcher. It distinguishes CISA Advisories from KEV, requires a separate CERT-EU receipt and scoped high-impact CVE checks, and emits gaps without blocking delivery. See the skill government-advisory reference for caller adoption and freshness limits.

Government receipt window eligibility distinguishes original publication from independently evidenced material updates; `verified_current_items` preserves both timelines and their selected basis.

Government receipt acquisition freshness uses explicit `research_as_of` (legacy default: `window_end`); publication/update eligibility stays in the fixed intelligence window. Output preserves invalid attempts and flags post-window retrieval. ThreatFox gates are unchanged.

## All-feed daily handoff (manual dispatch only)

`mcp/scripts/prefetch_daily_feeds.py` reuses the fixed collectors in the manual-only,
credential-isolated `daily-feeds-prefetch.yml`; `scripts/consume_daily_feeds.py` validates the
`daily-feed-data` artifact and returns its records as research candidates only;
`scripts/daily_source_roster.py` emits every named source in the matrix as an unattempted receipt.
See the [daily briefing manifest](daily-briefing-manifest.md) for limits, adoption and gaps.
The workflow is on `main` but has no schedule, and it delivers no report.


