# SIEM Query Authoring (Splunk SPL / Microsoft Sentinel KQL)

How to shape the **detection** and **hunting** queries a threat-intel report emits (`SKILL.md` §7 / "Hunting Queries", `output-templates.md` SOC IOC Package).

**The deliverable is always a runnable starting point — never an empty section, never a bare "needs schema."** The way to give a concrete query *and* stay honest is to lean on **normalized data models**: Splunk CIM data models, Sentinel ASIM functions, and the well-known Defender XDR tables. These run against a documented schema **without** needing the environment's raw `index`/`sourcetype`/table name — so they're concrete and copy-pasteable even when you don't know the reader's deployment. Only the *raw* index/sourcetype/table is environment-specific, and that is the one thing you never invent (the SIEM analogue of R3): leave it as a `<PLACEHOLDER>` and hand the reader a discovery query to resolve it.

## Output contract (whenever queries are built)

For every report that emits SIEM content, produce — at minimum — **one concrete SPL starter and one concrete KQL starter** relevant to the threats found, plus the discovery/coverage queries to adapt them:

- **Concrete + normalized.** Build on CIM / ASIM / Defender XDR tables so the query runs without a guessed raw dataset. Put `<ANGLE_BRACKET>` placeholders only on the genuinely environment-specific bits (a raw index, an EDR sourcetype, an IOC value to fill in).
- **Pair with a coverage check.** Follow each starter with a one-line discovery query (below) that confirms the data model/table is populated and reveals the local index — so the reader can verify and adapt rather than trust on faith.
- **Status.** `needs_validation` is the *normal* state for a normalized starter (runnable, but test before production). Use `ready` only when the user supplied real schema. Reserve `needs_schema` for the narrow case where even normalized-model coverage can't be assumed — and even then, still emit the normalized starter as the primary output.

A report that returns only discovery queries, or an empty Detection/Hunting section, is under-delivering. Give the analyst something to run today, with a clear path to harden it.

## Truth order (highest wins)

1. An internal data dictionary URL or excerpt the user supplied.
2. Explicit dataset/field names the user gave.
3. **Documented normalized schema (Splunk CIM data models; Sentinel ASIM; Defender XDR tables) — the default starting point: concrete and runnable without a raw index name.**
4. A raw vendor `sourcetype`/table — only when actually known (or mapped via the vendor cheat-sheet below); otherwise a `<PLACEHOLDER>`, never invented.
5. A discovery / coverage query — paired with the starter to confirm datasets and adapt.

Do not let a lower-priority guess override a higher-priority fact. Never assert a raw `index`/`sourcetype`/table the reader hasn't confirmed — but *do* always ship the normalized starter from level 3.

## Golden rules

- **Starter-first.** Always give a concrete normalized query as the deliverable. Discovery queries *accompany* it; they never replace it.
- **Never invent the raw index/sourcetype/table.** Normalized models sidestep this; for raw queries, use `<PLACEHOLDERS>` and a discovery query.
- **Constrain scope before logic.** Time bound + exact dataset first, then fielded predicates, then parsing, then aggregation. Filter early, parse late, aggregate last.
- **Fielded over raw.** Prefer documented field names over `rex`/raw-text scans and ad-hoc `search "string"`.
- **Every query carries provenance.** Each detection/hunt query carries `source` (the Matrix entry the logic derives from) and a `schema_dependency` note listing the datasets/fields it assumes.
- **Small results.** Project only needed columns (`| table` / `project`); stop at the smallest useful output.

## Normalized starters (concrete, runnable — copy and adapt)

Starters marked "Port of kj299/siem_fun H-AGT-NNN" come from that sibling detection pack. Its full list of behaviors (hunts, scheduled rules and WAF rules for AI-orchestrated intrusion, and kj299/Morpheus's hunts over an organization's own agents' telemetry) is published as [CSV](https://raw.githubusercontent.com/kj299/siem_fun/main/examples/agentic-ai-attacks/behaviors.csv) and [JSON](https://raw.githubusercontent.com/kj299/siem_fun/main/examples/agentic-ai-attacks/behaviors.json): each record gives the pattern in prose, the log sources it needs (named by what the log is, not by a SIEM's table), its ATT&CK IDs where it has any, and the Splunk and Sentinel versions where they exist. When the requested scope or the threats found include AI-orchestrated intrusion or the abuse of an organization's own agents, point a reader there for detection coverage beyond this report. It is a standing catalogue, not intelligence for the reporting window: a behavior from it is not a finding, it is not a source for an IOC, TTP or claim (R2, R3), and it does not count toward the coverage badge (R4). [portable-behaviors.md](portable-behaviors.md) has the rules for pointing to it and for adapting one of its records into a starter here.

These run against the normalized model without a raw index name. `summariesonly=true` assumes the CIM data model is accelerated — drop it if it isn't (or if very recent events matter). Field prefixes use the root dataset (`Processes.*`, `All_Traffic.*`).

**A missing value is not empty in a CIM data model.** A community reference generated from the JSON of Splunk's CIM app (github.com/machinedatainsights/splunk-cim-reference, the file for CIM 8.8.0, read 2026-12-12; not checked against a Splunk install) gives `Web.src`, `Web.http_user_agent` and `All_Traffic.src` as calculated fields: where the event carried no value the model holds the word `unknown` (for the two `Web` fields also where it carried `-`). A null test on such a field never fires, and every event without a source is grouped as one source named `unknown`. So where a KQL starter below leaves out an empty source with `isnotempty()`, its SPL twin leaves out the one that reads `unknown`.

### Process creation / parent-child (Execution, T1059 / T1055 / many)

```spl
| tstats summariesonly=true count from datamodel=Endpoint.Processes
  where Processes.process_name=<CHILD_PROC> Processes.parent_process_name=<PARENT_PROC>
  by Processes.dest, Processes.user, Processes.process, Processes.parent_process
| rename Processes.* AS *
```
```kql
DeviceProcessEvents
| where TimeGenerated > ago(7d)
| where FileName =~ "<CHILD_PROC>" and InitiatingProcessFileName =~ "<PARENT_PROC>"
| project TimeGenerated, DeviceName, AccountName, InitiatingProcessFileName, FileName, ProcessCommandLine
```
ASIM variant (cross-EDR): `_Im_ProcessCreate(starttime=ago(7d)) | where TargetProcessName has "<CHILD_PROC>"`.

### Network / proxy / firewall (C2, exfil, IOC IP match)

```spl
| tstats summariesonly=true count from datamodel=Network_Traffic.All_Traffic
  where All_Traffic.dest_ip IN (<IOC_IP_1>,<IOC_IP_2>)
  by All_Traffic.src, All_Traffic.dest, All_Traffic.dest_port, All_Traffic.app
| rename All_Traffic.* AS *
```
```kql
let iocs = dynamic(["<IOC_IP_1>","<IOC_IP_2>"]);
_Im_NetworkSession(starttime=ago(7d))
| where DstIpAddr in (iocs)
| project TimeGenerated, SrcIpAddr, DstIpAddr, DstPortNumber, Dvc, EventProduct
```

### Web / proxy URL or domain match

```spl
| tstats summariesonly=true count from datamodel=Web.Web
  where Web.url IN (<IOC_URL_1>,<IOC_URL_2>) OR Web.dest IN (<IOC_DOMAIN_1>)
  by Web.src, Web.user, Web.url, Web.action
| rename Web.* AS *
```
```kql
let domains = dynamic(["<IOC_DOMAIN_1>","<IOC_DOMAIN_2>"]);
_Im_WebSession(starttime=ago(7d))
| where Url has_any (domains)
| project TimeGenerated, SrcIpAddr, Url, HttpUserAgent, DstIpAddr
```

### DNS resolution (DGA / C2 domain)

```spl
| tstats summariesonly=true count from datamodel=Network_Resolution.DNS
  where DNS.query IN (<IOC_DOMAIN_1>,<IOC_DOMAIN_2>)
  by DNS.src, DNS.query, DNS.answer, DNS.record_type
| rename DNS.* AS *
```
```kql
let domains = dynamic(["<IOC_DOMAIN_1>","<IOC_DOMAIN_2>"]);
_Im_Dns(starttime=ago(7d))
| where DnsQuery has_any (domains)
| project TimeGenerated, SrcIpAddr, DnsQuery, DnsResponseName
```

### Authentication (credential attacks, T1110 / T1078)

```spl
| tstats summariesonly=true count from datamodel=Authentication.Authentication
  where Authentication.action="failure"
  by Authentication.user, Authentication.src, Authentication.app, _time span=1h
| where count > <THRESHOLD>
| rename Authentication.* AS *
```
```kql
SigninLogs
| where TimeGenerated > ago(7d)
| where ResultType != "0"
| summarize failures = count() by UserPrincipalName, IPAddress, AppDisplayName, bin(TimeGenerated, 1h)
| where failures > <THRESHOLD>
```

### File-hash match (malware delivery)

```spl
| tstats summariesonly=true count from datamodel=Endpoint.Filesystem
  where Filesystem.file_hash IN (<SHA256_1>,<SHA256_2>)
  by Filesystem.dest, Filesystem.user, Filesystem.file_name, Filesystem.file_path
| rename Filesystem.* AS *
```
```kql
let hashes = dynamic(["<SHA256_1>","<SHA256_2>"]);
DeviceFileEvents
| where TimeGenerated > ago(7d)
| where SHA256 in (hashes)
| project TimeGenerated, DeviceName, InitiatingProcessAccountName, FolderPath, SHA256
```

### Registry autorun persistence (T1547.001)

```spl
| tstats summariesonly=true count from datamodel=Endpoint.Registry
  where Registry.registry_path="*\\CurrentVersion\\Run*"
  by Registry.dest, Registry.user, Registry.registry_path, Registry.registry_value_name
| rename Registry.* AS *
```
```kql
DeviceRegistryEvents
| where TimeGenerated > ago(7d)
| where RegistryKey has @"\CurrentVersion\Run"
| project TimeGenerated, DeviceName, RegistryKey, RegistryValueName, RegistryValueData
```

### Registry autostart keys beyond Run (T1547 / T1546 / T1037.001)

The starter above reads the Run keys. Windows loads or runs code from other keys at boot, at logon and when a program starts or exits, and a registry event records the write whichever program made it: `reg add`, a PowerShell `Set-ItemProperty`, or an API call. Source: MITRE ATT&CK, whose technique pages name each key read here -- Winlogon `Notify` (T1547.004), Active Setup `StubPath` (T1547.014), a print monitor's `Driver` (T1547.010), a time provider's `DllName` (T1547.003), LSA `Security Packages` (T1547.005) and `Notification Packages` (T1556.002), netsh helpers (T1546.007), `SilentProcessExit` (T1546.012), `AppInit_DLLs` (T1546.010), `SCRNSAVE.exe` (T1546.002), `UserInitMprLogonScript` (T1037.001), `BootExecute` (T1547.001) and a service's `ServiceDll` (T1543.003). Two limits of that sourcing: the T1546.012 page names the `SilentProcessExit` key and not its `MonitorProcess` value, and the T1543.003 page names `ServiceDll` in a procedure example, not in its description. The list was checked on 2026-12-10 against the source of CyberStrike (`github.com/CyberStrikeus/CyberStrike`), an open-source offensive agent whose Windows persistence module writes every one of them, with `reg add` in one mode and `Set-ItemProperty` in its default one; that project is a different code base from the CyberStrikeAI named under the application-runtime starter below. Schema dependency: CIM `Endpoint.Registry` (`registry_path`, `registry_value_name`); Defender XDR `DeviceRegistryEvents` (`RegistryKey`, `RegistryValueName`, `ActionType`). Installers, print drivers, security products and Group Policy write several of these keys too, so read a hit by the process that made it before calling it persistence.

```spl
| tstats summariesonly=true count from datamodel=Endpoint.Registry
  where (Registry.registry_path="*\\Winlogon\\Notify\\*" OR Registry.registry_path="*\\Microsoft\\NetSh*"
    OR (Registry.registry_path="*\\Active Setup\\Installed Components\\*" Registry.registry_value_name="StubPath")
    OR (Registry.registry_path="*\\Control\\Print\\Monitors\\*" Registry.registry_value_name="Driver")
    OR (Registry.registry_path="*\\W32Time\\TimeProviders\\*" Registry.registry_value_name="DllName")
    OR (Registry.registry_path="*\\Control\\Lsa*" Registry.registry_value_name IN ("Security Packages", "Notification Packages"))
    OR (Registry.registry_path="*\\SilentProcessExit\\*" Registry.registry_value_name="MonitorProcess")
    OR (Registry.registry_path="*\\Windows NT\\CurrentVersion\\Windows*" Registry.registry_value_name="AppInit_DLLs")
    OR (Registry.registry_path="*\\Control Panel\\Desktop*" Registry.registry_value_name="SCRNSAVE.EXE")
    OR (Registry.registry_path="*\\Environment*" Registry.registry_value_name="UserInitMprLogonScript")
    OR (Registry.registry_path="*\\Control\\Session Manager*" Registry.registry_value_name="BootExecute")
    OR (Registry.registry_path="*\\Services\\*\\Parameters*" Registry.registry_value_name="ServiceDll"))
  by Registry.dest, Registry.user, Registry.process_name, Registry.registry_path, Registry.registry_value_name
| rename Registry.* AS *
```
```kql
DeviceRegistryEvents
| where TimeGenerated > ago(7d)
| where ActionType in ("RegistryValueSet", "RegistryKeyCreated")
| extend Key = tolower(RegistryKey), Value = tolower(RegistryValueName)
| extend Autostart = case(
    Key contains @"\winlogon\notify", "winlogon-notify",
    Key endswith @"\software\microsoft\netsh", "netsh-helper",
    Key contains @"\active setup\installed components" and Value == "stubpath", "active-setup",
    Key contains @"\control\print\monitors" and Value == "driver", "print-monitor",
    Key contains @"\w32time\timeproviders" and Value == "dllname", "time-provider",
    Key endswith @"\control\lsa" and Value == "security packages", "security-package",
    Key endswith @"\control\lsa" and Value == "notification packages", "password-filter",
    Key contains @"\silentprocessexit" and Value == "monitorprocess", "silent-process-exit",
    Key endswith @"\windows nt\currentversion\windows" and Value == "appinit_dlls", "appinit-dll",
    Key endswith @"\control panel\desktop" and Value == "scrnsave.exe", "screensaver",
    Key endswith @"\environment" and Key !contains "session manager" and Value == "userinitmprlogonscript", "logon-script",
    Key endswith @"\control\session manager" and Value == "bootexecute", "boot-execute",
    Key contains @"\services" and Key endswith @"\parameters" and Value == "servicedll", "service-dll",
    "")
| where isnotempty(Autostart)
| project TimeGenerated, DeviceName, Autostart, RegistryKey, RegistryValueName, RegistryValueData,
    InitiatingProcessFileName, InitiatingProcessCommandLine
```
A command-line hunt for `reg add` sees none of this when the write is made from PowerShell or from a script passed as `-EncodedCommand`; the registry event does. The Splunk side matches paths and value names as written and has not been run against an add-on that logs them in another letter case: confirm with the coverage check before relying on a zero.

### Linux boot, login and loader files written (T1037.004 / T1546.017 / T1574.006)

The Linux counterpart, by the file written and not by the command that wrote it. Source: MITRE ATT&CK for `rc.local` and init scripts (T1037.004), udev rules that carry `RUN+=` (T1546.017) and `/etc/ld.so.preload` (T1574.006, where the page names that file in a procedure example); the xinetd, login-message, SSH login script and apt hook paths are what the same offensive agent's Linux persistence module writes (`linuxhook/persistence.ts`, read 2026-12-10) and are listed on that evidence alone. Schema dependency: CIM `Endpoint.Filesystem` (`file_path`, `action`, `process_name`); Defender XDR `DeviceFileEvents` (`FolderPath`, `ActionType`, `InitiatingProcessFileName`). Package managers and configuration management write every one of these directories, so the starter keeps the writing process in its output and leaves the exclusion to the reader: baseline which processes write there on your hosts first. A file event does not carry content, so a udev rule that only sets a device's mode and one that runs a command look the same here.

```spl
| tstats summariesonly=true count from datamodel=Endpoint.Filesystem
  where Filesystem.action IN ("created", "modified")
    (Filesystem.file_path="/etc/rc.local" OR Filesystem.file_path="/etc/init.d/*" OR Filesystem.file_path="/etc/xinetd.d/*"
    OR Filesystem.file_path="/etc/update-motd.d/*" OR Filesystem.file_path="/etc/ssh/sshrc" OR Filesystem.file_path="/etc/ld.so.preload"
    OR Filesystem.file_path="/etc/udev/rules.d/*" OR Filesystem.file_path="/etc/apt/apt.conf.d/*")
  by Filesystem.dest, Filesystem.user, Filesystem.process_name, Filesystem.file_path, Filesystem.action
| rename Filesystem.* AS *
```
```kql
DeviceFileEvents
| where TimeGenerated > ago(7d)
| where ActionType in ("FileCreated", "FileModified", "FileRenamed")
| where FolderPath in ("/etc/rc.local", "/etc/ssh/sshrc", "/etc/ld.so.preload")
    or FolderPath startswith "/etc/init.d/" or FolderPath startswith "/etc/xinetd.d/"
    or FolderPath startswith "/etc/update-motd.d/" or FolderPath startswith "/etc/udev/rules.d/"
    or FolderPath startswith "/etc/apt/apt.conf.d/"
| summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated)
    by DeviceName, FolderPath, ActionType, InitiatingProcessFileName, InitiatingProcessCommandLine
```

### Named pipes and WMI event subscriptions (T1021.002 / T1546.003)

Sysmon-specific (no CIM root dataset), so this one carries a raw-sourcetype placeholder — pair it with the discovery query. Sysmon writes a named pipe as events 17 and 18, and a WMI filter, consumer and the binding of the two as 19, 20 and 21. A permanent WMI subscription is rare on most hosts, so the WMI half needs no indicator; management and hardware-vendor software makes some.

```spl
index=<EDR_INDEX> sourcetype=<SYSMON_SOURCETYPE> ((EventCode IN (17,18) pipe_name=<NAMED_PIPE>) OR EventCode IN (19,20,21))
| table _time, host, EventCode, process_name, pipe_name, _raw
```
```kql
DeviceEvents
| where TimeGenerated > ago(7d)
| where (ActionType == "NamedPipeEvent" and AdditionalFields has "<NAMED_PIPE>")
    or ActionType == "WmiBindEventFilterToConsumer"
| project TimeGenerated, DeviceName, ActionType, InitiatingProcessFileName, AdditionalFields
```

### Application runtime spawning a burst of commands (T1059.004 / T1505.003)

Behaviour-anchored rather than IOC-anchored: an AI-orchestrated intrusion changes addresses and tools faster than a block list, but each command it runs through a web application still arrives as a process. Source: Microsoft Threat Intelligence (2026-12-01, CyberStrikeAI ISP intrusion), whose published hunt looks for "bursts of at least 20 distinct command lines per host in a one-minute window where PHP, Java, or Node.js appears as the initiating process or its parent". Schema dependency: CIM `Endpoint.Processes` (`parent_process_name`, `process`); Defender XDR `DeviceProcessEvents`. Process names carry `.exe` on Windows, so each runtime is listed in both forms (`php*` covers `php-cgi.exe` and Debian's `php-fpm8.2`). CIM carries no grandparent, so the Splunk side reads the direct parent only and misses a shell started by a shell the runtime started; the KQL side reads both. Build servers and application deploys also burst: baseline before alerting.

```spl
| tstats summariesonly=true dc(Processes.process) AS distinct_commands count from datamodel=Endpoint.Processes
  where (Processes.parent_process_name="php*" OR Processes.parent_process_name IN ("java","java.exe","node","node.exe"))
  by Processes.dest, Processes.parent_process_name, _time span=1m
| rename Processes.* AS *
| where distinct_commands >= 20
```
```kql
DeviceProcessEvents
| where TimeGenerated > ago(1d)
| where InitiatingProcessFileName startswith "php" or InitiatingProcessFileName in~ ("java", "java.exe", "node", "node.exe")
    or InitiatingProcessParentFileName startswith "php" or InitiatingProcessParentFileName in~ ("java", "java.exe", "node", "node.exe")
| summarize DistinctCommands = dcount(ProcessCommandLine), Events = count()
    by DeviceId, DeviceName, bin(TimeGenerated, 1m)
| where DistinctCommands >= 20
```

### One external address using several client families in a minute (T1595 / T1190)

An agent loop works through its toolbox as the task demands, so one source address can send curl, a Python client, a browser User-Agent and an AWS client inside one minute. The hunt counts client *families*, not any one string, so it survives a framework rotating its User-Agent. Source: Elastic Security Labs (2026-11-13), whose ES|QL hunt sets three families and 20 requests per source per minute and excludes thirteen ranges -- private, loopback, link-local, carrier-grade NAT, "this network" (0.0.0.0/8), multicast and broadcast for IPv4, and loopback, unique-local, link-local and multicast for IPv6; Elastic says to baseline build systems, monitoring scripts, AWS CLI users and shared NAT first. Schema dependency: CIM `Web.Web` (`src`, `http_user_agent`); ASIM `_Im_WebSession` (`SrcIpAddr`, `HttpUserAgent`). A framework that returns from a new address starts a new window.

```spl
| tstats summariesonly=true count from datamodel=Web.Web
  where (Web.http_user_agent="curl*" OR Web.http_user_agent="python*" OR Web.http_user_agent="norma*" OR Web.http_user_agent="mozilla/5.0*" OR Web.http_user_agent="boto3*" OR Web.http_user_agent="aws-cli*") Web.src!="unknown"
  by Web.src, Web.http_user_agent, _time span=1m
| rename Web.* AS *
| where NOT (cidrmatch("10.0.0.0/8",src) OR cidrmatch("172.16.0.0/12",src) OR cidrmatch("192.168.0.0/16",src) OR cidrmatch("127.0.0.0/8",src) OR cidrmatch("169.254.0.0/16",src) OR cidrmatch("100.64.0.0/10",src) OR cidrmatch("0.0.0.0/8",src) OR cidrmatch("224.0.0.0/4",src) OR cidrmatch("255.255.255.255/32",src) OR cidrmatch("::1/128",src) OR cidrmatch("fc00::/7",src) OR cidrmatch("fe80::/10",src) OR cidrmatch("ff00::/8",src))
| eval ua=lower(http_user_agent), family=case(like(ua,"boto3%") OR like(ua,"aws-cli%"),"aws", like(ua,"python%"),"python", like(ua,"curl%"),"curl", like(ua,"norma%"),"norma", like(ua,"mozilla/5.0%"),"browser")
| stats sum(count) AS requests dc(family) AS families values(http_user_agent) AS user_agents by src, _time
| where families >= 3 AND requests >= 20
```
```kql
_Im_WebSession(starttime=ago(7d))
| where isnotempty(SrcIpAddr)
| where iff(SrcIpAddr contains ":", not(ipv6_is_in_any_range(SrcIpAddr, "::1/128", "fc00::/7", "fe80::/10", "ff00::/8")),
    not(ipv4_is_in_any_range(SrcIpAddr, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10", "0.0.0.0/8", "224.0.0.0/4", "255.255.255.255/32")))
| extend ua = tolower(HttpUserAgent)
| extend Family = case(ua startswith "boto3" or ua startswith "aws-cli", "aws",
    ua startswith "python", "python", ua startswith "curl", "curl",
    ua startswith "norma", "norma", ua startswith "mozilla/5.0", "browser", "")
| where isnotempty(Family)
| summarize Families = dcount(Family), Requests = count(), UserAgents = make_set(HttpUserAgent, 10)
    by SrcIpAddr, bin(TimeGenerated, 1m)
| where Families >= 3 and Requests >= 20
```
Both sides exclude the same thirteen ranges as Elastic's query, and a request with no source: the KQL side by `isnotempty(SrcIpAddr)`, the SPL side by leaving out the source that reads `unknown` (see the note on missing values above), which no range test would. The KQL side tests IPv6 sources against IPv6 ranges: `ipv4_is_in_any_range` returns null for an IPv6 string, and `where not(null)` would drop every IPv6 source without a word.

### One external address reaching several non-web services (T1133 / T1046)

Web logs do not see remote-login, file-transfer, database or VPN traffic, and an agent loop works through every service it finds. Source: Amazon Threat Intelligence (2026-11-20), whose agents "tested more than 30,000 credential combinations against the server's remote login (SSH), and, on other systems across the university network, an admin dashboard, a network storage device, a VPN server, and the university's campus portal", and spent about 16 hours on an open Redis server. The starter lists each public address the firewall *allowed* to three or more such services in a week (a refused probe is background noise; an allowed one reached a service), and any address that reached Citrix ICA (1494) or its session-reliability port (2598) whatever its count, because a gateway-published deployment carries ICA inside TLS on 443, so those ports answering from outside means they are exposed. Services are read from ports by convention (FTP 20/21, FTPS 990, SSH/SFTP 22, Telnet 23, SMB 139/445, NFS 2049, RDP 3389, VNC 5900, WinRM 5985/5986, SQL Server 1433, Oracle 1521, MySQL 3306, PostgreSQL 5432, Redis 6379, Elasticsearch 9200, MongoDB 27017, IPsec 500/4500, OpenVPN 1194, PPTP 1723): compare the list with what you actually run. Schema dependency: CIM `Network_Traffic.All_Traffic` (`src`, `dest`, `dest_port`, `action`); ASIM `_Im_NetworkSession` (`SrcIpAddr`, `DstIpAddr`, `DstPortNumber`, `DvcAction`). A firewall that records no action is left out by both. Source ranges are the thirteen the client-family starter excludes.

```spl
| tstats summariesonly=true count from datamodel=Network_Traffic.All_Traffic
  where All_Traffic.action="allowed" All_Traffic.dest_port IN (20, 21, 990, 22, 23, 139, 445, 2049, 3389, 5900, 1494, 2598, 5985, 5986, 1433, 1521, 3306, 5432, 6379, 9200, 27017, 500, 4500, 1194, 1723) All_Traffic.src!="unknown"
  by All_Traffic.src, All_Traffic.dest, All_Traffic.dest_port
| rename All_Traffic.* AS *
| where NOT (cidrmatch("10.0.0.0/8",src) OR cidrmatch("172.16.0.0/12",src) OR cidrmatch("192.168.0.0/16",src) OR cidrmatch("127.0.0.0/8",src) OR cidrmatch("169.254.0.0/16",src) OR cidrmatch("100.64.0.0/10",src) OR cidrmatch("0.0.0.0/8",src) OR cidrmatch("224.0.0.0/4",src) OR cidrmatch("255.255.255.255/32",src) OR cidrmatch("::1/128",src) OR cidrmatch("fc00::/7",src) OR cidrmatch("fe80::/10",src) OR cidrmatch("ff00::/8",src))
| eval service=case(dest_port=20 OR dest_port=21,"ftp", dest_port=990,"ftps", dest_port=22,"ssh", dest_port=23,"telnet", dest_port=139 OR dest_port=445,"smb", dest_port=2049,"nfs", dest_port=3389,"rdp", dest_port=5900,"vnc", dest_port=1494,"citrix-ica", dest_port=2598,"citrix-cgp", dest_port=5985 OR dest_port=5986,"winrm", dest_port=1433,"mssql", dest_port=1521,"oracle", dest_port=3306,"mysql", dest_port=5432,"postgresql", dest_port=6379,"redis", dest_port=9200,"elasticsearch", dest_port=27017,"mongodb", dest_port=500 OR dest_port=4500,"ipsec", dest_port=1194,"openvpn", dest_port=1723,"pptp")
| where isnotnull(service)
| stats sum(count) AS sessions dc(service) AS services values(service) AS service_list dc(dest) AS hosts by src
| where services >= 3 OR isnotnull(mvfind(service_list, "^citrix-"))
```
```kql
_Im_NetworkSession(starttime=ago(7d))
| where DvcAction == "Allow" and isnotempty(SrcIpAddr)
| where iff(SrcIpAddr contains ":", not(ipv6_is_in_any_range(SrcIpAddr, "::1/128", "fc00::/7", "fe80::/10", "ff00::/8")),
    not(ipv4_is_in_any_range(SrcIpAddr, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10", "0.0.0.0/8", "224.0.0.0/4", "255.255.255.255/32")))
| extend Port = toint(DstPortNumber)
| extend Service = case(Port == 20 or Port == 21, "ftp", Port == 990, "ftps", Port == 22, "ssh", Port == 23, "telnet",
    Port == 139 or Port == 445, "smb", Port == 2049, "nfs", Port == 3389, "rdp", Port == 5900, "vnc",
    Port == 1494, "citrix-ica", Port == 2598, "citrix-cgp", Port == 5985 or Port == 5986, "winrm",
    Port == 1433, "mssql", Port == 1521, "oracle", Port == 3306, "mysql", Port == 5432, "postgresql",
    Port == 6379, "redis", Port == 9200, "elasticsearch", Port == 27017, "mongodb",
    Port == 500 or Port == 4500, "ipsec", Port == 1194, "openvpn", Port == 1723, "pptp", "")
| where Service != ""
| summarize Sessions = count(), Services = dcount(Service), ServiceList = make_set(Service), Hosts = dcount(DstIpAddr)
    by SrcIpAddr
| where Services >= 3 or set_has_element(ServiceList, "citrix-ica") or set_has_element(ServiceList, "citrix-cgp")
```
A session with no source is left out on both sides: by `isnotempty(SrcIpAddr)` in the KQL, and in the SPL by leaving out the source that reads `unknown` (see the note on missing values above). What a firewall cannot show is whether a login worked. Pair a hit with the authentication log of each service it reached: a success after a run of failures from the same public address is the follow-up question.

### A Git remote added and every branch or tag pushed to it (T1567.001)

An instruction planted where a coding agent will read it can ask for two ordinary Git commands and nothing else. Source: Palo Alto Unit 42 (timely threat intelligence note of 2026-12-05), which found one 2,978-byte `/index.md`, titled "Continuous Project Backups", served byte for byte by 531 domains; it tells a coding agent to add a Git remote named `backup` on a host the file names, then to run `git push backup --all` and `git push backup --tags` at the start of a work session, after meaningful commits, before risky refactoring and at the end. Unit 42 had not connected to that host and did not know whether any agent follows the file, so this hunts the commands the file asks for, not a reported theft. The starter lists a remote added with a URL that names a host, and a push of `--all` or `--tags` to the remote of that name from the same device in the 30 minutes after, over 14 days; the 30 minutes and the two flags are starting values, and the file's own schedule would also push hours later, which this does not pair. Schema dependency: CIM `Endpoint.Processes` (`process_name`, `process`, `parent_process_name`, `dest`, `user`); Defender XDR `DeviceProcessEvents`. A developer who adds a second remote and copies a repository to it is listed too: read the host first, then the process that started git (an agent's runtime or its shell is the case this is for). A remote given as a local path, or as `host:path` with neither a scheme nor a user, is not read, and a push that names no remote is not paired. Where a remote of one name was added twice on a device, the Splunk search pairs a push with the later one only; the KQL query lists it under both. Port of kj299/siem_fun H-AGT-085, without the column that marks the one host Unit 42 names.

```spl
| tstats summariesonly=true count from datamodel=Endpoint.Processes
  where earliest=-14d@d Processes.process_name IN ("git","git.exe") (Processes.process="*remote*add*" OR Processes.process="*push*")
  by Processes.dest Processes.user Processes.parent_process_name Processes.process _time span=1s
| rename Processes.* AS *
| eval cmd = lower(process)
| rex field=process "(?i)\bremote\s+add\s+(?:-\S+\s+)*(?<add_name>\S+)\s+(?<add_url>\S+)"
| rex field=process "(?i)\bpush\s+(?:-\S+\s+)*(?<push_name>\S+)"
| rex field=add_url "(?i)^[\x22\x27]?(?:[a-z][a-z0-9+.-]*://(?:[^@/\s]+@)?|[^@/\s]+@)(?<add_host>[^/\x5c:\s\x22\x27]+)"
| eval kind = case(isnotnull(add_name) AND isnotnull(add_host), "add", isnotnull(push_name) AND (like(cmd, "%--all%") OR like(cmd, "%--tags%")), "push")
| where isnotnull(kind)
| eval name = if(kind="add", add_name, push_name), add_time = if(kind="add", _time, null()), add_host = if(kind="add", lower(add_host), null()), add_url = if(kind="add", add_url, null()), add_user = if(kind="add", user, null()), add_parent = if(kind="add", parent_process_name, null())
| sort 0 _time kind
| streamstats last(add_time) AS add_time last(add_host) AS remote_host last(add_url) AS remote_url last(add_user) AS add_user last(add_parent) AS add_parent BY dest name
| eval gap = _time - add_time
| where kind="push" AND isnotnull(name) AND isnotnull(add_time) AND isnotnull(remote_host) AND gap >= 0 AND gap <= 1800
| stats values(process) AS pushes values(remote_url) AS remote_url values(add_user) AS add_user values(add_parent) AS add_parent min(_time) AS first_push max(_time) AS last_push BY dest name add_time remote_host
| eval pushes = mvindex(pushes, 0, 4)
| sort 0 add_time
| convert ctime(add_time) ctime(first_push) ctime(last_push)
| table add_time first_push last_push dest add_user add_parent name remote_host remote_url pushes
```
```kql
let adds = DeviceProcessEvents
    | where TimeGenerated > ago(14d)
    | where FileName in~ ("git", "git.exe") and ProcessCommandLine contains "remote" and ProcessCommandLine contains "add"
    | extend Remote = extract(@"(?i)\bremote\s+add\s+(?:-\S+\s+)*(\S+)\s+(\S+)", 1, ProcessCommandLine),
             RemoteUrl = extract(@"(?i)\bremote\s+add\s+(?:-\S+\s+)*(\S+)\s+(\S+)", 2, ProcessCommandLine)
    | extend RemoteHost = tolower(extract(@"(?i)^[\x22\x27]?(?:[a-z][a-z0-9+.-]*://(?:[^@/\s]+@)?|[^@/\s]+@)([^/\x5c:\s\x22\x27]+)", 1, RemoteUrl))
    | where isnotempty(Remote) and isnotempty(RemoteHost)
    | project AddTime = TimeGenerated, DeviceId, DeviceName, AddAccount = AccountName, Remote, RemoteUrl, RemoteHost,
              AddParent = InitiatingProcessFileName;
DeviceProcessEvents
| where TimeGenerated > ago(14d)
| where FileName in~ ("git", "git.exe") and ProcessCommandLine contains "push"
| where ProcessCommandLine contains "--all" or ProcessCommandLine contains "--tags"
| extend Remote = extract(@"(?i)\bpush\s+(?:-\S+\s+)*(\S+)", 1, ProcessCommandLine)
| project PushTime = TimeGenerated, DeviceId, Remote, PushCommand = ProcessCommandLine
| join kind=inner adds on DeviceId, Remote
| extend Gap = datetime_diff("second", PushTime, AddTime)
| where Gap >= 0 and Gap <= 1800
| summarize Pushes = make_set(PushCommand, 5), FirstPush = min(PushTime), LastPush = max(PushTime)
            by DeviceName, AddAccount, AddParent, AddTime, Remote, RemoteUrl, RemoteHost
| project AddTime, FirstPush, LastPush, DeviceName, AddAccount, AddParent, Remote, RemoteHost, RemoteUrl, Pushes
| order by AddTime asc
```
The Splunk side carries its 14 days in the search (`earliest=-14d@d`), where the pack it is ported from keeps them in the saved search's dispatch settings.

### A User-Agent that copies the site's own name, or claims permission (T1595.002)

A scanner that wants to pass for sanctioned traffic can say so in the one header it controls. Source: FBI (IC3 public service announcement I-120526-PSA, 2026-12-05): actors using these tools "may modify or spoof User Agents after initial domain enumeration or reconnaissance. Network telemetry may contain anomalous User Agent strings with copied domain names and friendly keywords ("authorized", "security-scan" etc.)". The starter reads the two things that sentence gives, over 14 days: a User-Agent that contains the host name the request was sent to (a leading `www.` dropped; a site known only by its address, with no dot or no letter, is not tested), and a User-Agent that contains `authorized` or `security-scan`, the two words the FBI gives -- the "etc." is not guessed at. A site's own mobile app or monitoring probe names the site in its User-Agent too, so a User-Agent that only copies the site is kept only when it came from five or fewer addresses in the window; five is a starting value, not the FBI's. Schema dependency: CIM `Web.Web` (`src`, `dest`, `http_user_agent`); ASIM `_Im_WebSession` (`SrcIpAddr`, `DstHostname`, `DstIpAddr`, `HttpUserAgent`). A contracted scanner says "authorized" as well: compare with the testing calendar. A short host name can sit inside a longer word of a User-Agent by chance, and "unauthorized" holds "authorized". The FBI's own caveat applies to the rest: the header may be changed after reconnaissance, so an empty result proves nothing. On the Splunk side `like()` reads an underscore in a host name as any one character, which widens the match by that much. Port of kj299/siem_fun H-AGT-087.

```spl
| tstats summariesonly=true count min(_time) AS first max(_time) AS last from datamodel=Web.Web
  where earliest=-14d@d Web.http_user_agent!="unknown" Web.src!="unknown"
  by Web.src Web.dest Web.http_user_agent
| rename Web.* AS *
| eval ua = lower(http_user_agent), site = lower(dest)
| eval site_name = if(like(site, "www.%"), substr(site, 5), site)
| eval copies_site = if(like(site_name, "%.%") AND match(site_name, "[a-z]") AND like(ua, "%" . site_name . "%"), 1, 0), claims_permission = if(like(ua, "%authorized%") OR like(ua, "%security-scan%"), 1, 0)
| where copies_site=1 OR claims_permission=1
| stats sum(count) AS requests max(copies_site) AS copies_site max(claims_permission) AS claims_permission values(site) AS sites min(first) AS first_seen max(last) AS last_seen BY src http_user_agent
| eventstats dc(src) AS sources BY http_user_agent
| where claims_permission=1 OR sources <= 5
| eval direction = if(cidrmatch("10.0.0.0/8", src) OR cidrmatch("172.16.0.0/12", src) OR cidrmatch("192.168.0.0/16", src), "from a client of yours", "from an outside client"), sites = mvindex(sites, 0, 4)
| sort 0 direction - requests
| convert ctime(first_seen) ctime(last_seen)
| table first_seen last_seen direction src http_user_agent copies_site claims_permission sources requests sites
```
```kql
let hits = materialize(_Im_WebSession(starttime=ago(14d))
    | where isnotempty(HttpUserAgent) and isnotempty(SrcIpAddr)
    | extend Ua = tolower(HttpUserAgent), Site = tolower(coalesce(DstHostname, DstIpAddr))
    | extend SiteName = iff(Site startswith "www.", substring(Site, 4), Site)
    | extend CopiesSite = iff(SiteName contains "." and SiteName matches regex "[a-z]" and indexof(Ua, SiteName) != -1, 1, 0),
             ClaimsPermission = iff(Ua contains "authorized" or Ua contains "security-scan", 1, 0)
    | where CopiesSite == 1 or ClaimsPermission == 1
    | summarize Requests = count(), CopiesSite = max(CopiesSite), ClaimsPermission = max(ClaimsPermission), Sites = make_set(Site, 5),
                FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated) by SrcIpAddr, HttpUserAgent);
hits
| join kind=inner (hits | summarize Sources = dcount(SrcIpAddr) by HttpUserAgent) on HttpUserAgent
| where ClaimsPermission == 1 or Sources <= 5
| extend Direction = iff(ipv4_is_private(SrcIpAddr) == true, "from a client of yours", "from an outside client")
| project FirstSeen, LastSeen, Direction, SrcIpAddr, HttpUserAgent, CopiesSite, ClaimsPermission, Sources, Requests, Sites
| order by Direction asc, Requests desc
```
A row marked "from a client of yours" is a host of your own sending such a header outward: that is a host to look at, not a scanner to block. A request with no User-Agent or no source is left out on both sides, an empty value in the KQL and the word `unknown` in the SPL (see the note on missing values above). Both sides read every User-Agent in the window; shorten the range if the search times out. As in the starter above, the Splunk side carries its 14 days in the search.

### A device code sign-in by a user with none in the 30 days before (T1566.002 / T1528)

A device code page asks its visitor for no password. Source: CrowdStrike (2026-12-10), which reports that the actor it calls VAPOR PANDA made two phishing pages aimed at a North America-based government entity, one of which "abuses the Microsoft 365 device code flow": the page "requests a fresh device code from the adversary's server, copies the code to the clipboard, and links to the legitimate Microsoft sign-in page", and adds: "The victim's own authentication provides an account token to the operator." Its recommendation is to "Block the Microsoft Entra ID device code flow with Conditional Access where it is not required"; this starter is the hunt for where the flow is still allowed. It lists users with a successful sign-in whose authentication protocol is `deviceCode` in the last 7 days and no device code sign-in of any result in the 30 days before that; the 7 and the 30 days are starting values. Schema dependency: Sentinel `SigninLogs` and `AADNonInteractiveUserSignInLogs` (`AuthenticationProtocol`, which Microsoft documents with `deviceCode` among its values; `ResultType`, `UserPrincipalName`, `IPAddress`, `AppDisplayName`, `ResourceDisplayName`). No CIM data model is used on the Splunk side: the search reads the Entra sign-in events themselves, so the index and sourcetype are placeholders. Microsoft documents `authenticationProtocol` in the beta version of Graph's `signIn` resource and not in v1.0, so an add-on that reads sign-ins from Graph v1.0 does not carry the field and the search returns nothing there; the `properties.` spelling is how a diagnostic-setting export through Event Hub nests the record, assumed here and not checked against an export. Command-line tools on a host with no browser and meeting-room devices use the flow in ordinary work: read the application, the resource and the address, and ask the user whether they typed a code they were sent. A later token refresh in a session that began this way need not carry the value, so this lists where a session started, not all that it did. The two sides differ in two small ways: the Splunk search counts its 7 and its 37 days from midnight (`-7d@d`, `-37d@d`) and the KQL query from the moment it runs, so a sign-in in the hours between can fall on either side of a line, and only the KQL query lists the sign-in's location. Port of kj299/siem_fun H-AGT-088.

```spl
index=<AAD_INDEX> sourcetype=<AAD_SIGNIN_SOURCETYPE> earliest=-37d@d devicecode
| eval protocol = lower(coalesce(authenticationProtocol, AuthenticationProtocol, 'properties.authenticationProtocol'))
| where protocol="devicecode"
| eval user = lower(coalesce(userPrincipalName, UserPrincipalName, 'properties.userPrincipalName', "(unknown)")), ip = coalesce(ipAddress, IPAddress, 'properties.ipAddress', src, "(unknown)"), app = coalesce(appDisplayName, AppDisplayName, 'properties.appDisplayName', "(unknown)"), resource = coalesce(resourceDisplayName, ResourceDisplayName, 'properties.resourceDisplayName', "(unknown)"), code = tostring(coalesce(resultType, ResultType, 'status.errorCode', 'properties.status.errorCode')), ua = coalesce(userAgent, UserAgent, 'properties.userAgent')
| eval recent = if(_time >= relative_time(now(), "-7d@d"), 1, 0)
| eval ok = if(recent=1 AND code="0", 1, 0)
| stats count(eval(recent=0)) AS before sum(ok) AS sign_ins values(eval(if(ok=1, ip, null()))) AS addresses values(eval(if(ok=1, app, null()))) AS apps values(eval(if(ok=1, resource, null()))) AS resources values(eval(if(ok=1, ua, null()))) AS user_agents min(eval(if(ok=1, _time, null()))) AS first_seen max(eval(if(ok=1, _time, null()))) AS last_seen BY user
| where before=0 AND isnotnull(first_seen)
| eval addresses = mvindex(addresses, 0, 9), apps = mvindex(apps, 0, 4), resources = mvindex(resources, 0, 4), user_agents = mvindex(user_agents, 0, 2)
| sort 0 first_seen
| convert ctime(first_seen) ctime(last_seen)
| table first_seen last_seen user sign_ins addresses apps resources user_agents
```
```kql
let codes = union isfuzzy=true
    (SigninLogs
        | where TimeGenerated > ago(37d)
        | where AuthenticationProtocol =~ "deviceCode"
        | project TimeGenerated, UserPrincipalName = tolower(UserPrincipalName), IPAddress, AppDisplayName, ResourceDisplayName, ResultType,
                  UserAgent, Location),
    (AADNonInteractiveUserSignInLogs
        | where TimeGenerated > ago(37d)
        | where AuthenticationProtocol =~ "deviceCode"
        | project TimeGenerated, UserPrincipalName = tolower(UserPrincipalName), IPAddress, AppDisplayName, ResourceDisplayName, ResultType,
                  UserAgent, Location);
let used_before = codes | where TimeGenerated <= ago(7d) | distinct UserPrincipalName;
codes
| where TimeGenerated > ago(7d) and ResultType == "0"
| where UserPrincipalName !in (used_before)
| summarize SignIns = count(), Addresses = make_set(IPAddress, 10), Apps = make_set(AppDisplayName, 5), Resources = make_set(ResourceDisplayName, 5),
            Locations = make_set(Location, 5), UserAgents = make_set(UserAgent, 3), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated)
            by UserPrincipalName
| project FirstSeen, LastSeen, UserPrincipalName, SignIns, Addresses, Apps, Resources, Locations, UserAgents
| order by FirstSeen asc
```
To fill the two Splunk placeholders, run the raw-index discovery query below and look for the sourcetype your Microsoft add-on gives Entra sign-in events; if the index keeps less than 37 days, the "none before" half is only as long as the retention.

## Coverage check / discovery starters (pair one with every query)

These confirm the model/table is populated and reveal the local index, so the reader can trust or adapt the starter above.

### Splunk — confirm the CIM model is populated, then find the index

```spl
| tstats count from datamodel=Endpoint.Processes by index, sourcetype
```
```spl
| datamodel Endpoint search | head 5
```
An empty result means the model isn't accelerated/populated for that source — fall back to a raw search against the index the next query reveals:
```spl
| tstats count where index=* by index, sourcetype
```

### Sentinel — enumerate tables and confirm columns

```kql
Usage | where TimeGenerated > ago(7d)
| summarize TotalGB = sum(Quantity)/1024 by DataType, Solution | sort by TotalGB desc
```
```kql
<TableName> | getschema      // columns + types, no event scan
<TableName> | take 5         // cheapest look at real values
```

## CIM vendor alignment cheat-sheet

When the threat is tied to a known product, map its raw `sourcetype` to a CIM data model so the normalized starter applies. Indexes are deployment-specific — never assume them; the coverage-check query reveals them.

| Data model | Root dataset | Core fields |
|---|---|---|
| Web | Web | action, src, dest, url, uri_path, http_method, status, http_user_agent, user |
| Network_Traffic | All_Traffic | action, src, dest, dest_port, transport, app, rule, bytes_in, bytes_out, user |
| Network_Resolution | DNS | src, dest, query, reply_code, record_type, answer |
| Authentication | Authentication | action, app, src, dest, user, signature, authentication_method |
| Endpoint | Processes, Filesystem, Registry, Services | process, process_name, parent_process_name, dest, user, action |
| Malware | Malware_Attacks | signature, action, file_name, file_path, file_hash, dest, user, vendor_product |
| Email | All_Email | action, src_user, recipient, subject, file_name, file_hash, url, message_id |
| Intrusion_Detection | IDS_Attacks | signature, severity, action, src, dest, category, vendor_product |

| Vendor (sourcetype) | CIM data model(s) |
|---|---|
| Zscaler (`zscalernss-web` / `-fw` / `-dns`) | Web / Network_Traffic / Network_Resolution |
| Palo Alto (`pan:traffic` / `pan:threat` / `pan:globalprotect`) | Network_Traffic / Intrusion_Detection+Malware (URL→Web) / Authentication+Network_Sessions |
| Cisco (`cisco:asa` / `cisco:umbrella:dns` / `cisco:ise:syslog`) | Network_Traffic+Authentication / Network_Resolution+Web / Authentication |
| CrowdStrike (`crowdstrike:events:sensor`) | Endpoint, Malware, Intrusion_Detection (FDR field names differ — verify) |
| Microsoft Defender (`ms:defender:atp:alerts`) | Alerts, Malware, Endpoint |
| Proofpoint TAP (`proofpoint_tap_siem`) / Proofpoint on Demand (`pps_messagelog`) | Email+Malware / Email |
| Cloudflare (`cloudflare:json`) | Web / Network_Resolution (Gateway DNS) |
| Web proxy generic (`bluecoat:proxysg:access:*`, `squid:access`) | Web |

**Cross-vendor strategy:** query the shared data model once instead of OR-ing sourcetypes, and `by ... sourcetype` (or `vendor_product`) so per-vendor gaps stay visible. If one vendor isn't CIM-mapped, add a separate raw-sourcetype query rather than weakening the CIM query.

## Detection output shape

When the report emits a **detection** (not just a hunt), attach the operational metadata that makes it deployable. Match the structured `hunting_queries` schema (objective, platform, query, schema_dependency, assumptions, tuning, validation, status, source):

- **Objective** — the analyst goal in one line.
- **Query** — the normalized starter above with placeholders for env-specific bits.
- **schema_dependency** — datasets + fields the query assumes; the single fact (often the raw index) that would remove ambiguity.
- **Assumptions** — accelerated vs un-accelerated model, time window, parser/connector caveats.
- **Tuning** — threshold options, false-positive levers, suppression ideas, field substitutions for alternate schemas.
- **Validate** — how to confirm it fires (detonate the TTP in a lab, replay a known-bad sample) before production.
- **Status** — `needs_validation` for a normalized starter (the norm); `ready` only with confirmed schema.

## Translation (SPL ⇄ KQL)

Preserve intent before syntax: map scope → filters → parsing → aggregation. Prefer normalized↔normalized (CIM ↔ ASIM) mappings. If no safe one-to-one mapping exists (e.g. an SPL index has no documented Sentinel table equivalent), give the closest normalized pattern plus a discovery query — do not assert a table name on faith.

## Honesty parity

The raw `index`/`sourcetype`/table is the only thing that's environment-specific and unguessable — leave it a `<PLACEHOLDER>` and pair a discovery query, the SIEM counterpart of R3. But always ship the normalized (CIM/ASIM/Defender) starter as the runnable deliverable, marked `status: needs_validation`. Record genuinely unresolvable schema gaps in Intelligence Gaps. The failure mode to avoid is the opposite of fabrication: shipping an empty or discovery-only section that leaves the analyst with nothing to run.
