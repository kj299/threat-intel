# Add your own API

You can connect an API you pay for, or run yourself, to `threat-intel-mcp` without
writing code. You describe it once in a settings file on your own machine: its address,
how it signs in, and which of its fields mean what. The server then treats it like its
built-in feeds.

It works for three kinds of API:

| `kind` | What the API returns | How the server uses it |
|---|---|---|
| `iocs` | A list of indicators: IPs, domains, URLs. JSON, CSV, plain lines, or STIX over TAXII | Included in `fetch_all_iocs`; on its own with `custom_fetch_feed` |
| `cves` | A list of vulnerabilities with CVE IDs | Included in `fetch_all_cves`; on its own with `custom_fetch_feed` |
| `lookup` | An answer about one indicator at a time | `custom_enrich_indicators`, one request for each indicator |

## Set it up

Have your vendor's API documentation open. Every address, field name and sign-in method
below has to come from it. A guessed one fails at best.

**1. Make the settings file.** Keep it outside any repository.

```bash
python -P -E -m threat_intel_mcp.custom example > ~/threat-intel-feeds.json
```

The example holds a JSON feed, a TAXII collection, a CVE feed and a lookup. Delete the ones you do not need and edit the rest.

**2. Point the server at it.** The server reads the file this variable names, and never
looks for one anywhere else. Give the full path (from the root of the disk, or from `~`): a
relative name would be read from whichever folder the server was started in, which for a server
an editor starts is the project that is open, so it is refused.

```bash
export THREAT_INTEL_CUSTOM_FEEDS=~/threat-intel-feeds.json
```

**3. Check it.** This calls nothing, and tells you which variables your keys go in. It refuses
an entry whose address is still the example's, so put your vendor's in first.

```bash
python -P -E -m threat_intel_mcp.custom check
```

```text
ok       vendor_feed (iocs, tier 2) calls <your vendor's host>
         no usable key yet: set CUSTOM_VENDOR_FEED_API_KEY, or store it in Vault
```

**4. Set the key**, and never in the settings file. White space around it is removed. A key that still holds a line break, a control character other than a tab or an invisible one is refused, and so is a key that goes in a header and holds a character a header cannot carry; the message says which key and never its value.

```bash
export CUSTOM_VENDOR_FEED_API_KEY=...
```

**5. Try it.** This makes a real request, which counts against your plan, and shows the
first records as the server would hand them on.

```bash
python -P -E -m threat_intel_mcp.custom try vendor_feed --time-range 7d
python -P -E -m threat_intel_mcp.custom try vendor_lookup --indicator 198.51.100.7
```

**6. Restart the server.** It reads the file when it starts. If Claude Code starts it for
you, the server needs the same variables: put them in the `env` block of the server's entry
(see [`mcp/README.md`](../mcp/README.md)), or set them in the shell you start Claude Code from.
Do not commit a file that holds a key. `list_available_feeds` then shows your API under
`custom_feeds`.

## A worked example

Say the vendor's documentation shows this request and answer:

```text
GET https://api.vendor.example/v1/indicators?updated_since=2026-01-01T00:00:00Z
X-Api-Key: <your key>

{"data": [{"indicator": "203.0.113.7", "type": "ip", "score": 91,
           "last_seen": "2026-01-02T03:04:05Z", "malware": {"family": "Emotet"}}],
 "meta": {"next_cursor": "abc"}}
```

The settings say the same thing. `vendor.example` stands for your vendor's address, and `check`
refuses it until you change it:

```json
{
  "feeds": [
    {
      "id": "vendor_feed",
      "name": "Vendor Threat Feed",
      "kind": "iocs",
      "tier": 2,
      "url": "https://api.vendor.example/v1/indicators",
      "auth": {"type": "header", "header": "X-Api-Key"},
      "time": {"param": "updated_since", "format": "iso"},
      "paging": {"type": "cursor", "param": "cursor", "path": "meta.next_cursor"},
      "records": "data",
      "fields": {
        "value": "indicator",
        "type": {"path": "type", "map": {"ip": "auto", "domain": "Domain", "sha256": null}},
        "confidence": {"path": "score", "high": 80, "medium": 50},
        "last_seen": "last_seen",
        "associated_threat": "malware.family"
      }
    }
  ]
}
```

## Settings

Every feed needs `id`, `name`, `kind`, `tier`, `url`, `auth` and `fields`.

| Setting | What it is |
|---|---|
| `id` | A short name in lower-case letters, digits and `_`. It decides the name of the key's variable |
| `name` | How reports cite it. It cannot be a built-in feed's name, however it is spaced or capitalised, and cannot begin or end with a space |
| `tier` | 1 to 9, from the skill's [source matrix](../skills/cyber-threat-intel/references/source-matrix.md). Commercial threat intelligence is 2 |
| `url` | The full address, starting `https://` |
| `method`, `body` | `GET` (the default), or `POST` with a JSON body |
| `headers`, `params` | Sent with every request. A key does not belong here, and one that looks like a key is refused |
| `format` | `json` (the default), `csv`, `lines` (one indicator per line) or `stix` |
| `records` | Where the list is in a JSON answer, such as `data.items`. Leave it out when the answer is the list |
| `delimiter` | For `csv`, when it is not a comma |
| `cache_minutes` | How long an answer is reused, to save your quota. 60 unless set |
| `enabled` | `false` switches a feed off without deleting it |

### Signing in

| `auth.type` | What is sent | Variables, for the id `acme` |
|---|---|---|
| `bearer` | `Authorization: Bearer <key>` | `CUSTOM_ACME_API_KEY` |
| `header` | `<header>: <key>`, or `<header>: <prefix> <key>` when `prefix` is set | `CUSTOM_ACME_API_KEY` |
| `query` | `?<param>=<key>` in the address | `CUSTOM_ACME_API_KEY` |
| `basic` | HTTP Basic | `CUSTOM_ACME_USERNAME`, `CUSTOM_ACME_PASSWORD` |
| `oauth2` | A token fetched from `token_url` with your client id and secret. Optional: `scope`, and `"send_as": "basic"` when the vendor wants the id and secret in a header | `CUSTOM_ACME_CLIENT_ID`, `CUSTOM_ACME_CLIENT_SECRET` |
| `none` | Nothing | none |

With HashiCorp Vault, the same values are read from `custom_acme/api_key`,
`custom_acme/username` and so on, under the usual mount:
`vault kv put secret/custom_acme/api_key api_key=...`.

### Time range

Without `time`, the feed returns its current list whatever range is asked for.

| Setting | What it is |
|---|---|
| `param` | The parameter that takes the start time |
| `format` | `iso`, `date`, `epoch` (seconds), `epoch_ms`, or a length: `hours` or `days` |
| `template` | For an API with a query language: `"last_updated:>{since}"` |
| `max_days` | The furthest back the vendor goes. A longer request is cut to it, and the result says so |

### Pages

| `paging.type` | Settings |
|---|---|
| `page` | `param`, and `start` when the first page is not 1 |
| `offset` | `param` |
| `cursor` | `param`, and `path` to the next cursor in the answer. `more`, when a separate field says whether there is one |
| `next_url` | `path` to the next page's address in the answer. It must be on the same server |

`max_pages` is 5 unless set, up to 100. Each page is one request against your quota. For `page`
and `offset`, `size` (the records in a full page) saves the last, empty request. `total` is the
path to the total count, if the answer has one.

For a `POST`, time and page values go in the body unless you set `"in": "query"`. The
parameter can then be a path, such as `variables.after`.

### Fields

A field is a path into the vendor's record (`malware.family`, `tags.0`), or one of these:

| Form | Meaning |
|---|---|
| `{"always": "Medium"}` | The same value for every record |
| `{"path": "type", "map": {"ip": "auto", "md5": null}}` | The vendor's word to ours. `null` leaves the record out |
| `{"path": "score", "high": 80, "medium": 50}` | A number to a confidence: below `medium` is Low |

Add `"otherwise"` to the last two for records where the vendor gives nothing usable.

- **`iocs`** need `value` and `confidence`. Confidence is never assumed: map the vendor's rating,
  or state one for the whole feed. `type` is worked out from the value unless you map it
  (`IPv4`, `IPv6`, `Domain`, `URL`, `CIDR_Range` and the others in the
  [schema](../mcp/src/threat_intel_mcp/ioc_network.schema.json), or `auto`). Optional:
  `first_seen`, `last_seen`, `associated_threat`, `associated_actor`, `kill_chain_phase`,
  `mitre_technique`, `tags`, `tlp`, and `action`, which is `alert` unless you say `block` or `hunt`.
- **`cves`** need `cve_id`. Optional: `cvss_score`, `cvss_severity`, `cvss_version`, `description`,
  `vulnerability_name`, `vendor_project`, `product`, `published`, `last_modified`, `date_added`,
  `due_date`, `exploit_status` (`known_exploited` or `unknown`), `known_ransomware_use`,
  `required_action`, `cwes`, `references`, `tags`, `tlp`. A `cvss_version` is kept when it is
  text that reads as a version (`3.1`, `4.0`) and left out otherwise.
- **`lookup`** takes any names you like, and returns them under `details`.

For a TAXII 2.1 server, start from the `vendor_taxii` entry in the example and change the address,
the sign-in and the confidence. `lines` and `stix` supply `value` and `type` themselves. `stix` also supplies the name, labels and
dates.

### Lookups

Put `{indicator}` where the value goes, in `url`, `params` or `body`. `indicator_types` limits what
is sent (`IPv4`, `IPv6`, `Domain`, `URL`, `MD5`, `SHA1`, `SHA256`, `CVE`), `max_lookups` caps the
requests in one call (25 unless set), and `delay_seconds` spaces them out. HTTP 404 means the vendor
does not know the indicator. One call has an overall limit: 300 seconds, plus `delay_seconds` and five seconds more for each lookup it may make. Past it the call returns no results and names every indicator under `not_looked_up`, so keep `max_lookups` and `delay_seconds` small enough to finish.

Every indicator you look up is sent to the vendor. Do not look up internal names or addresses.

## What the server guarantees

- **Your key goes to one place.** It is sent only to the server in `url`, or for `oauth2` to the one
  in `token_url`, on the port that address names (443 unless it names another), and only over `https`. Redirects are not followed, and a next page on another server or port
  is not fetched.
- **The file cannot reach your other keys.** A custom feed reads only variables that start with
  `CUSTOM_`, so one with the id `shodan` cannot get at `SHODAN_API_KEY`.
- **Your key stays out of logs and messages**, whatever the vendor calls it.
- **Mistakes are reported.** An entry with a mistake is left out and named in
  `custom_feed_errors`; everything else keeps working. Settings that fit none of the vendor's
  records are an error, not an empty feed, and settings that fit only some say how many were
  left out.
- **A cut-short fetch says so**: a page limit, a range past the vendor's own, or a later page that failed.
- **The vendor's text is data.** It is cleaned and checked against the same schema as the built-in feeds.

## What it does not do

- **It does not vet the source.** You chose it and its tier, and reports should say it was
  operator-added. Addresses under the country domains of China, Russia, North Korea, Belarus and Iran
  are refused, in line with the project's
  [Source Governance](../skills/cyber-threat-intel/references/source-matrix.md). A vendor based there
  with a `.com` address is yours to recognise.
- **It does not cover every API.** Request signing (HMAC), client certificates, plain `http`, XML,
  `ip:port` values, and exports that are prepared first and downloaded later need an adapter written in
  Python: see [Implementing a paid-subscription feed adapter](../mcp/README.md#implementing-a-paid-subscription-feed-adapter).
  gRPC, MQTT, WebSocket and ZeroMQ are covered in [protocol-adapters.md](protocol-adapters.md).
- **It is not part of the scheduled GitHub workflows.** They run the built-in feeds only.
- **It does not change your licence.** Check that your plan allows the use you make of the data, and
  set `tlp` if it limits sharing.

## When something is wrong

| Message | What to do |
|---|---|
| `the API refused the key, or the plan does not include this address` | Check the key, `auth.type`, and that your plan covers this endpoint |
| `the plan's quota or rate limit is reached` | Wait, or raise `cache_minutes` and lower `max_pages`. It is not retried, to save your quota |
| `records (...) is not there` | The path to the list is wrong for this answer |
| `records came back and none fits the settings under fields` | Compare each path and `map` with one real record |
| `N of M records did not fit` | Usually a type or rating missing from `map`. Map it, or map it to `null` to leave it out |
| `the API answered with a redirect` | Set `url` to the final address, often one with or without a trailing `/` |
| `the answer is compressed twice over` | The server asks for gzip or deflate and reads one coding to an answer. Have the endpoint send one of those, or none |
| `page 2 repeated page 1` | `paging.param` is not the name the vendor uses |
| `invisible character, or a space at one end` | The message names the stored value: `api_key`, `username`, `password`, `client_id` or `client_secret`. Save it again as one line with nothing around it |
| `cannot carry, such as a curly quote, an ellipsis or an accented letter` | The key was pasted with a curly quote, an ellipsis or an accented letter in it. Copy it again from the vendor's page |
| `THREAT_INTEL_CUSTOM_FEEDS: must be the full path of the file` | Give the path from the root of the disk or from `~`. A relative name is refused, and no feed in the file is loaded |
