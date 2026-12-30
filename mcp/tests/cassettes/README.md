# Cassettes

Recorded HTTP responses from the real feed APIs, replayed by
[`test_cassette_playback.py`](../test_cassette_playback.py). Issue #105.

## Why these exist

Every other adapter test runs against a payload someone wrote. That is how
ThreatFox shipped a parser returning **0 IOCs from a live 1 MB response** while
its tests passed (#100): the fixtures were generated with `csv.writer`, a shape
abuse.ch does not produce, so the suite agreed with a misconception.

A cassette is bytes the service actually sent. It cannot encode a misconception.

Hand-written mocks are still the right tool for edge cases — malformed bodies,
5xx, empty results — which are hard to provoke on demand. Both, not either.

## Recording

Needs network egress to the feed hosts. A cloud dev sandbox may not have it
(`CONNECT tunnel failed, response 403`); try one feed first, since this differs
between environments.

**From a GitHub runner** — Actions → **record-cassettes** → Run workflow. Pushes
the result to `chore/record-cassettes`, and opens a draft PR from it only where
the repository lets Actions open one (so far this one has not). Runners have open outbound internet.

**Locally**, from a host with egress:

```bash
python mcp/scripts/record_cassettes.py              # keyless feeds
python mcp/scripts/record_cassettes.py --all        # include keyed feeds
python mcp/scripts/record_cassettes.py --only threatfox   # keyed: needs ABUSECH_AUTH_KEY; writes threatfox_api.yaml
```

## Credentials

**Nothing in this directory may contain a credential.** Several feeds
authenticate by header (`x-apikey`, `Authorization`, NVD's `apiKey`) and two by
query string (Shodan's and Pulsedive's `key=`), so a naive recording writes live keys into
a file destined for version control. `audit.py` redacts logs; it has never
touched test fixtures.

Three things stand between a recording session and a committed secret:

1. `mcp/tests/vcr_config.py` scrubs credential headers and query parameters.
2. `record_cassettes.py` scans what it wrote — credential header names and query
   parameters structurally, plus every configured credential value as a literal —
   and exits non-zero on a hit. The structural check never inspects response
   bodies (an NVD description says "password" thousands of times); only the
   literal check reads the whole file, bodies included, and it cannot false-alarm.
3. The workflow re-runs the same scanner (`--verify-only --all`) before it is
   allowed to commit.

The scrubbing is asserted in CI by
[`test_vcr_harness.py`](../test_vcr_harness.py), against a local server and a
sentinel secret — so it is verified continuously rather than trusted on the day
someone runs a recording with real keys. Those assertions are deliberately
negative: the secret must be *absent*, since asserting `[REDACTED]` is present
would pass on a file that still contained the key too.

**Review the diff anyway.** These are upstream bytes entering version control.

## Reviewing a re-recording

- **A large diff on a feed nobody touched** is the signal these exist for: the
  upstream format moved.
- **A recording with zero records** makes the playback test assert against a
  quiet day forever. The recorder warns; do not commit it.
- **Size.** A ThreatFox `get_iocs` response is around 1 MB. Prefer a representative
  slice over megabytes per adapter, but keep enough rows to exercise every
  branch — at least one per `ioc_type`.

## Playback is offline

`vcr_config.build_vcr()` defaults to `record_mode="none"`: a request with no
matching cassette entry raises rather than reaching the network. A cassette test
cannot quietly become a live test.

Tests **skip** when a cassette is missing. PR CI never records (recording is a
deliberate `record-cassettes` dispatch, or a local run with egress), so an absent
cassette is a coverage gap, not a broken build.

## NVD, VulnCheck and ThreatFox recordings are trimmed; the others are whole

A 7-day NVD window is four pages of ~2000 verbose CVE records — the first
successful recording produced a **40 MB** `nvd.yaml`. Committed cassettes are
permanent, and every re-recording adds that again, so `shrink_nvd_cassette` in
`mcp/scripts/record_cassettes.py` trims each page's `vulnerabilities` array to about
28 entries (1.7% of the original). `TestCassetteSize` enforces a 4 MB ceiling.

**`resultsPerPage` and `totalResults` are left exactly as NVD sent them.** That
is load-bearing, not tidiness: the adapter advances with
`start_index += resultsPerPage` and stops at `start_index >= totalResults`, so
those two fields alone decide the request sequence. Untouched, the recorded
four-page walk (0 → 2000 → 4000 → 6000, real `totalResults` of 6354) replays
exactly. No other test walks NVD's real pages to their end;
`test_window_cache.py` covers only the page limit, with a mock.

Entry selection keeps the first 25 of each page plus, if not already present,
one entry carrying each CVSS block (v3.1, v3.0, v4.0, v2) and one carrying none,
so trimming cannot quietly drop the branch that parses a less common score.

VulnCheck is trimmed the same way (`shrink_vulncheck_cassette`: six pages kept
with `_meta.page` / `total_pages` verbatim, per-entry evidence lists capped), and
ThreatFox is trimmed by `shrink_threatfox_cassette`: the authenticated JSON
recording (`threatfox_api.yaml`) keeps at least one `data` row per `ioc_type`, up
to 2,000 rows. The historical CSV recording (`threatfox.yaml`, the retired
export) was trimmed on raw text lines, keeping every comment line, at least one row per
`ioc_type`, and up to 2,000 rows in feed order, so the comma-then-space dialect behind #100 still gets parsed by the
regression test.
Every other cassette — CISA KEV (~1.9 MB), GreyNoise (~2.4 MB), AbuseIPDB
(~1.2 MB) and the small feeds — is committed **whole**: single responses
of a size git handles fine, and an untrimmed cassette is the stronger artefact
wherever it is affordable.

## Requests are matched with the clock excluded

A request is matched on method, scheme, host, port, path, and query — but
clock-derived query parameters are left out of the comparison
(`_VOLATILE_QUERY_PARAMS` in `mcp/tests/vcr_config.py`).

This is not a convenience. NVD's request window is computed from
`datetime.now()`, so the recorded query carries the recording moment and the
replayed one carries the replay moment. Comparing the raw query makes such a
cassette unplayable **by construction**: the first real recording run failed its
own playback gate 110 seconds after recording, on nothing but a clock
difference.

Everything else in the query is still compared, including NVD's `startIndex` —
which is what tells its paginated requests apart. If that were also excluded,
page two would replay page one's body and the adapter would see the same records
several times while looking healthy.

Add a name to that set only when a parameter is genuinely derived from the
clock. A parameter that varies for any other reason is a real difference between
two requests and must keep failing to match.
