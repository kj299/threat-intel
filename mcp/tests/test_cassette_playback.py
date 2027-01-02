"""Adapter tests against recorded feed responses (#105).

Every other adapter test in this suite runs against a payload someone wrote.
That is how ThreatFox shipped a parser that returned zero IOCs from a live 1 MB
response while its tests passed (#100): the fixtures encoded a belief about the
feed format, and the belief was wrong.

These tests run against bytes the service actually sent. They cannot agree with
a misconception, which is the whole point.

**They skip when no cassette is present.** Recording needs network egress that
CI and the dev sandbox do not have, so a missing cassette is a coverage gap, not
a broken build. Record with::

    python mcp/scripts/record_cassettes.py

Playback is offline: ``vcr_config`` uses ``record_mode="none"``, so an
unrecorded request raises rather than reaching the network. A cassette test
cannot quietly turn into a live test.
"""

from __future__ import annotations

import pytest
import json
import yaml
from types import SimpleNamespace

from tests.vcr_config import build_vcr, cassette_path, has_cassette

from threat_intel_mcp.adapters.cisa_kev import CISAKEVAdapter
from threat_intel_mcp.adapters.nvd import NVDAdapter
from threat_intel_mcp.adapters.threatfox import ThreatFoxAdapter
from threat_intel_mcp.adapters.virustotal import VirusTotalAdapter
from threat_intel_mcp.adapters.vulncheck import VulnCheckAdapter
from threat_intel_mcp.adapters.openphish import OpenPhishAdapter
from threat_intel_mcp.adapters.epss import EPSSAdapter
from threat_intel_mcp.adapters.osv import OSVAdapter
from threat_intel_mcp.adapters.urlhaus import URLhausAdapter
from threat_intel_mcp.adapters.feodo import FeodoTrackerAdapter
from threat_intel_mcp.normalize import finalize_iocs
from threat_intel_mcp.vault.base import CredentialNotFoundError
from threat_intel_mcp.vulns import finalize_vulns


class _NoKeyCredentials:
    """Provider with no NVD key — the optional-credential path.

    It must raise ``CredentialNotFoundError``, not a bare ``KeyError``. The two
    are not interchangeable even though the former subclasses the latter: per
    the taxonomy in ``adapters/base.py``, NVD falls back to unauthenticated
    access only for a *not-found* key, while any other provider failure
    propagates so a Vault outage is never silently downgraded.

    Raising a plain ``KeyError`` here made the first cassette recording fail its
    playback gate — the adapter correctly read it as a provider outage. Matches
    ``NoKeyCredentials`` in ``test_nvd.py``; keep them in step.
    """

    def get(self, adapter_name: str, key: str) -> str:
        raise CredentialNotFoundError((adapter_name, key))


def _requires(name: str):
    return pytest.mark.skipif(
        not has_cassette(name),
        reason=(
            f"no cassette at {cassette_path(name)} — record one with "
            "`python mcp/scripts/record_cassettes.py` from a host with egress"
        ),
    )


async def _play(name: str, adapter, **kwargs):
    with build_vcr().use_cassette(str(cassette_path(name))):
        return await adapter.fetch(**kwargs)


def _historical_threatfox():
    """Historical CSV bytes only: not evidence of current API availability."""
    doc = yaml.safe_load(cassette_path("threatfox").read_text())
    iocs = ThreatFoxAdapter()._parse_csv(doc["interactions"][0]["response"]["body"]["string"])
    return SimpleNamespace(iocs=iocs, record_count=len(iocs))


@_requires("threatfox")
@pytest.mark.asyncio
async def test_threatfox_parses_the_real_feed():
    """The regression that motivated all of this.

    Against the live CSV the adapter returned 0 records for an unknown length
    of time. A non-zero count here is the assertion that matters.
    """
    result = _historical_threatfox()

    assert result.record_count > 0, (
        "ThreatFox parsed the recorded feed to zero records — the exact failure "
        "of #100. The CSV dialect or column layout has probably changed again."
    )
    assert {i["type"] for i in result.iocs} <= {"IPv4", "IPv6", "Domain", "URL"}
    assert all(i["source"] == "ThreatFox" for i in result.iocs)
    # Values must be free of the stray quote characters the pre-#100 dialect left.
    assert not any(i["value"].startswith('"') for i in result.iocs)


@_requires("threatfox")
@pytest.mark.asyncio
async def test_threatfox_output_survives_the_real_pipeline():
    """Parsing is not enough — the records must also clear sanitize + validate.

    An adapter can emit plausible dicts that ``finalize_iocs`` then drops, which
    would show up as a healthy adapter and an empty report.
    """
    result = _historical_threatfox()
    finalized = finalize_iocs(result.iocs)

    assert finalized, "every recorded ThreatFox IOC was dropped by finalize_iocs"
    # Some loss is legitimate (dedup, sanitiser rejects); wholesale loss is not.
    assert len(finalized) >= len(result.iocs) * 0.5


@_requires("cisa_kev")
@pytest.mark.asyncio
async def test_cisa_kev_parses_the_real_catalog():
    result = await _play("cisa_kev", CISAKEVAdapter(), time_range="7d")

    assert result.record_count > 0
    assert all(v["cve_id"].startswith("CVE-") for v in result.vulns)
    assert all(v["exploit_status"] == "known_exploited" for v in result.vulns)


@_requires("cisa_kev")
@pytest.mark.asyncio
async def test_cisa_kev_output_survives_the_real_pipeline():
    result = await _play("cisa_kev", CISAKEVAdapter(), time_range="7d")
    assert finalize_vulns(result.vulns)


@_requires("nvd")
@pytest.mark.asyncio
async def test_nvd_parses_the_real_response():
    result = await _play("nvd", NVDAdapter(_NoKeyCredentials()), time_range="7d")

    assert result.record_count > 0
    assert all(v["cve_id"].startswith("CVE-") for v in result.vulns)


@_requires("nvd")
@pytest.mark.asyncio
async def test_nvd_output_survives_the_real_pipeline():
    result = await _play("nvd", NVDAdapter(_NoKeyCredentials()), time_range="7d")
    assert finalize_vulns(result.vulns)


class _StubToken:
    """VulnCheck requires a credential; the cassette replaces the network, but
    the adapter still resolves a token before making the request."""

    def get(self, adapter_name: str, key: str) -> str:
        return "recorded-playback-token"


@_requires("vulncheck")
@pytest.mark.asyncio
async def test_vulncheck_parses_the_real_catalog():
    """The test this adapter was written to be corrected by.

    Its first draft was authored from published SDK signatures with no response
    ever observed, and this recording found two real defects: no pagination at
    all (1,000 of 5,229 entries), and four dropped fields.
    """
    result = await _play("vulncheck", VulnCheckAdapter(_StubToken()), time_range="7d")

    assert result.record_count > 0
    assert all(v["cve_id"].startswith("CVE-") for v in result.vulns)
    assert all(v["exploit_status"] == "known_exploited" for v in result.vulns)


@_requires("vulncheck")
@pytest.mark.asyncio
async def test_vulncheck_output_survives_the_real_pipeline():
    result = await _play("vulncheck", VulnCheckAdapter(_StubToken()), time_range="7d")
    assert finalize_vulns(result.vulns)


@_requires("vulncheck")
@pytest.mark.asyncio
async def test_vulncheck_reads_the_fields_the_first_draft_dropped():
    """Pins the four fields the recording revealed as missing.

    Each is real intelligence: the CWE class, whether ransomware crews use it,
    the CISA remediation deadline, and the evidence URL behind the
    "exploited" claim. A record asserting exploitation with no reference is
    weaker than one that names its report.
    """
    result = await _play("vulncheck", VulnCheckAdapter(_StubToken()), time_range="7d")

    assert any(v.get("cwes") for v in result.vulns)
    assert any(v.get("known_ransomware_use") for v in result.vulns)
    assert any(v.get("due_date") for v in result.vulns)
    assert any(v.get("references") for v in result.vulns)


@_requires("virustotal")
@pytest.mark.asyncio
async def test_virustotal_parses_the_real_enrichment_response():
    """The recording that turned a documented shape into a verified one.

    This adapter replaced one whose endpoint did not exist and had never
    returned an indicator (#203). Its successor was written from VirusTotal's
    published object reference — better footing, but still not a response
    anyone had seen. These bytes are.
    """
    with build_vcr().use_cassette(str(cassette_path("virustotal"))):
        result = await VirusTotalAdapter(
            _StubToken(), _rate_limit_delay=0
        ).enrich(["8.8.8.8", "1.1.1.1"], indicator_type="ip")

    assert result["record_count"] == 2
    assert result["failed"] == []
    assert {e["indicator"] for e in result["enrichments"]} == {"8.8.8.8", "1.1.1.1"}


@_requires("virustotal")
@pytest.mark.asyncio
async def test_virustotal_reads_every_attribute_it_claims_to():
    """Pins the field mapping to the recorded response.

    Each of these was a guess until this recording. A silent absence here
    would leave the adapter reporting a verdict with no detections behind it,
    which reads identically to a clean indicator.
    """
    with build_vcr().use_cassette(str(cassette_path("virustotal"))):
        result = await VirusTotalAdapter(
            _StubToken(), _rate_limit_delay=0
        ).enrich(["8.8.8.8"], indicator_type="ip")

    record = result["enrichments"][0]
    for field in ("malicious", "suspicious", "harmless", "undetected"):
        assert isinstance(record[field], int), f"{field} missing from the real body"
    assert isinstance(record["reputation"], int)
    assert set(record["community_votes"]) == {"harmless", "malicious"}
    assert record["last_analysis"].startswith("20")
    # Network ownership is IP-only and is the part most likely to be renamed
    # upstream, so it is asserted by value rather than by presence.
    assert record["as_owner"] == "Google LLC"
    assert record["asn"] == 15169
    assert record["country"] == "US"


@_requires("virustotal")
@pytest.mark.asyncio
async def test_a_clean_indicator_survives_the_real_response():
    """8.8.8.8 has no detections, and that is a result rather than a gap.

    For a feed, nothing found means nothing to report. For enrichment, "no
    engine flagged this" is information — so the record must come back rather
    than being dropped as empty.
    """
    with build_vcr().use_cassette(str(cassette_path("virustotal"))):
        result = await VirusTotalAdapter(
            _StubToken(), _rate_limit_delay=0
        ).enrich(["8.8.8.8"], indicator_type="ip")

    record = result["enrichments"][0]
    assert result["record_count"] == 1
    assert record["malicious"] == 0
    # `malicious == 0` ALONE is vacuous here: _stat defaults a missing counter
    # to 0, so an unparsed stats block reads identically to a clean verdict.
    # A non-zero sibling is what separates the two, and sabotage-testing the
    # attribute name is what surfaced it.
    assert record["harmless"] > 0, "a clean verdict must be parsed, not defaulted"


def test_no_key_provider_engages_the_unauthenticated_fallback():
    """Guards the stub itself — always runs, cassette or not.

    The first cassette recording failed its playback gate because this stub
    raised a bare ``KeyError``. ``CredentialNotFoundError`` subclasses
    ``KeyError`` but not the reverse, so the adapter correctly read it as a
    provider outage and propagated instead of falling back. Without this test
    the mistake is only visible once a cassette exists, which is exactly when
    it is most expensive to discover.
    """
    assert NVDAdapter(_NoKeyCredentials())._api_key() is None


def test_cassette_directory_exists():
    """Always runs, so the harness itself cannot rot unnoticed.

    If someone removes the cassette directory, the tests above would all skip
    silently and coverage would quietly drop to nothing.
    """
    assert cassette_path("anything").parent.is_dir()


# ─── The keyless three (#211) ────────────────────────────────────────────────


@_requires("openphish")
@pytest.mark.asyncio
async def test_openphish_parses_the_real_feed():
    """Also proves the redirect is handled.

    The recording contains two interactions: a 302 from openphish.com and the
    200 from the vendor's GitHub mirror it points at. The first recording
    attempt failed here — the egress allowlist refused the hop — so replaying
    both is what keeps that fix honest.
    """
    with build_vcr().use_cassette(str(cassette_path("openphish"))):
        result = await OpenPhishAdapter().fetch(time_range="7d")

    assert result.record_count > 0
    assert all(i["type"] == "URL" for i in result.iocs)
    assert all(i["value"].startswith(("http://", "https://")) for i in result.iocs)
    assert all(i["tlp"] == "GREEN" for i in result.iocs), "non-commercial licence"


@_requires("openphish")
@pytest.mark.asyncio
async def test_openphish_records_survive_the_pipeline():
    with build_vcr().use_cassette(str(cassette_path("openphish"))):
        result = await OpenPhishAdapter().fetch(time_range="7d")

    finalized = finalize_iocs(result.iocs)
    assert finalized, "every real OpenPhish IOC was dropped by finalize_iocs"
    assert len(finalized) >= len(result.iocs) * 0.9


@_requires("epss")
@pytest.mark.asyncio
async def test_epss_parses_the_real_scores():
    """The probabilities are string-serialised upstream (`"0.996380000"`).

    Confirmed present in the recording, which is the only thing separating
    `_as_float` from a guess about the wire format.
    """
    with build_vcr().use_cassette(str(cassette_path("epss"))):
        result = await EPSSAdapter().enrich(["CVE-2021-44228", "CVE-2022-22965"])

    assert result["record_count"] == 2
    for record in result["enrichments"]:
        assert isinstance(record["epss"], float)
        assert 0.0 <= record["epss"] <= 1.0
        assert isinstance(record["percentile"], float)
        assert record["priority"] in ("high", "medium", "low")
        assert record["scored_on"]


@_requires("osv")
@pytest.mark.asyncio
async def test_osv_resolves_a_cve_id():
    """Settles the FAQ-vs-issue-tracker disagreement with real bytes."""
    with build_vcr().use_cassette(str(cassette_path("osv"))):
        result = await OSVAdapter(_request_delay=0).enrich(
            ["CVE-2021-44228", "CVE-2022-22965"]
        )

    assert result["record_count"] == 2
    assert result["not_found"] == []


@_requires("osv")
@pytest.mark.asyncio
async def test_osv_finds_packages_despite_the_cve_record_having_none():
    """The regression test for the defect this cassette exposed.

    `/v1/vulns/{CVE}` returns the CVE-derived record, whose `affected` entries
    carry GIT commit ranges and no `package` object. The single-hop parser
    returned records with no `affected_packages` at all — well-formed, valid,
    and useless — so the adapter now follows the alias.

    If this cassette is ever re-recorded and OSV has started returning packages
    on the CVE record directly, this still passes: it asserts the packages are
    *there*, not how they were reached.
    """
    with build_vcr().use_cassette(str(cassette_path("osv"))):
        result = await OSVAdapter(_request_delay=0).enrich(["CVE-2021-44228"])

    record = result["enrichments"][0]
    assert record.get("affected_packages"), (
        "no affected_packages from a real OSV response — the only reason to "
        "call OSV rather than NVD. Check whether alias-following still works."
    )
    assert all(p.get("ecosystem") for p in record["affected_packages"])


# ─── abuse.ch (#212) ─────────────────────────────────────────────────────────


class _AbuseChKey:
    """Only the shared abuse.ch key; the cassette scrubs it on write."""

    def get(self, adapter: str, key: str) -> str:
        return "scrubbed-by-the-recorder"


@_requires("urlhaus")
@pytest.mark.asyncio
async def test_urlhaus_parses_the_real_feed():
    with build_vcr().use_cassette(str(cassette_path("urlhaus"))):
        result = await URLhausAdapter(_AbuseChKey()).fetch()

    assert result.record_count > 0
    assert all(i["type"] == "URL" for i in result.iocs)
    # The timestamp format is the #204 trap: "2026-09-12 11:45:28 UTC".
    dated = [i for i in result.iocs if "first_seen" in i]
    assert dated, "no record carried first_seen — date_added stopped parsing"
    assert dated[0]["first_seen"].endswith("+00:00")


@_requires("urlhaus")
@pytest.mark.asyncio
async def test_urlhaus_records_survive_the_pipeline():
    with build_vcr().use_cassette(str(cassette_path("urlhaus"))):
        result = await URLhausAdapter(_AbuseChKey()).fetch()

    finalized = finalize_iocs(result.iocs)
    assert finalized, "every real URLhaus IOC was dropped by finalize_iocs"
    assert len(finalized) >= len(result.iocs) * 0.9


@_requires("feodo")
@pytest.mark.asyncio
async def test_feodo_parses_the_real_blocklist():
    with build_vcr().use_cassette(str(cassette_path("feodo"))):
        result = await FeodoTrackerAdapter(_AbuseChKey()).fetch()

    assert result.record_count > 0
    assert all(i["type"] in ("IPv4", "IPv6") for i in result.iocs)


@_requires("feodo")
@pytest.mark.asyncio
async def test_feodo_does_not_mark_offline_c2s_blockable():
    """Regression test for the defect this cassette exposed.

    Four of the five entries in the first real recording were offline, one dark
    since February, and the adapter called all five `block`/High. If a future
    recording is all-online this still holds — it asserts the *mapping*, not a
    particular mix.
    """
    with build_vcr().use_cassette(str(cassette_path("feodo"))):
        result = await FeodoTrackerAdapter(_AbuseChKey()).fetch()

    offline = [i for i in result.iocs if "offline_c2" in i["tags"]]
    assert offline, (
        "no offline entries in a real Feodo blocklist — if abuse.ch now "
        "publishes only live C2s, simplify the adapter rather than keeping "
        "dead branches"
    )
    for ioc in offline:
        assert ioc["action"] == "alert" and ioc["confidence"] == "Medium"
    for ioc in result.iocs:
        if "offline_c2" not in ioc["tags"]:
            assert ioc["action"] == "block" and ioc["confidence"] == "High"


# --- The five keyed IOC feeds, recorded 2026-10-17 ---------------------------


class _AnyKey:
    """A key for whichever adapter asks; the cassette scrubbed the real one."""

    def get(self, adapter: str, key: str) -> str:
        return "scrubbed-by-the-recorder"


@_requires("qfeeds")
@pytest.mark.asyncio
async def test_qfeeds_parses_the_real_feed():
    from threat_intel_mcp.adapters.qfeeds import QFeedsAdapter

    result = await _play("qfeeds", QFeedsAdapter(_AnyKey()), time_range="7d")
    assert result.record_count > 0
    assert finalize_iocs(result.iocs), "every real Q-Feeds IOC was dropped by finalize_iocs"
    # The recording hit Q-Feeds' page-2 rate limit on both feed types; that must
    # surface as a partial, not be swallowed.
    assert result.partial_failure, "the 429-truncated recording replayed as a clean full fetch"


@_requires("abuseipdb")
@pytest.mark.asyncio
async def test_abuseipdb_parses_the_real_blocklist():
    from threat_intel_mcp.adapters.abuseipdb import AbuseIPDBAdapter

    result = await _play("abuseipdb", AbuseIPDBAdapter(_AnyKey()), time_range="7d")
    assert result.record_count > 0
    # The recorded list holds 19 IPv6 addresses among its 10,000. Each was
    # labelled IPv4 and dropped by finalize_iocs, which "something survives"
    # did not notice.
    kept = finalize_iocs(result.iocs)
    assert len(kept) == len({i["value"] for i in result.iocs}) == 10_000
    assert sum(i["type"] == "IPv6" for i in kept) == 19


@_requires("otx")
@pytest.mark.asyncio
async def test_otx_parses_the_real_pulses():
    from threat_intel_mcp.adapters.otx import OTXAdapter

    result = await _play("otx", OTXAdapter(_AnyKey()), time_range="7d")
    # #204: the first real OTX call dropped all 960 records; the recording is
    # what proves the field mapping holds against what OTX actually sends.
    assert result.record_count > 0
    assert finalize_iocs(result.iocs), "every real OTX IOC was dropped by finalize_iocs"


@_requires("greynoise")
@pytest.mark.asyncio
async def test_greynoise_parses_the_real_query(httpx_mock):
    """REGRESSION: the adapter looked for the paging fields beside ``data``,
    where GreyNoise does not put them, so it read one page of 100 and called
    the source consulted. Every mock in the suite had the same wrong shape,
    which is why the recorded answer is served here and its numbers are held.

    The recording holds page 1 only, so the same answer is given for each page.
    """
    from threat_intel_mcp.adapters.greynoise import MAX_PAGES, GreyNoiseAdapter

    doc = yaml.safe_load(cassette_path("greynoise").read_text())
    recorded = json.loads(doc["interactions"][0]["response"]["body"]["string"])
    asked = doc["interactions"][0]["request"]["uri"]
    httpx_mock.add_response(json=recorded, is_reusable=True)

    result = await GreyNoiseAdapter(_AnyKey()).fetch(time_range="7d")
    assert finalize_iocs(result.iocs), "every real GreyNoise IOC was dropped by finalize_iocs"

    first, *later = httpx_mock.get_requests()
    assert str(first.url) == asked and len(later) == MAX_PAGES - 1
    scroll = recorded["request_metadata"]["scroll"]
    assert {r.url.params["scroll"] for r in later} == {scroll}
    [note] = result.partial_failure
    assert "300 of 212,702 records" in note


@_requires("shodan")
@pytest.mark.asyncio
async def test_shodan_empty_page_is_zero_records_not_an_error():
    """The recording holds Shodan's real answer for this account:
    ``{"matches": [], "total": 0}`` for ``category:malware``, a Malware Hunter
    query the plan does not include. A body with no items is a confident zero
    (adapters/base.py), not a format error -- and the feed therefore
    contributes nothing on the account as configured, which the recording
    makes visible rather than something the live check's quiet-week allowance
    hides."""
    from threat_intel_mcp.adapters.shodan import ShodanAdapter

    result = await _play("shodan", ShodanAdapter(_AnyKey()), time_range="7d")
    assert result.record_count == 0
    assert result.iocs == []


@_requires("threatfox_api")
def test_threatfox_authenticated_api_recorded_parser():
    """Real API bytes when captured; absent cassette is an honest coverage gap.

    Parse directly so first_seen timestamps do not expire out of playback's
    current time window. Synthetic tests separately exercise POST and filtering.
    """
    doc = yaml.safe_load(cassette_path("threatfox_api").read_text())
    interaction = doc["interactions"][0]
    assert interaction["request"]["method"] == "POST"
    body = json.loads(interaction["response"]["body"]["string"])
    records = ThreatFoxAdapter._parse_json(body)
    assert records and finalize_iocs(records)


@_requires("threatfox_api")
@pytest.mark.asyncio
async def test_threatfox_recorded_response_through_collector(monkeypatch):
    """Replay real authenticated bytes through fetch, filtering and coverage."""
    from datetime import datetime, timedelta
    from email.utils import parsedate_to_datetime
    from threat_intel_mcp.adapters import threatfox
    from threat_intel_mcp.fanout import FeedSource, fan_out
    from threat_intel_mcp.resilience import CircuitBreaker

    path = cassette_path("threatfox_api")
    interaction = yaml.safe_load(path.read_text())["interactions"][0]
    request = interaction["request"]
    assert json.loads(request["body"]) == {"query": "get_iocs", "days": 1}
    assert request["uri"] == "https://threatfox-api.abuse.ch/api/v1/"
    assert request["method"] == "POST"
    headers = {k.lower(): v for k, v in request["headers"].items()}
    assert headers["auth-key"] == ["[REDACTED]"]
    response = interaction["response"]
    assert response["status"]["code"] == 200
    observed = parsedate_to_datetime(response["headers"]["date"][0])

    class RecordedClock(datetime):
        @classmethod
        def now(cls, tz=None):
            return observed.astimezone(tz)

    monkeypatch.setattr(threatfox, "datetime", RecordedClock)
    raw = json.loads(response["body"]["string"])
    assert raw["query_status"] == "ok"
    normalized = ThreatFoxAdapter._parse_json(raw)
    assert normalized
    adapter = ThreatFoxAdapter(_AnyKey())
    source = FeedSource(adapter, 9, "ThreatFox", CircuitBreaker("ThreatFox"))
    with build_vcr().use_cassette(str(path)) as cassette:
        for window, delta in (("1d", timedelta(days=1)), ("1h", timedelta(hours=1))):
            result = await fan_out([source], time_range=window)
            expected = finalize_iocs([
                r for r in normalized
                if observed - delta <= datetime.fromisoformat(r["first_seen"]) <= observed
            ])
            assert result["iocs"] == expected
            assert result["record_count"] == len(expected)
            assert result["sources_consulted"] == ["ThreatFox"]
            assert result["sources_degraded"] == []
            assert result["coverage_ledger"] == [
                {"tier": 9, "source": "ThreatFox", "status": "consulted"}
            ]
        assert cassette.play_count == 1  # second window uses the same cached response
    assert adapter._cache[1][2] == observed.isoformat()
